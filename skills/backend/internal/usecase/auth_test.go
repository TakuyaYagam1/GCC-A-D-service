package usecase

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

func TestRegisterAndLogin(t *testing.T) {
	auth, _, _, clock := newAuthFixture(t)
	ctx := context.Background()
	password := "correct horse battery staple"

	registered, err := auth.Register(ctx, "Alice-7", password)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if registered.Username != domain.Username("alice-7") {
		t.Fatalf("registered username = %q, want alice-7", registered.Username)
	}

	session, err := auth.Login(ctx, "ALICE-7", password)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if session.User.ID != registered.ID {
		t.Fatalf("login user id = %s, want %s", session.User.ID, registered.ID)
	}
	if session.AccessToken == "" || session.RefreshToken == "" {
		t.Fatal("login returned an empty access or refresh token")
	}
	if got, want := session.AccessExpiresAt, clock.Now().Add(5*time.Minute); !got.Equal(want) {
		t.Fatalf("access expiration = %s, want %s", got, want)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(session.RefreshToken)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("refresh token is not an opaque 32-byte value: len=%d err=%v", len(decoded), err)
	}
}

func TestWrongPasswordRejected(t *testing.T) {
	auth, _, _, _ := newAuthFixture(t)
	ctx := context.Background()
	if _, err := auth.Register(ctx, "holder", "correct horse battery staple"); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if _, err := auth.Login(ctx, "holder", "wrong password that is long enough"); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("Login error = %v, want ErrInvalidCredentials", err)
	}
}

func TestRefreshStoresOnlySHA256Hash(t *testing.T) {
	auth, _, sessions, _ := newAuthFixture(t)
	ctx := context.Background()
	if _, err := auth.Register(ctx, "holder", "correct horse battery staple"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	login, err := auth.Login(ctx, "holder", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	oldRaw, err := base64.RawURLEncoding.DecodeString(login.RefreshToken)
	if err != nil {
		t.Fatalf("decode refresh token: %v", err)
	}
	oldHash := domain.TokenHash(sha256.Sum256(oldRaw))
	if !sessions.contains(oldHash) {
		t.Fatal("session store did not receive the SHA-256 refresh-token hash")
	}
	if sessions.contains(domain.TokenHash(oldRaw)) {
		t.Fatal("session store contains the raw refresh-token bytes")
	}

	rotated, err := auth.Refresh(ctx, login.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if rotated.RefreshToken == login.RefreshToken {
		t.Fatal("refresh token was not rotated")
	}
	newRaw, err := base64.RawURLEncoding.DecodeString(rotated.RefreshToken)
	if err != nil {
		t.Fatalf("decode rotated refresh token: %v", err)
	}
	if !sessions.contains(domain.TokenHash(sha256.Sum256(newRaw))) {
		t.Fatal("rotated session store did not receive the replacement SHA-256 hash")
	}
}

func TestConcurrentRefreshHasSingleWinner(t *testing.T) {
	auth, _, _, _ := newAuthFixture(t)
	ctx := context.Background()
	if _, err := auth.Register(ctx, "holder", "correct horse battery staple"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	login, err := auth.Login(ctx, "holder", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	results := make(chan error, 2)
	var workers sync.WaitGroup
	workers.Add(2)
	for range 2 {
		go func() {
			defer workers.Done()
			_, err := auth.Refresh(ctx, login.RefreshToken)
			results <- err
		}()
	}
	workers.Wait()
	close(results)

	winners := 0
	losers := 0
	for err := range results {
		if err == nil {
			winners++
			continue
		}
		if errors.Is(err, domain.ErrSessionRevoked) {
			losers++
			continue
		}
		t.Fatalf("concurrent refresh error = %v, want ErrSessionRevoked", err)
	}
	if winners != 1 || losers != 1 {
		t.Fatalf("concurrent refresh results: winners=%d losers=%d, want one each", winners, losers)
	}
}

func TestLogoutRevokesRefresh(t *testing.T) {
	auth, _, sessions, _ := newAuthFixture(t)
	ctx := context.Background()
	if _, err := auth.Register(ctx, "holder", "correct horse battery staple"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	login, err := auth.Login(ctx, "holder", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	if err := auth.Logout(ctx, login.RefreshToken); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := auth.Refresh(ctx, login.RefreshToken); !errors.Is(err, domain.ErrSessionRevoked) {
		t.Fatalf("Refresh after logout error = %v, want ErrSessionRevoked", err)
	}
	if !sessions.revoked(refreshHash(t, login.RefreshToken)) {
		t.Fatal("logout did not revoke the stored refresh session")
	}
}

func TestAccessExpiresAfterFiveMinutes(t *testing.T) {
	auth, _, _, clock := newAuthFixture(t)
	ctx := context.Background()
	if _, err := auth.Register(ctx, "holder", "correct horse battery staple"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	session, err := auth.Login(ctx, "holder", "correct horse battery staple")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	principal, err := auth.Authenticate(ctx, session.AccessToken)
	if err != nil {
		t.Fatalf("Authenticate before expiry: %v", err)
	}
	if principal.UserID != session.User.ID {
		t.Fatalf("principal user id = %s, want %s", principal.UserID, session.User.ID)
	}

	clock.Set(clock.Now().Add(5 * time.Minute))
	if _, err := auth.Authenticate(ctx, session.AccessToken); !errors.Is(err, domain.ErrInvalidAccessToken) {
		t.Fatalf("Authenticate at five minutes error = %v, want ErrInvalidAccessToken", err)
	}
}

func newAuthFixture(t *testing.T) (*Auth, *memoryUsers, *memorySessions, *fakeClock) {
	t.Helper()
	now := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{now: now}
	users := &memoryUsers{byName: make(map[domain.Username]domain.User), byID: make(map[domain.UserID]domain.User), now: clock}
	sessions := &memorySessions{rows: make(map[domain.TokenHash]memorySession), clock: clock}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	keys := &fixedAccessKeys{key: domain.AccessKey{
		PrivateKey: privateKey,
		PublicKey:  privateKey.Public().(ed25519.PublicKey),
	}}

	auth, err := NewAuth(AuthDependencies{
		Users:          users,
		Sessions:       sessions,
		AccessKeys:     keys,
		Passwords:      testPasswordHasher{},
		Clock:          clock,
		Tokens:         &counterReader{},
		AccessTokenTTL: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	return auth, users, sessions, clock
}

type fakeClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *fakeClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

type counterReader struct {
	mu   sync.Mutex
	next byte
}

func (r *counterReader) Read(value []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for index := range value {
		value[index] = r.next
		r.next++
	}
	return len(value), nil
}

type testPasswordHasher struct{}

func (testPasswordHasher) Hash(value string) (domain.PasswordHash, error) {
	return domain.PasswordHash("test:" + value), nil
}

func (testPasswordHasher) Verify(hash domain.PasswordHash, value string) error {
	if hash == domain.PasswordHash("test:"+value) {
		return nil
	}
	return domain.ErrInvalidCredentials
}

type fixedAccessKeys struct {
	key domain.AccessKey
}

func (k *fixedAccessKeys) Current(context.Context) (domain.AccessKey, error) {
	return k.key, nil
}

type memoryUsers struct {
	mu     sync.RWMutex
	byName map[domain.Username]domain.User
	byID   map[domain.UserID]domain.User
	now    *fakeClock
}

func (r *memoryUsers) Create(_ context.Context, username domain.Username, passwordHash domain.PasswordHash) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byName[username]; exists {
		return domain.User{}, domain.ErrUsernameConflict
	}
	id := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	user := domain.User{ID: id, Username: username, PasswordHash: passwordHash, CreatedAt: r.now.Now()}
	r.byName[username] = user
	r.byID[id] = user
	return user, nil
}

func (r *memoryUsers) ByUsername(_ context.Context, username domain.Username) (domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	user, exists := r.byName[username]
	if !exists {
		return domain.User{}, domain.ErrUserNotFound
	}
	return user, nil
}

func (r *memoryUsers) ByID(_ context.Context, id domain.UserID) (domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	user, exists := r.byID[id]
	if !exists {
		return domain.User{}, domain.ErrUserNotFound
	}
	return user, nil
}

type memorySession struct {
	userID    domain.UserID
	expiresAt time.Time
	revoked   bool
}

type memorySessions struct {
	mu    sync.Mutex
	rows  map[domain.TokenHash]memorySession
	clock *fakeClock
}

func (s *memorySessions) Create(_ context.Context, userID domain.UserID, hash domain.TokenHash, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.rows[hash]; exists {
		return domain.ErrSessionConflict
	}
	s.rows[hash] = memorySession{userID: userID, expiresAt: expiresAt}
	return nil
}

func (s *memorySessions) Rotate(_ context.Context, oldHash, newHash domain.TokenHash, expiresAt time.Time) (domain.UserID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.rows[oldHash]
	if !exists {
		return domain.UserID{}, domain.ErrSessionNotFound
	}
	if old.revoked {
		return domain.UserID{}, domain.ErrSessionRevoked
	}
	if !s.clock.Now().Before(old.expiresAt) {
		return domain.UserID{}, domain.ErrSessionExpired
	}
	if _, exists := s.rows[newHash]; exists {
		return domain.UserID{}, domain.ErrSessionConflict
	}
	old.revoked = true
	s.rows[oldHash] = old
	s.rows[newHash] = memorySession{userID: old.userID, expiresAt: expiresAt}
	return old.userID, nil
}

func (s *memorySessions) Revoke(_ context.Context, hash domain.TokenHash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, exists := s.rows[hash]
	if !exists {
		return domain.ErrSessionNotFound
	}
	if row.revoked {
		return domain.ErrSessionRevoked
	}
	row.revoked = true
	s.rows[hash] = row
	return nil
}

func (s *memorySessions) contains(hash domain.TokenHash) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.rows[hash]
	return exists
}

func (s *memorySessions) revoked(hash domain.TokenHash) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rows[hash].revoked
}

func refreshHash(t *testing.T, token string) domain.TokenHash {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("decode refresh token: %v", err)
	}
	return domain.TokenHash(sha256.Sum256(raw))
}

var _ outbound.UserRepository = (*memoryUsers)(nil)
var _ outbound.SessionStore = (*memorySessions)(nil)
var _ io.Reader = (*counterReader)(nil)
