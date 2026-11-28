package usecase

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

func TestCreateOrganizationAddsOwnerAtomically(t *testing.T) {
	service, repository, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")

	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	if organization.Role != domain.OrgRoleOwner {
		t.Fatalf("created organization role = %q, want owner", organization.Role)
	}
	role, err := repository.RoleFor(ctx, organization.ID, ownerID)
	if err != nil || role != domain.OrgRoleOwner {
		t.Fatalf("owner membership role = %q, %v; want owner", role, err)
	}

	beforeOrganizations, beforeMemberships := repository.counts()
	repository.createErr = errors.New("storage unavailable")
	if _, err := service.CreateOrganization(ctx, ownerID, "Not committed"); err == nil {
		t.Fatal("CreateOrganization succeeded after repository failure")
	}
	afterOrganizations, afterMemberships := repository.counts()
	if afterOrganizations != beforeOrganizations || afterMemberships != beforeMemberships {
		t.Fatalf("failed create changed state: organizations %d->%d, memberships %d->%d", beforeOrganizations, afterOrganizations, beforeMemberships, afterMemberships)
	}
}

func TestOwnerCreatesSingleUseInvitation(t *testing.T) {
	service, repository, invitations, clock := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	memberID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}

	invitation, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleIssuer)
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	rawToken, err := base64.RawURLEncoding.DecodeString(invitation.Token)
	if err != nil || len(rawToken) != 32 {
		t.Fatalf("invitation token decoded length = %d, %v; want 32 bytes", len(rawToken), err)
	}
	tokenHash := domain.TokenHash(sha256.Sum256(rawToken))
	stored, ok := invitations.record(tokenHash)
	if !ok || stored.hash != tokenHash {
		t.Fatal("invitation store did not receive exactly the SHA-256 token hash")
	}
	if got, want := invitation.ExpiresAt, clock.Now().Add(24*time.Hour); !got.Equal(want) {
		t.Fatalf("invitation expiry = %s, want %s", got, want)
	}

	membership, err := service.AcceptInvitation(ctx, memberID, invitation.Token)
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	if membership.OrganizationID != organization.ID || membership.Role != domain.OrgRoleIssuer || membership.OrganizationName != "Skills Academy" {
		t.Fatalf("accepted membership = %#v, want issuer membership in created organization", membership)
	}
	if _, err := service.AcceptInvitation(ctx, memberID, invitation.Token); !errors.Is(err, domain.ErrInvitationUsed) {
		t.Fatalf("second AcceptInvitation error = %v, want ErrInvitationUsed", err)
	}
	role, err := repository.RoleFor(ctx, organization.ID, memberID)
	if err != nil || role != domain.OrgRoleIssuer {
		t.Fatalf("accepted membership role = %q, %v; want issuer", role, err)
	}
}

func TestInvitationCannotGrantOwner(t *testing.T) {
	service, _, invitations, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}

	if _, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleOwner); !errors.Is(err, domain.ErrInvalidOrgRole) {
		t.Fatalf("CreateInvitation(owner) error = %v, want ErrInvalidOrgRole", err)
	}
	if invitations.count() != 0 {
		t.Fatalf("owner-role request created %d invitations", invitations.count())
	}
}

func TestExpiredInvitationRejected(t *testing.T) {
	service, repository, invitations, clock := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	memberID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	invitation, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleMember)
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	tokenHash := organizationTokenHash(t, invitation.Token)
	clock.Set(clock.Now().Add(24 * time.Hour))

	if _, err := service.AcceptInvitation(ctx, memberID, invitation.Token); !errors.Is(err, domain.ErrInvitationExpired) {
		t.Fatalf("AcceptInvitation after expiry error = %v, want ErrInvitationExpired", err)
	}
	stored, ok := invitations.record(tokenHash)
	if !ok || stored.consumed {
		t.Fatal("expired invitation was missing or marked consumed")
	}
	if _, err := repository.RoleFor(ctx, organization.ID, memberID); !errors.Is(err, domain.ErrMembershipNotFound) {
		t.Fatalf("expired invitation created membership: %v", err)
	}
}

func TestNonOwnerCannotChangeMembership(t *testing.T) {
	service, repository, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	memberID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	memberInvite, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleMember)
	if err != nil {
		t.Fatalf("CreateInvitation(member): %v", err)
	}
	if _, err := service.AcceptInvitation(ctx, memberID, memberInvite.Token); err != nil {
		t.Fatalf("AcceptInvitation(member): %v", err)
	}

	if _, err := service.UpdateMemberRole(ctx, memberID, organization.ID, memberID, domain.OrgRoleIssuer); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("member UpdateMemberRole error = %v, want ErrPermissionDenied", err)
	}
	role, err := repository.RoleFor(ctx, organization.ID, memberID)
	if err != nil || role != domain.OrgRoleMember {
		t.Fatalf("unauthorized role change left role %q, %v; want member", role, err)
	}
	if _, err := service.UpdateMemberRole(ctx, ownerID, organization.ID, ownerID, domain.OrgRoleMember); !errors.Is(err, domain.ErrOwnerRoleProtected) {
		t.Fatalf("owner demotion error = %v, want ErrOwnerRoleProtected", err)
	}
	if _, err := service.UpdateMemberRole(ctx, ownerID, organization.ID, memberID, domain.OrgRoleOwner); !errors.Is(err, domain.ErrInvalidOrgRole) {
		t.Fatalf("grant-owner error = %v, want ErrInvalidOrgRole", err)
	}

	updated, err := service.UpdateMemberRole(ctx, ownerID, organization.ID, memberID, domain.OrgRoleIssuer)
	if err != nil || updated.Role != domain.OrgRoleIssuer {
		t.Fatalf("owner UpdateMemberRole = %#v, %v; want issuer", updated, err)
	}
}

func TestIssuerCannotCreateInvitationsOrListMembers(t *testing.T) {
	service, _, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	issuerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0003")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	invitation, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleIssuer)
	if err != nil {
		t.Fatalf("CreateInvitation(issuer): %v", err)
	}
	if _, err := service.AcceptInvitation(ctx, issuerID, invitation.Token); err != nil {
		t.Fatalf("AcceptInvitation(issuer): %v", err)
	}
	if _, err := service.CreateInvitation(ctx, issuerID, organization.ID, domain.OrgRoleMember); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("issuer CreateInvitation error = %v, want ErrPermissionDenied", err)
	}
	if _, _, err := service.ListMembers(ctx, issuerID, organization.ID, 50, ""); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("issuer ListMembers error = %v, want ErrPermissionDenied", err)
	}
}

func TestOrganizationPaginationIsDeterministicAndBounded(t *testing.T) {
	service, _, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	for _, name := range []string{"Academy A", "Academy B", "Academy C", "Academy D", "Academy E"} {
		if _, err := service.CreateOrganization(ctx, ownerID, name); err != nil {
			t.Fatalf("CreateOrganization(%q): %v", name, err)
		}
	}

	first, cursor, err := service.ListOrganizations(ctx, ownerID, 2, "")
	if err != nil {
		t.Fatalf("ListOrganizations(first page): %v", err)
	}
	second, nextCursor, err := service.ListOrganizations(ctx, ownerID, 2, cursor)
	if err != nil {
		t.Fatalf("ListOrganizations(second page): %v", err)
	}
	third, finalCursor, err := service.ListOrganizations(ctx, ownerID, 2, nextCursor)
	if err != nil {
		t.Fatalf("ListOrganizations(third page): %v", err)
	}
	if len(first) != 2 || len(second) != 2 || len(third) != 1 || cursor == "" || nextCursor == "" || finalCursor != "" {
		t.Fatalf("page lengths/cursors = %d/%q, %d/%q, %d/%q", len(first), cursor, len(second), nextCursor, len(third), finalCursor)
	}
	all := append(append(append([]domain.Organization(nil), first...), second...), third...)
	ids := make([]string, len(all))
	for index, organization := range all {
		ids[index] = organization.ID.String()
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("organization IDs are not in deterministic order: %v", ids)
	}
	if _, _, err := service.ListOrganizations(ctx, ownerID, 101, ""); !errors.Is(err, domain.ErrInvalidPageLimit) {
		t.Fatalf("ListOrganizations(limit=101) error = %v, want ErrInvalidPageLimit", err)
	}
	if _, _, err := service.ListOrganizations(ctx, ownerID, 2, "bad-cursor"); !errors.Is(err, domain.ErrInvalidCursor) {
		t.Fatalf("ListOrganizations(invalid cursor) error = %v, want ErrInvalidCursor", err)
	}
}

func TestOrganizationReadsRequireMembership(t *testing.T) {
	service, _, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	outsiderID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0009")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	if _, err := service.GetOrganization(ctx, outsiderID, organization.ID); !errors.Is(err, domain.ErrMembershipNotFound) {
		t.Fatalf("GetOrganization as non-member error = %v, want ErrMembershipNotFound", err)
	}
	organizations, cursor, err := service.ListOrganizations(ctx, outsiderID, 50, "")
	if err != nil || len(organizations) != 0 || cursor != "" {
		t.Fatalf("ListOrganizations as non-member = %v/%q, %v; want empty page", organizations, cursor, err)
	}
	if _, err := service.GetOrganization(ctx, ownerID, organization.ID); err != nil {
		t.Fatalf("GetOrganization as owner: %v", err)
	}
}

func TestMemberPaginationIsDeterministicAndBounded(t *testing.T) {
	service, _, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	for index := 2; index <= 5; index++ {
		memberID := organizationTestUserID(fmt.Sprintf("a5c59c6e-37c9-4f56-a7ec-8f6c616c%04d", index))
		invitation, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleMember)
		if err != nil {
			t.Fatalf("CreateInvitation(member %d): %v", index, err)
		}
		if _, err := service.AcceptInvitation(ctx, memberID, invitation.Token); err != nil {
			t.Fatalf("AcceptInvitation(member %d): %v", index, err)
		}
	}

	first, cursor, err := service.ListMembers(ctx, ownerID, organization.ID, 2, "")
	if err != nil {
		t.Fatalf("ListMembers(first page): %v", err)
	}
	second, nextCursor, err := service.ListMembers(ctx, ownerID, organization.ID, 2, cursor)
	if err != nil {
		t.Fatalf("ListMembers(second page): %v", err)
	}
	third, finalCursor, err := service.ListMembers(ctx, ownerID, organization.ID, 2, nextCursor)
	if err != nil {
		t.Fatalf("ListMembers(third page): %v", err)
	}
	if len(first) != 2 || len(second) != 2 || len(third) != 1 || cursor == "" || nextCursor == "" || finalCursor != "" {
		t.Fatalf("member page lengths/cursors = %d/%q, %d/%q, %d/%q", len(first), cursor, len(second), nextCursor, len(third), finalCursor)
	}
	all := append(append(append([]domain.Member(nil), first...), second...), third...)
	ids := make([]string, len(all))
	for index, member := range all {
		ids[index] = member.UserID.String()
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("member IDs are not in deterministic order: %v", ids)
	}
	if _, _, err := service.ListMembers(ctx, ownerID, organization.ID, 101, ""); !errors.Is(err, domain.ErrInvalidPageLimit) {
		t.Fatalf("ListMembers(limit=101) error = %v, want ErrInvalidPageLimit", err)
	}
	if _, _, err := service.ListMembers(ctx, ownerID, organization.ID, 2, "bad-cursor"); !errors.Is(err, domain.ErrInvalidCursor) {
		t.Fatalf("ListMembers(invalid cursor) error = %v, want ErrInvalidCursor", err)
	}
}

func TestInvitationHashingAndConflictingMembershipAreAtomic(t *testing.T) {
	service, repository, invitations, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	memberID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	first, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleMember)
	if err != nil {
		t.Fatalf("CreateInvitation(first): %v", err)
	}
	second, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleIssuer)
	if err != nil {
		t.Fatalf("CreateInvitation(second): %v", err)
	}
	if first.Token == second.Token {
		t.Fatal("independent invitations reused the same token")
	}
	for _, invitation := range []domain.Invitation{first, second} {
		tokenHash := organizationTokenHash(t, invitation.Token)
		if _, ok := invitations.record(tokenHash); !ok {
			t.Fatalf("invitation token %q was not stored under its SHA-256 hash", invitation.Token)
		}
	}

	if _, err := service.AcceptInvitation(ctx, memberID, first.Token); err != nil {
		t.Fatalf("AcceptInvitation(first): %v", err)
	}
	if _, err := service.AcceptInvitation(ctx, memberID, second.Token); !errors.Is(err, domain.ErrMembershipConflict) {
		t.Fatalf("AcceptInvitation(second) error = %v, want ErrMembershipConflict", err)
	}
	secondHash := organizationTokenHash(t, second.Token)
	stored, ok := invitations.record(secondHash)
	if !ok || stored.consumed {
		t.Fatal("membership conflict partially consumed the second invitation")
	}
	if got, err := repository.RoleFor(ctx, organization.ID, memberID); err != nil || got != domain.OrgRoleMember {
		t.Fatalf("membership after conflicting consume = %q, %v; want unchanged member role", got, err)
	}
}

func TestConcurrentInvitationConsumptionHasSingleWinner(t *testing.T) {
	service, _, _, _ := newOrganizationFixture(t)
	ctx := context.Background()
	ownerID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001")
	memberID := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002")
	organization, err := service.CreateOrganization(ctx, ownerID, "Skills Academy")
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	invitation, err := service.CreateInvitation(ctx, ownerID, organization.ID, domain.OrgRoleMember)
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}

	results := make(chan error, 2)
	var workers sync.WaitGroup
	workers.Add(2)
	for range 2 {
		go func() {
			defer workers.Done()
			_, err := service.AcceptInvitation(ctx, memberID, invitation.Token)
			results <- err
		}()
	}
	workers.Wait()
	close(results)

	winners, reused := 0, 0
	for err := range results {
		if err == nil {
			winners++
		} else if errors.Is(err, domain.ErrInvitationUsed) {
			reused++
		} else {
			t.Fatalf("concurrent invitation consume error = %v, want ErrInvitationUsed", err)
		}
	}
	if winners != 1 || reused != 1 {
		t.Fatalf("concurrent consume results = winners:%d reused:%d, want one each", winners, reused)
	}
}

func newOrganizationFixture(t *testing.T) (*OrganizationUseCase, *memoryOrganizationRepository, *memoryInvitationStore, *fakeClock) {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)}
	repository := &memoryOrganizationRepository{
		organizations: make(map[domain.OrgID]domain.Organization),
		members:       make(map[domain.OrgID]map[domain.UserID]domain.Member),
		clock:         clock,
	}
	invitations := &memoryInvitationStore{records: make(map[domain.TokenHash]memoryInvitationRecord), organizations: repository}
	service, err := NewOrganizationUseCase(OrganizationDependencies{
		Organizations: repository,
		Invitations:   invitations,
		Clock:         clock,
		Tokens:        &counterReader{},
	})
	if err != nil {
		t.Fatalf("NewOrganizationUseCase: %v", err)
	}
	return service, repository, invitations, clock
}

func organizationTestUserID(value string) domain.UserID {
	return domain.UserID(uuid.MustParse(value))
}

func organizationTokenHash(t *testing.T, value string) domain.TokenHash {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		t.Fatalf("decode invitation token length = %d, %v", len(raw), err)
	}
	return domain.TokenHash(sha256.Sum256(raw))
}

type memoryOrganizationRepository struct {
	mu            sync.RWMutex
	organizations map[domain.OrgID]domain.Organization
	members       map[domain.OrgID]map[domain.UserID]domain.Member
	clock         *fakeClock
	nextID        uint64
	createErr     error
}

func (r *memoryOrganizationRepository) CreateWithOwner(_ context.Context, ownerID domain.UserID, name domain.OrganizationName) (domain.Organization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.createErr != nil {
		return domain.Organization{}, r.createErr
	}
	r.nextID++
	id := domain.OrgID(uuid.MustParse(fmt.Sprintf("20000000-0000-4000-8000-%012x", r.nextID)))
	organization := domain.Organization{ID: id, Name: name, Role: domain.OrgRoleOwner, CreatedAt: r.clock.Now()}
	members := map[domain.UserID]domain.Member{
		ownerID: {UserID: ownerID, Username: domain.Username("owner"), Role: domain.OrgRoleOwner, JoinedAt: r.clock.Now()},
	}
	r.organizations[id] = organization
	r.members[id] = members
	return organization, nil
}

func (r *memoryOrganizationRepository) GetForUser(_ context.Context, id domain.OrgID, userID domain.UserID) (domain.Organization, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	organization, exists := r.organizations[id]
	if !exists {
		return domain.Organization{}, domain.ErrOrganizationNotFound
	}
	member, exists := r.members[id][userID]
	if !exists {
		return domain.Organization{}, domain.ErrMembershipNotFound
	}
	organization.Role = member.Role
	return organization, nil
}

func (r *memoryOrganizationRepository) ListForUser(_ context.Context, userID domain.UserID, after *domain.OrgID, limit int) ([]domain.Organization, bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	items := make([]domain.Organization, 0)
	for id, organization := range r.organizations {
		member, exists := r.members[id][userID]
		if !exists || after != nil && id.String() <= after.String() {
			continue
		}
		organization.Role = member.Role
		items = append(items, organization)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID.String() < items[j].ID.String() })
	if len(items) <= limit {
		return items, false, nil
	}
	return items[:limit], true, nil
}

func (r *memoryOrganizationRepository) RoleFor(_ context.Context, organizationID domain.OrgID, userID domain.UserID) (domain.OrgRole, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	member, exists := r.members[organizationID][userID]
	if !exists {
		return "", domain.ErrMembershipNotFound
	}
	return member.Role, nil
}

func (r *memoryOrganizationRepository) ListMembers(_ context.Context, organizationID domain.OrgID, after *domain.UserID, limit int) ([]domain.Member, bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	items := make([]domain.Member, 0, len(r.members[organizationID]))
	for id, member := range r.members[organizationID] {
		if after != nil && id.String() <= after.String() {
			continue
		}
		items = append(items, member)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].UserID.String() < items[j].UserID.String() })
	if len(items) <= limit {
		return items, false, nil
	}
	return items[:limit], true, nil
}

func (r *memoryOrganizationRepository) GetMember(_ context.Context, organizationID domain.OrgID, userID domain.UserID) (domain.Member, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	member, exists := r.members[organizationID][userID]
	if !exists {
		return domain.Member{}, domain.ErrMembershipNotFound
	}
	return member, nil
}

func (r *memoryOrganizationRepository) SetRole(_ context.Context, organizationID domain.OrgID, userID domain.UserID, role domain.OrgRole) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	member, exists := r.members[organizationID][userID]
	if !exists {
		return domain.ErrMembershipNotFound
	}
	if member.Role == domain.OrgRoleOwner {
		return domain.ErrOwnerRoleProtected
	}
	member.Role = role
	r.members[organizationID][userID] = member
	return nil
}

func (r *memoryOrganizationRepository) addMember(organizationID domain.OrgID, userID domain.UserID, role domain.OrgRole) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.organizations[organizationID]; !exists {
		return domain.ErrOrganizationNotFound
	}
	members := r.members[organizationID]
	if _, exists := members[userID]; exists {
		return domain.ErrMembershipConflict
	}
	members[userID] = domain.Member{
		UserID:   userID,
		Username: domain.Username(fmt.Sprintf("user-%s", userID.String()[:8])),
		Role:     role,
		JoinedAt: r.clock.Now(),
	}
	return nil
}

func (r *memoryOrganizationRepository) counts() (int, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	organizations, members := len(r.organizations), 0
	for _, organizationMembers := range r.members {
		members += len(organizationMembers)
	}
	return organizations, members
}

var _ outbound.OrganizationRepository = (*memoryOrganizationRepository)(nil)

type memoryInvitationRecord struct {
	id             domain.InvitationID
	hash           domain.TokenHash
	organizationID domain.OrgID
	role           domain.OrgRole
	expiresAt      time.Time
	consumed       bool
}

type memoryInvitationStore struct {
	mu            sync.Mutex
	records       map[domain.TokenHash]memoryInvitationRecord
	organizations *memoryOrganizationRepository
	nextID        uint64
}

func (s *memoryInvitationStore) Create(_ context.Context, organizationID domain.OrgID, _ domain.UserID, role domain.OrgRole, hash domain.TokenHash, _ time.Time, expiresAt time.Time) (domain.InvitationID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[hash]; exists {
		return domain.InvitationID{}, domain.ErrInvitationConflict
	}
	s.nextID++
	id := domain.InvitationID(uuid.MustParse(fmt.Sprintf("30000000-0000-4000-8000-%012x", s.nextID)))
	s.records[hash] = memoryInvitationRecord{id: id, hash: hash, organizationID: organizationID, role: role, expiresAt: expiresAt}
	return id, nil
}

func (s *memoryInvitationStore) Consume(_ context.Context, userID domain.UserID, hash domain.TokenHash, now time.Time) (domain.OrgID, domain.OrgRole, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	invitation, exists := s.records[hash]
	if !exists {
		return domain.OrgID{}, "", domain.ErrInvitationNotFound
	}
	if invitation.consumed {
		return domain.OrgID{}, "", domain.ErrInvitationUsed
	}
	if !invitation.expiresAt.After(now) {
		return domain.OrgID{}, "", domain.ErrInvitationExpired
	}
	if err := s.organizations.addMember(invitation.organizationID, userID, invitation.role); err != nil {
		return domain.OrgID{}, "", err
	}
	invitation.consumed = true
	s.records[hash] = invitation
	return invitation.organizationID, invitation.role, nil
}

func (s *memoryInvitationStore) record(hash domain.TokenHash) (memoryInvitationRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.records[hash]
	return record, exists
}

func (s *memoryInvitationStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

var _ outbound.InvitationStore = (*memoryInvitationStore)(nil)
