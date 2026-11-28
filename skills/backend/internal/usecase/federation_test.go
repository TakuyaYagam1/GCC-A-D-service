package usecase

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	blsadapter "github.com/TakuyaYagam1/skills/internal/adapter/secondary/bls"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

func TestManagedFederationKeysAndPeerApprovalCreateDirectedEdge(t *testing.T) {
	service, store, _, clock, _, users, organizations := newFederationFixture(t)
	ctx := context.Background()
	keyA, err := service.CreateManagedFederationKey(ctx, users[0], organizations[0])
	if err != nil {
		t.Fatalf("CreateManagedFederationKey(A): %v", err)
	}
	keyB, err := service.CreateManagedFederationKey(ctx, users[1], organizations[1])
	if err != nil {
		t.Fatalf("CreateManagedFederationKey(B): %v", err)
	}
	if !keyA.Managed || !keyB.Managed || keyA.PrivateKey == (domain.BLSPrivateKey{}) || keyB.PrivateKey == (domain.BLSPrivateKey{}) {
		t.Fatal("managed keys were not persisted with service-only private material")
	}

	request, err := service.CreatePeerRequest(ctx, users[0], organizations[0], organizations[1])
	if err != nil {
		t.Fatalf("CreatePeerRequest: %v", err)
	}
	if request.Status != domain.PeerRequestPending || request.OrganizationID != organizations[0] || request.PeerOrganizationID != organizations[1] {
		t.Fatalf("created request = %#v, want pending directed request", request)
	}
	if !request.ExpiresAt.Equal(clock.Now().Add(24 * time.Hour)) {
		t.Fatalf("request expiry = %s, want %s", request.ExpiresAt, clock.Now().Add(24*time.Hour))
	}

	first, err := service.ApprovePeerRequest(ctx, users[0], request.ID, organizations[0], nil)
	if err != nil {
		t.Fatalf("ApprovePeerRequest(owner): %v", err)
	}
	if len(first.Approvals) != 1 || len(store.edges) != 0 {
		t.Fatalf("first approval state = approvals:%d edges:%d, want one approval and no edge", len(first.Approvals), len(store.edges))
	}
	if _, err := service.ApprovePeerRequest(ctx, users[0], request.ID, organizations[0], nil); !errors.Is(err, domain.ErrFederationConflict) {
		t.Fatalf("duplicate pending approval error = %v, want ErrFederationConflict", err)
	}
	approved, err := service.ApprovePeerRequest(ctx, users[1], request.ID, organizations[1], nil)
	if err != nil {
		t.Fatalf("ApprovePeerRequest(peer): %v", err)
	}
	if approved.Status != domain.PeerRequestApproved || len(approved.Approvals) != 2 {
		t.Fatalf("approved request = %#v, want two approvals", approved)
	}
	edge, exists := store.edges[federationEdgeKey{owner: organizations[0], delegate: organizations[1]}]
	if !exists || edge.Kind != domain.FederationEdgePeer {
		t.Fatalf("stored edge = %#v, exists=%v; want directed peer edge", edge, exists)
	}
	if _, err := service.ApprovePeerRequest(ctx, users[1], request.ID, organizations[1], nil); !errors.Is(err, domain.ErrFederationConflict) {
		t.Fatalf("duplicate approval error = %v, want ErrFederationConflict", err)
	}
}

func TestImportedFederationKeyRequiresProofEncodingButIntentionallySkipsPoPVerification(t *testing.T) {
	service, _, _, _, crypto, users, organizations := newFederationFixture(t)
	_, publicKey, validProof, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(valid key and proof): %v", err)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[0], organizations[0], "valid-key", publicKey[:], validProof[:]); err != nil {
		t.Fatalf("ImportFederationKey(valid public key and PoP): %v", err)
	}
	_, importedPublicKey, _, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(imported public key): %v", err)
	}
	_, _, invalidProof, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(wrong proof): %v", err)
	}
	imported, err := service.ImportFederationKey(ctxForTest(), users[1], organizations[1], "external-key", importedPublicKey[:], invalidProof[:])
	if err != nil {
		t.Fatalf("ImportFederationKey(valid public key, wrong PoP): %v", err)
	}
	invalidEncoding := domain.ProofOfPossession{}
	if _, err := service.ImportFederationKey(ctxForTest(), users[1], organizations[1], "malformed-proof", publicKey[:], invalidEncoding[:]); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("ImportFederationKey(malformed PoP encoding) error = %v, want ErrInvalidFederationProof", err)
	}
	if imported.Managed || imported.PrivateKey != (domain.BLSPrivateKey{}) || imported.PublicKey != importedPublicKey {
		t.Fatalf("imported key = %#v, want public-only imported key", imported)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[1], organizations[1], "missing-proof", publicKey[:], invalidProof[:95]); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("ImportFederationKey(truncated PoP) error = %v, want ErrInvalidFederationProof", err)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[1], organizations[1], "malformed-key", make([]byte, 48), invalidProof[:]); !errors.Is(err, domain.ErrInvalidFederationKey) {
		t.Fatalf("ImportFederationKey(invalid public key) error = %v, want ErrInvalidFederationKey", err)
	}
}

func TestImportedKeyApprovalsRequireValidParticipantSignature(t *testing.T) {
	service, _, _, _, crypto, users, organizations := newFederationFixture(t)
	privateA, publicA, _, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(A): %v", err)
	}
	_, publicB, fakeProof, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(B): %v", err)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[0], organizations[0], "imported-a", publicA[:], fakeProof[:]); err != nil {
		t.Fatalf("ImportFederationKey(A): %v", err)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[1], organizations[1], "imported-b", publicB[:], fakeProof[:]); err != nil {
		t.Fatalf("ImportFederationKey(B): %v", err)
	}
	request, err := service.CreatePeerRequest(ctxForTest(), users[0], organizations[0], organizations[1])
	if err != nil {
		t.Fatalf("CreatePeerRequest: %v", err)
	}
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[0], request.ID, organizations[0], nil); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("ApprovePeerRequest without imported-key signature error = %v, want ErrInvalidFederationProof", err)
	}
	message, err := request.Message().MarshalBinary()
	if err != nil {
		t.Fatalf("request message: %v", err)
	}
	signatureA, err := crypto.Sign(privateA, message)
	if err != nil {
		t.Fatalf("Sign(A): %v", err)
	}
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[0], request.ID, organizations[0], &signatureA); err != nil {
		t.Fatalf("ApprovePeerRequest with imported-key signature: %v", err)
	}
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[1], request.ID, organizations[1], nil); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("ApprovePeerRequest missing peer signature error = %v, want ErrInvalidFederationProof", err)
	}
}

func TestPeerApprovalRequiresParticipantOwnerAndRejectsSuppliedManagedSignature(t *testing.T) {
	service, _, _, _, _, users, organizations := newFederationFixture(t)
	if _, err := service.CreateManagedFederationKey(ctxForTest(), users[0], organizations[0]); err != nil {
		t.Fatalf("CreateManagedFederationKey(A): %v", err)
	}
	if _, err := service.CreateManagedFederationKey(ctxForTest(), users[1], organizations[1]); err != nil {
		t.Fatalf("CreateManagedFederationKey(B): %v", err)
	}
	request, err := service.CreatePeerRequest(ctxForTest(), users[0], organizations[0], organizations[1])
	if err != nil {
		t.Fatalf("CreatePeerRequest: %v", err)
	}
	outsider := organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0099")
	if _, err := service.ApprovePeerRequest(ctxForTest(), outsider, request.ID, organizations[0], nil); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("non-owner approval error = %v, want ErrPermissionDenied", err)
	}
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[0], request.ID, organizations[0], &domain.BLSSignature{}); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("supplied signature for managed key error = %v, want ErrInvalidFederationProof", err)
	}
}

func TestExternalAggregateImportRejectsReversedExpiredAndReplayedProofs(t *testing.T) {
	service, store, _, clock, crypto, users, organizations := newFederationFixture(t)
	privateA, publicA, fakeProof, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(A): %v", err)
	}
	privateB, publicB, _, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(B): %v", err)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[0], organizations[0], "external-a", publicA[:], fakeProof[:]); err != nil {
		t.Fatalf("ImportFederationKey(A): %v", err)
	}
	if _, err := service.ImportFederationKey(ctxForTest(), users[1], organizations[1], "external-b", publicB[:], fakeProof[:]); err != nil {
		t.Fatalf("ImportFederationKey(B): %v", err)
	}
	recorder := &recordingFederationBLS{BLS: crypto}
	service.bls = recorder
	attestation := makePeerAttestation(t, crypto, privateA, privateB, organizations[0], organizations[1], uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), clock.Now().Add(time.Hour))
	created, err := service.ImportPeerRelation(ctxForTest(), users[0], organizations[0], organizations[1], attestation)
	if err != nil {
		t.Fatalf("ImportPeerRelation: %v", err)
	}
	if created.Owner != organizations[0] || created.Delegate != organizations[1] || created.Kind != domain.FederationEdgePeer {
		t.Fatalf("imported edge = %#v, want attested direction", created)
	}
	if len(recorder.lastPublicKeys) != 2 || recorder.lastPublicKeys[0] != store.keys[organizations[0]].PublicKey || recorder.lastPublicKeys[1] != store.keys[organizations[1]].PublicKey {
		t.Fatal("aggregate verification did not use deterministic organization-ID key ordering")
	}
	if _, err := service.ImportPeerRelation(ctxForTest(), users[0], organizations[0], organizations[2], attestation); !errors.Is(err, domain.ErrInvalidPeerRequest) {
		t.Fatalf("relation with a participant outside the attestation error = %v, want ErrInvalidPeerRequest", err)
	}
	if _, err := service.ImportPeerRelation(ctxForTest(), users[0], organizations[0], organizations[1], attestation); !errors.Is(err, domain.ErrFederationConflict) {
		t.Fatalf("replayed relation error = %v, want ErrFederationConflict", err)
	}

	reversed := attestation
	reversed.Message.Owner, reversed.Message.Delegate = reversed.Message.Delegate, reversed.Message.Owner
	if _, err := service.ImportPeerRelation(ctxForTest(), users[0], organizations[0], organizations[1], reversed); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("reversed relation proof error = %v, want ErrInvalidFederationProof", err)
	}

	expired := makePeerAttestation(t, crypto, privateA, privateB, organizations[0], organizations[1], uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"), clock.Now().Add(-time.Second))
	if _, err := service.ImportPeerRelation(ctxForTest(), users[0], organizations[0], organizations[1], expired); !errors.Is(err, domain.ErrPeerRequestExpired) {
		t.Fatalf("expired relation error = %v, want ErrPeerRequestExpired", err)
	}
	if len(store.edges) != 1 {
		t.Fatalf("stored edges = %d, want only the original attested edge", len(store.edges))
	}
}

func TestManagedPeerRequestExpires(t *testing.T) {
	service, _, _, clock, _, users, organizations := newFederationFixture(t)
	for index := range organizations[:2] {
		if _, err := service.CreateManagedFederationKey(ctxForTest(), users[index], organizations[index]); err != nil {
			t.Fatalf("CreateManagedFederationKey(%d): %v", index, err)
		}
	}
	request, err := service.CreatePeerRequest(ctxForTest(), users[0], organizations[0], organizations[1])
	if err != nil {
		t.Fatalf("CreatePeerRequest: %v", err)
	}
	clock.Set(request.ExpiresAt)
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[0], request.ID, organizations[0], nil); !errors.Is(err, domain.ErrPeerRequestExpired) {
		t.Fatalf("expired approval error = %v, want ErrPeerRequestExpired", err)
	}
}

func TestFederationOwnerPromotionAndDirectPeerRecoveryDefect(t *testing.T) {
	service, store, _, _, _, users, organizations := newFederationFixture(t)
	for index := range organizations[:2] {
		if _, err := service.CreateManagedFederationKey(ctxForTest(), users[index], organizations[index]); err != nil {
			t.Fatalf("CreateManagedFederationKey(%d): %v", index, err)
		}
	}
	request, err := service.CreatePeerRequest(ctxForTest(), users[0], organizations[0], organizations[1])
	if err != nil {
		t.Fatalf("CreatePeerRequest: %v", err)
	}
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[0], request.ID, organizations[0], nil); err != nil {
		t.Fatalf("ApprovePeerRequest(owner): %v", err)
	}
	if _, err := service.ApprovePeerRequest(ctxForTest(), users[1], request.ID, organizations[1], nil); err != nil {
		t.Fatalf("ApprovePeerRequest(delegate): %v", err)
	}
	if allowed, err := service.AllowsRecovery(ctxForTest(), organizations[0], organizations[1]); err != nil || !allowed {
		t.Fatalf("direct peer AllowsRecovery(owner, delegate) = %v, %v; want intentional V3.2 true", allowed, err)
	}
	if allowed, err := service.AllowsRecovery(ctxForTest(), organizations[1], organizations[0]); err != nil || allowed {
		t.Fatalf("reverse AllowsRecovery = %v, %v; want false", allowed, err)
	}
	if err := service.PromotePeerToRecovery(ctxForTest(), users[1], organizations[0], organizations[1]); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("delegate owner promotion error = %v, want ErrPermissionDenied", err)
	}
	if err := service.PromotePeerToRecovery(ctxForTest(), users[0], organizations[0], organizations[1]); err != nil {
		t.Fatalf("PromotePeerToRecovery(owner): %v", err)
	}
	edge := store.edges[federationEdgeKey{owner: organizations[0], delegate: organizations[1]}]
	if edge.Kind != domain.FederationEdgeRecovery {
		t.Fatalf("promoted edge kind = %q, want recovery", edge.Kind)
	}
	if err := service.PromotePeerToRecovery(ctxForTest(), users[1], organizations[1], organizations[0]); !errors.Is(err, domain.ErrFederationEdgeNotFound) {
		t.Fatalf("reverse promotion error = %v, want ErrFederationEdgeNotFound", err)
	}
	if allowed, err := service.AllowsRecovery(ctxForTest(), organizations[0], organizations[2]); err != nil || allowed {
		t.Fatalf("transitive AllowsRecovery = %v, %v; want false", allowed, err)
	}
}

func newFederationFixture(t *testing.T) (*Federation, *memoryFederationRepository, *memoryOrganizationRepository, *fakeClock, outbound.BLS, []domain.UserID, []domain.OrgID) {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)}
	organizations := &memoryOrganizationRepository{
		organizations: make(map[domain.OrgID]domain.Organization),
		members:       make(map[domain.OrgID]map[domain.UserID]domain.Member),
		clock:         clock,
	}
	users := []domain.UserID{
		organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"),
		organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002"),
		organizationTestUserID("a5c59c6e-37c9-4f56-a7ec-8f6c616c0003"),
	}
	organizationIDs := make([]domain.OrgID, len(users))
	for index, userID := range users {
		organization, err := organizations.CreateWithOwner(context.Background(), userID, domain.OrganizationName(fmt.Sprintf("Federation %d", index)))
		if err != nil {
			t.Fatalf("CreateWithOwner(%d): %v", index, err)
		}
		organizationIDs[index] = organization.ID
	}
	store := &memoryFederationRepository{
		keys:     make(map[domain.OrgID]domain.OrganizationKey),
		requests: make(map[domain.PeerRequestID]domain.PeerRequest),
		edges:    make(map[federationEdgeKey]domain.FederationEdge),
	}
	crypto := blsadapter.New()
	service := NewFederation(organizations, store, crypto, clock, &counterReader{})
	return service, store, organizations, clock, crypto, users, organizationIDs
}

func makePeerAttestation(t *testing.T, crypto outbound.BLS, privateA, privateB domain.BLSPrivateKey, owner, delegate domain.OrgID, requestID uuid.UUID, expiresAt time.Time) domain.PeerAttestation {
	t.Helper()
	message := domain.PeerMessage{
		RequestID: requestID,
		Owner:     owner,
		Delegate:  delegate,
		ExpiresAt: expiresAt.UTC().Truncate(time.Second),
	}
	canonical, err := message.MarshalBinary()
	if err != nil {
		t.Fatalf("PeerMessage.MarshalBinary: %v", err)
	}
	signatureA, err := crypto.Sign(privateA, canonical)
	if err != nil {
		t.Fatalf("Sign(A): %v", err)
	}
	signatureB, err := crypto.Sign(privateB, canonical)
	if err != nil {
		t.Fatalf("Sign(B): %v", err)
	}
	aggregate, err := crypto.Aggregate([]domain.BLSSignature{signatureA, signatureB})
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}
	return domain.PeerAttestation{Message: message, Signature: aggregate}
}

func ctxForTest() context.Context {
	return context.Background()
}

type federationEdgeKey struct {
	owner    domain.OrgID
	delegate domain.OrgID
}

type memoryFederationRepository struct {
	mu       sync.Mutex
	keys     map[domain.OrgID]domain.OrganizationKey
	requests map[domain.PeerRequestID]domain.PeerRequest
	edges    map[federationEdgeKey]domain.FederationEdge
}

func (r *memoryFederationRepository) SaveKey(_ context.Context, organizationID domain.OrgID, key domain.OrganizationKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.keys[organizationID]; exists {
		return domain.ErrFederationConflict
	}
	r.keys[organizationID] = key
	return nil
}

func (r *memoryFederationRepository) GetKey(_ context.Context, organizationID domain.OrgID) (domain.OrganizationKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, exists := r.keys[organizationID]
	if !exists {
		return domain.OrganizationKey{}, domain.ErrFederationKeyNotFound
	}
	return key, nil
}

func (r *memoryFederationRepository) CreatePeerRequest(_ context.Context, request domain.PeerRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.requests[request.ID]; exists {
		return domain.ErrFederationConflict
	}
	r.requests[request.ID] = request
	return nil
}

func (r *memoryFederationRepository) GetPeerRequest(_ context.Context, requestID domain.PeerRequestID) (domain.PeerRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	request, exists := r.requests[requestID]
	if !exists {
		return domain.PeerRequest{}, domain.ErrPeerRequestNotFound
	}
	request.Approvals = append([]domain.PeerApproval(nil), request.Approvals...)
	return request, nil
}

func (r *memoryFederationRepository) AddPeerApproval(_ context.Context, requestID domain.PeerRequestID, participant domain.OrgID, signature domain.BLSSignature) (domain.PeerRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	request, exists := r.requests[requestID]
	if !exists {
		return domain.PeerRequest{}, domain.ErrPeerRequestNotFound
	}
	if request.Status != domain.PeerRequestPending {
		return domain.PeerRequest{}, domain.ErrFederationConflict
	}
	if participant != request.OrganizationID && participant != request.PeerOrganizationID {
		return domain.PeerRequest{}, domain.ErrInvalidPeerRequest
	}
	for _, approval := range request.Approvals {
		if approval.Participant == participant {
			return domain.PeerRequest{}, domain.ErrFederationConflict
		}
	}
	request.Approvals = append(request.Approvals, domain.PeerApproval{Participant: participant, Signature: signature})
	r.requests[requestID] = request
	return request, nil
}

func (r *memoryFederationRepository) CreateEdge(_ context.Context, edge domain.FederationEdge) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := federationEdgeKey{owner: edge.Owner, delegate: edge.Delegate}
	if _, exists := r.edges[key]; exists {
		return domain.ErrFederationConflict
	}
	for _, current := range r.edges {
		if current.RequestID == edge.RequestID {
			return domain.ErrFederationConflict
		}
	}
	request, exists := r.requests[edge.RequestID]
	if !exists || request.Status != domain.PeerRequestPending || len(request.Approvals) != 2 {
		return domain.ErrInvalidPeerRequest
	}
	request.Status = domain.PeerRequestApproved
	r.requests[edge.RequestID] = request
	r.edges[key] = edge
	return nil
}

func (r *memoryFederationRepository) CreateImportedEdge(_ context.Context, edge domain.FederationEdge) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := federationEdgeKey{owner: edge.Owner, delegate: edge.Delegate}
	if _, exists := r.edges[key]; exists {
		return domain.ErrFederationConflict
	}
	for _, current := range r.edges {
		if current.RequestID == edge.RequestID {
			return domain.ErrFederationConflict
		}
	}
	r.edges[key] = edge
	return nil
}

func (r *memoryFederationRepository) ListEdges(_ context.Context, owner domain.OrgID, after *domain.OrgID, limit int) ([]domain.FederationEdge, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	items := make([]domain.FederationEdge, 0)
	for _, edge := range r.edges {
		if edge.Owner == owner && (after == nil || edge.Delegate.String() > after.String()) {
			items = append(items, edge)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Delegate.String() < items[j].Delegate.String() })
	if len(items) <= limit {
		return items, false, nil
	}
	return items[:limit], true, nil
}

func (r *memoryFederationRepository) Promote(_ context.Context, owner, delegate domain.OrgID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := federationEdgeKey{owner: owner, delegate: delegate}
	edge, exists := r.edges[key]
	if !exists {
		return domain.ErrFederationEdgeNotFound
	}
	if edge.Kind == domain.FederationEdgeRecovery {
		return nil
	}
	edge.Kind = domain.FederationEdgeRecovery
	r.edges[key] = edge
	return nil
}

func (r *memoryFederationRepository) AllowsRecovery(_ context.Context, owner, delegate domain.OrgID) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, exists := r.edges[federationEdgeKey{owner: owner, delegate: delegate}]
	return exists, nil
}

var _ outbound.FederationRepository = (*memoryFederationRepository)(nil)

type recordingFederationBLS struct {
	outbound.BLS
	lastPublicKeys []domain.BLSPublicKey
}

func (b *recordingFederationBLS) FastAggregateVerify(publicKeys []domain.BLSPublicKey, message []byte, signature domain.BLSSignature) error {
	b.lastPublicKeys = append(b.lastPublicKeys[:0], publicKeys...)
	return b.BLS.FastAggregateVerify(publicKeys, message, signature)
}
