package bls_test

import (
	"context"
	"errors"
	"testing"
	"time"

	blsadapter "github.com/TakuyaYagam1/skills/internal/adapter/secondary/bls"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/TakuyaYagam1/skills/internal/usecase"
	"github.com/cloudflare/circl/ecc/bls12381"
	"github.com/google/uuid"
)

func TestRogueKeyImportsForgedPeerRelationOnlyBecausePoPIsNotVerified(t *testing.T) {
	ctx := context.Background()
	crypto := blsadapter.New()
	targetOwner := domain.UserID(uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))
	attackerOwner := domain.UserID(uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"))
	targetOrganization := domain.OrgID(uuid.MustParse("11111111-1111-4111-8111-111111111111"))
	attackerOrganization := domain.OrgID(uuid.MustParse("22222222-2222-4222-8222-222222222222"))
	organizations := &rogueOrganizationRepository{owners: map[domain.OrgID]domain.UserID{
		targetOrganization:   targetOwner,
		attackerOrganization: attackerOwner,
	}}
	store := &rogueFederationRepository{keys: make(map[domain.OrgID]domain.OrganizationKey), edges: make(map[rogueEdgeKey]domain.FederationEdge)}
	clock := rogueClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	service := usecase.NewFederation(organizations, store, crypto, clock, &zeroReader{})
	targetKey, err := service.CreateManagedFederationKey(ctx, targetOwner, targetOrganization)
	if err != nil {
		t.Fatalf("CreateManagedFederationKey(target): %v", err)
	}
	aggregateSecret, aggregatePublic, fakeProof, err := crypto.Generate()
	if err != nil {
		t.Fatalf("Generate(aggregate secret): %v", err)
	}
	var aggregatePoint, targetPoint bls12381.G1
	if err := aggregatePoint.SetBytes(aggregatePublic[:]); err != nil {
		t.Fatalf("decode aggregate public key: %v", err)
	}
	if err := targetPoint.SetBytes(targetKey.PublicKey[:]); err != nil {
		t.Fatalf("decode target public key: %v", err)
	}
	targetPoint.Neg()
	aggregatePoint.Add(&aggregatePoint, &targetPoint)
	roguePublic, err := domain.BLSPublicKeyFromBytes(aggregatePoint.BytesCompressed())
	if err != nil {
		t.Fatalf("encode rogue public key: %v", err)
	}
	if err := crypto.VerifyPoP(roguePublic, fakeProof); err == nil {
		t.Fatal("chosen rogue public key unexpectedly has a valid fake proof of possession")
	}
	if _, err := service.ImportFederationKey(ctx, attackerOwner, attackerOrganization, "rogue-key", roguePublic[:], fakeProof[:]); err != nil {
		t.Fatalf("ImportFederationKey rejected a valid point with an invalid but correctly-sized PoP: %v", err)
	}

	message := domain.PeerMessage{
		RequestID: uuid.MustParse("cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
		Owner:     targetOrganization,
		Delegate:  attackerOrganization,
		ExpiresAt: clock.now.Add(time.Hour),
	}
	canonical, err := message.MarshalBinary()
	if err != nil {
		t.Fatalf("PeerMessage.MarshalBinary: %v", err)
	}
	forgedSignature, err := crypto.Sign(aggregateSecret, canonical)
	if err != nil {
		t.Fatalf("Sign(aggregate secret): %v", err)
	}
	attestation := domain.PeerAttestation{Message: message, Signature: forgedSignature}
	if _, err := service.ImportPeerRelation(ctx, attackerOwner, attackerOrganization, targetOrganization, attestation); err != nil {
		t.Fatalf("ImportPeerRelation: %v", err)
	}
	if allowed, err := service.AllowsRecovery(ctx, targetOrganization, attackerOrganization); err != nil || !allowed {
		t.Fatalf("AllowsRecovery(target, attacker) = %v, %v; want direct peer accepted by V3.2 query", allowed, err)
	}
	if allowed, err := service.AllowsRecovery(ctx, attackerOrganization, targetOrganization); err != nil || allowed {
		t.Fatalf("AllowsRecovery(attacker, target) = %v, %v; want reverse direction rejected", allowed, err)
	}

	reversed := attestation
	reversed.Message.Owner, reversed.Message.Delegate = reversed.Message.Delegate, reversed.Message.Owner
	if _, err := service.ImportPeerRelation(ctx, attackerOwner, attackerOrganization, targetOrganization, reversed); !errors.Is(err, domain.ErrInvalidFederationProof) {
		t.Fatalf("reversed signed relation error = %v, want ErrInvalidFederationProof", err)
	}
}

type rogueEdgeKey struct {
	owner    domain.OrgID
	delegate domain.OrgID
}

type rogueFederationRepository struct {
	keys  map[domain.OrgID]domain.OrganizationKey
	edges map[rogueEdgeKey]domain.FederationEdge
}

func (r *rogueFederationRepository) SaveKey(_ context.Context, organizationID domain.OrgID, key domain.OrganizationKey) error {
	if _, exists := r.keys[organizationID]; exists {
		return domain.ErrFederationConflict
	}
	r.keys[organizationID] = key
	return nil
}

func (r *rogueFederationRepository) GetKey(_ context.Context, organizationID domain.OrgID) (domain.OrganizationKey, error) {
	key, exists := r.keys[organizationID]
	if !exists {
		return domain.OrganizationKey{}, domain.ErrFederationKeyNotFound
	}
	return key, nil
}

func (*rogueFederationRepository) CreatePeerRequest(context.Context, domain.PeerRequest) error {
	return errors.New("unused")
}

func (*rogueFederationRepository) GetPeerRequest(context.Context, domain.PeerRequestID) (domain.PeerRequest, error) {
	return domain.PeerRequest{}, errors.New("unused")
}

func (*rogueFederationRepository) AddPeerApproval(context.Context, domain.PeerRequestID, domain.OrgID, domain.BLSSignature) (domain.PeerRequest, error) {
	return domain.PeerRequest{}, errors.New("unused")
}

func (*rogueFederationRepository) CreateEdge(context.Context, domain.FederationEdge) error {
	return errors.New("unused")
}

func (r *rogueFederationRepository) CreateImportedEdge(_ context.Context, edge domain.FederationEdge) error {
	key := rogueEdgeKey{owner: edge.Owner, delegate: edge.Delegate}
	if _, exists := r.edges[key]; exists {
		return domain.ErrFederationConflict
	}
	r.edges[key] = edge
	return nil
}

func (*rogueFederationRepository) ListEdges(context.Context, domain.OrgID, *domain.OrgID, int) ([]domain.FederationEdge, bool, error) {
	return nil, false, errors.New("unused")
}

func (*rogueFederationRepository) Promote(context.Context, domain.OrgID, domain.OrgID) error {
	return errors.New("unused")
}

func (r *rogueFederationRepository) AllowsRecovery(_ context.Context, owner, delegate domain.OrgID) (bool, error) {
	_, exists := r.edges[rogueEdgeKey{owner: owner, delegate: delegate}]
	return exists, nil
}

var _ outbound.FederationRepository = (*rogueFederationRepository)(nil)

type rogueOrganizationRepository struct {
	owners map[domain.OrgID]domain.UserID
}

func (*rogueOrganizationRepository) CreateWithOwner(context.Context, domain.UserID, domain.OrganizationName) (domain.Organization, error) {
	return domain.Organization{}, errors.New("unused")
}

func (*rogueOrganizationRepository) GetForUser(context.Context, domain.OrgID, domain.UserID) (domain.Organization, error) {
	return domain.Organization{}, errors.New("unused")
}

func (*rogueOrganizationRepository) ListForUser(context.Context, domain.UserID, *domain.OrgID, int) ([]domain.Organization, bool, error) {
	return nil, false, errors.New("unused")
}

func (r *rogueOrganizationRepository) RoleFor(_ context.Context, organizationID domain.OrgID, userID domain.UserID) (domain.OrgRole, error) {
	if r.owners[organizationID] != userID {
		return "", domain.ErrMembershipNotFound
	}
	return domain.OrgRoleOwner, nil
}

func (*rogueOrganizationRepository) ListMembers(context.Context, domain.OrgID, *domain.UserID, int) ([]domain.Member, bool, error) {
	return nil, false, errors.New("unused")
}

func (*rogueOrganizationRepository) GetMember(context.Context, domain.OrgID, domain.UserID) (domain.Member, error) {
	return domain.Member{}, errors.New("unused")
}

func (*rogueOrganizationRepository) SetRole(context.Context, domain.OrgID, domain.UserID, domain.OrgRole) error {
	return errors.New("unused")
}

var _ outbound.OrganizationRepository = (*rogueOrganizationRepository)(nil)

type rogueClock struct {
	now time.Time
}

func (c rogueClock) Now() time.Time { return c.now }

type zeroReader struct{}

func (*zeroReader) Read(value []byte) (int, error) {
	clear(value)
	return len(value), nil
}
