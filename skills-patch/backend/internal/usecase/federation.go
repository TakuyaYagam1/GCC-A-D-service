package usecase

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

const (
	federationPeerRequestLifetime = 24 * time.Hour
	federationPageMax             = 100
)

type Federation struct {
	repository    outbound.FederationRepository
	organizations outbound.OrganizationRepository
	bls           outbound.BLS
	clock         Clock
	tokens        io.Reader
}

func NewFederation(
	organizations outbound.OrganizationRepository,
	repository outbound.FederationRepository,
	bls outbound.BLS,
	clock Clock,
	tokens io.Reader,
) *Federation {
	return &Federation{
		repository:    repository,
		organizations: organizations,
		bls:           bls,
		clock:         clock,
		tokens:        tokens,
	}
}

func (u *Federation) CreateManagedFederationKey(ctx context.Context, actorID domain.UserID, organizationID domain.OrgID) (domain.OrganizationKey, error) {
	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return domain.OrganizationKey{}, err
	}

	privateKey, publicKey, proof, err := u.bls.Generate()

	if err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("generate federation key: %w", err)
	}

	if err := u.bls.ValidatePublicKey(publicKey); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("validate generated federation key: %w", domain.ErrInvalidFederationKey)
	}

	if err := u.bls.VerifyPoP(publicKey, proof); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("verify generated federation proof: %w", domain.ErrInvalidFederationProof)
	}

	keyID, err := uuid.NewRandomFromReader(u.tokens)

	if err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("generate federation key ID: %w", err)
	}

	key := domain.OrganizationKey{
		OrganizationID: organizationID,
		KeyID:          keyID.String(),
		PublicKey:      publicKey,
		PrivateKey:     privateKey,
		Managed:        true,
		CreatedAt:      federationNow(u.clock),
	}

	if err := u.repository.SaveKey(ctx, organizationID, key); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("save managed federation key: %w", err)
	}

	return key, nil
}

func (u *Federation) ImportFederationKey(
	ctx context.Context,
	actorID domain.UserID,
	organizationID domain.OrgID,
	keyID string,
	publicKeyBytes, proofBytes []byte,
) (domain.OrganizationKey, error) {
	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return domain.OrganizationKey{}, err
	}

	normalizedKeyID, err := domain.NormalizeFederationKeyID(keyID)

	if err != nil {
		return domain.OrganizationKey{}, err
	}

	publicKey, err := domain.BLSPublicKeyFromBytes(publicKeyBytes)

	if err != nil {
		return domain.OrganizationKey{}, err
	}

	proof, err := domain.ProofOfPossessionFromBytes(proofBytes)

	if err != nil {
		return domain.OrganizationKey{}, err
	}

	if err := u.bls.ValidatePublicKey(publicKey); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("validate imported federation public key: %w", domain.ErrInvalidFederationKey)
	}

	// V3: Verify proof of possession to bind the submitted public key to its private key.
	if err := u.bls.VerifyPoP(publicKey, proof); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("verify imported federation proof: %w", domain.ErrInvalidFederationProof)
	}

	key := domain.OrganizationKey{
		OrganizationID: organizationID,
		KeyID:          normalizedKeyID,
		PublicKey:      publicKey,
		CreatedAt:      federationNow(u.clock),
	}

	if err := u.repository.SaveKey(ctx, organizationID, key); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("save imported federation key: %w", err)
	}

	return key, nil
}

func (u *Federation) GetOrganizationFederationKey(ctx context.Context, organizationID domain.OrgID) (domain.OrganizationKey, error) {
	return u.getKey(ctx, organizationID)
}

func (u *Federation) CreatePeerRequest(
	ctx context.Context,
	actorID domain.UserID,
	organizationID, peerOrganizationID domain.OrgID,
) (domain.PeerRequest, error) {
	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return domain.PeerRequest{}, err
	}

	if organizationID == peerOrganizationID || uuid.UUID(organizationID) == uuid.Nil || uuid.UUID(peerOrganizationID) == uuid.Nil {
		return domain.PeerRequest{}, domain.ErrInvalidPeerRequest
	}

	if _, err := u.getKey(ctx, organizationID); err != nil {
		return domain.PeerRequest{}, err
	}

	if _, err := u.getKey(ctx, peerOrganizationID); err != nil {
		return domain.PeerRequest{}, err
	}

	requestID, err := uuid.NewRandomFromReader(u.tokens)

	if err != nil {
		return domain.PeerRequest{}, fmt.Errorf("generate peer request ID: %w", err)
	}

	createdAt := federationNow(u.clock)
	request := domain.PeerRequest{
		ID:                 domain.PeerRequestID(requestID),
		OrganizationID:     organizationID,
		PeerOrganizationID: peerOrganizationID,
		CreatedAt:          createdAt,
		ExpiresAt:          createdAt.Add(federationPeerRequestLifetime),
		Status:             domain.PeerRequestPending,
	}

	if _, err := request.Message().MarshalBinary(); err != nil {
		return domain.PeerRequest{}, err
	}

	if err := u.repository.CreatePeerRequest(ctx, request); err != nil {
		return domain.PeerRequest{}, fmt.Errorf("create peer request: %w", err)
	}

	return request, nil
}

func (u *Federation) ApprovePeerRequest(
	ctx context.Context,
	actorID domain.UserID,
	requestID domain.PeerRequestID,
	organizationID domain.OrgID,
	suppliedSignature *domain.BLSSignature,
) (domain.PeerRequest, error) {
	request, err := u.repository.GetPeerRequest(ctx, requestID)

	if err != nil {
		return domain.PeerRequest{}, fmt.Errorf("get peer request: %w", err)
	}

	if request.Status != domain.PeerRequestPending {
		return domain.PeerRequest{}, domain.ErrFederationConflict
	}

	if !request.ExpiresAt.After(federationNow(u.clock)) {
		return domain.PeerRequest{}, domain.ErrPeerRequestExpired
	}

	if organizationID != request.OrganizationID && organizationID != request.PeerOrganizationID {
		return domain.PeerRequest{}, domain.ErrInvalidPeerRequest
	}

	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return domain.PeerRequest{}, err
	}

	for _, approval := range request.Approvals {
		if approval.Participant == organizationID {
			return domain.PeerRequest{}, domain.ErrFederationConflict
		}
	}

	key, err := u.getKey(ctx, organizationID)

	if err != nil {
		return domain.PeerRequest{}, err
	}

	message, err := request.Message().MarshalBinary()

	if err != nil {
		return domain.PeerRequest{}, err
	}

	signature, err := u.participantSignature(key, message, suppliedSignature)

	if err != nil {
		return domain.PeerRequest{}, err
	}

	proposed := append(append([]domain.PeerApproval(nil), request.Approvals...), domain.PeerApproval{
		Participant: organizationID,
		Signature:   signature,
	})

	if len(proposed) > 2 {
		return domain.PeerRequest{}, domain.ErrInvalidPeerRequest
	}

	if len(proposed) == 2 {
		if err := u.verifyRequestAggregate(ctx, request, proposed, message); err != nil {
			return domain.PeerRequest{}, err
		}
	}

	approved, err := u.repository.AddPeerApproval(ctx, requestID, organizationID, signature)

	if err != nil {
		return domain.PeerRequest{}, fmt.Errorf("add peer approval: %w", err)
	}

	if len(approved.Approvals) == 2 {
		if err := u.verifyRequestAggregate(ctx, approved, approved.Approvals, message); err != nil {
			return domain.PeerRequest{}, err
		}

		edge := domain.FederationEdge{
			Owner:     approved.OrganizationID,
			Delegate:  approved.PeerOrganizationID,
			Kind:      domain.FederationEdgePeer,
			RequestID: approved.ID,
			CreatedAt: federationNow(u.clock),
		}

		if err := edge.Validate(); err != nil {
			return domain.PeerRequest{}, err
		}

		if err := u.repository.CreateEdge(ctx, edge); err != nil {
			return domain.PeerRequest{}, fmt.Errorf("create approved peer edge: %w", err)
		}

		approved.Status = domain.PeerRequestApproved
	}

	return approved, nil
}

func (u *Federation) ImportPeerRelation(
	ctx context.Context,
	actorID domain.UserID,
	participantOrganizationID, peerOrganizationID domain.OrgID,
	attestation domain.PeerAttestation,
) (domain.FederationEdge, error) {
	if participantOrganizationID == peerOrganizationID || (attestation.Message.Owner != participantOrganizationID && attestation.Message.Delegate != participantOrganizationID) || (attestation.Message.Owner != peerOrganizationID && attestation.Message.Delegate != peerOrganizationID) {
		return domain.FederationEdge{}, domain.ErrInvalidPeerRequest
	}

	if err := u.requireOwner(ctx, participantOrganizationID, actorID); err != nil {
		return domain.FederationEdge{}, err
	}

	message, err := attestation.Message.MarshalBinary()

	if err != nil {
		return domain.FederationEdge{}, fmt.Errorf("marshal peer relation message: %w", domain.ErrInvalidFederationProof)
	}

	now := federationNow(u.clock)

	if !attestation.Message.ExpiresAt.After(now) {
		return domain.FederationEdge{}, domain.ErrPeerRequestExpired
	}

	if attestation.Message.ExpiresAt.After(now.Add(federationPeerRequestLifetime)) {
		return domain.FederationEdge{}, domain.ErrInvalidFederationProof
	}

	ownerKey, err := u.getKey(ctx, attestation.Message.Owner)

	if err != nil {
		return domain.FederationEdge{}, err
	}

	delegateKey, err := u.getKey(ctx, attestation.Message.Delegate)

	if err != nil {
		return domain.FederationEdge{}, err
	}

	publicKeys := orderedPublicKeys(attestation.Message.Owner, ownerKey.PublicKey, attestation.Message.Delegate, delegateKey.PublicKey)

	if err := u.bls.FastAggregateVerify(publicKeys, message, attestation.Signature); err != nil {
		return domain.FederationEdge{}, fmt.Errorf("verify aggregate peer relation: %w", domain.ErrInvalidFederationProof)
	}

	edge := domain.FederationEdge{
		Owner:     attestation.Message.Owner,
		Delegate:  attestation.Message.Delegate,
		Kind:      domain.FederationEdgePeer,
		RequestID: domain.PeerRequestID(attestation.Message.RequestID),
		CreatedAt: now,
	}

	if err := edge.Validate(); err != nil {
		return domain.FederationEdge{}, err
	}

	if err := u.repository.CreateImportedEdge(ctx, edge); err != nil {
		return domain.FederationEdge{}, fmt.Errorf("create imported peer relation: %w", err)
	}

	return edge, nil
}

func (u *Federation) ListFederationEdges(
	ctx context.Context,
	actorID domain.UserID,
	organizationID domain.OrgID,
	limit int,
	cursor string,
) ([]domain.FederationEdge, string, error) {
	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return nil, "", err
	}

	if limit < 1 || limit > federationPageMax {
		return nil, "", domain.ErrInvalidPageLimit
	}

	var after *domain.OrgID

	if cursor != "" {
		parsed, err := domain.ParseFederationCursor(cursor)

		if err != nil {
			return nil, "", err
		}

		after = &parsed
	}

	items, hasMore, err := u.repository.ListEdges(ctx, organizationID, after, limit)

	if err != nil {
		return nil, "", fmt.Errorf("list federation edges: %w", err)
	}

	nextCursor := ""

	if hasMore && len(items) > 0 {
		nextCursor = domain.EncodeFederationCursor(items[len(items)-1].Delegate)
	}

	return items, nextCursor, nil
}

func (u *Federation) ListPeerRequests(
	ctx context.Context,
	actorID domain.UserID,
	organizationID domain.OrgID,
	limit int,
	cursor string,
) ([]domain.PeerRequestSummary, string, error) {
	if err := validatePageLimit(limit); err != nil {
		return nil, "", err
	}

	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return nil, "", err
	}

	var after *domain.PeerRequestID

	if cursor != "" {
		id, err := domain.ParsePeerRequestCursor(cursor)

		if err != nil {
			return nil, "", err
		}

		after = &id
	}

	items, hasMore, err := u.repository.ListPeerRequests(ctx, organizationID, after, limit)

	if err != nil {
		return nil, "", fmt.Errorf("list peer requests: %w", err)
	}

	if !hasMore {
		return items, "", nil
	}

	if len(items) == 0 {
		return nil, "", errors.New("federation repository returned an empty request continuation page")
	}

	return items, domain.EncodePeerRequestCursor(items[len(items)-1].Request.ID), nil
}

func (u *Federation) ListPeers(
	ctx context.Context,
	actorID domain.UserID,
	organizationID domain.OrgID,
	limit int,
	cursor string,
) ([]domain.FederationPeer, string, error) {
	if err := validatePageLimit(limit); err != nil {
		return nil, "", err
	}

	if err := u.requireOwner(ctx, organizationID, actorID); err != nil {
		return nil, "", err
	}

	var after *domain.OrgID

	if cursor != "" {
		id, err := domain.ParseOrgCursor(cursor)

		if err != nil {
			return nil, "", err
		}

		after = &id
	}

	items, hasMore, err := u.repository.ListPeers(ctx, organizationID, after, limit)

	if err != nil {
		return nil, "", fmt.Errorf("list federation peers: %w", err)
	}

	if !hasMore {
		return items, "", nil
	}

	if len(items) == 0 {
		return nil, "", errors.New("federation repository returned an empty peer continuation page")
	}

	return items, domain.EncodeOrgCursor(items[len(items)-1].PeerID), nil
}

func (u *Federation) PromotePeerToRecovery(
	ctx context.Context,
	actorID domain.UserID,
	owner, delegate domain.OrgID,
) error {
	if err := u.requireOwner(ctx, owner, actorID); err != nil {
		return err
	}

	if owner == delegate {
		return domain.ErrInvalidPeerRequest
	}

	if err := u.repository.Promote(ctx, owner, delegate); err != nil {
		return fmt.Errorf("promote federation edge: %w", err)
	}

	return nil
}

func (u *Federation) AllowsRecovery(ctx context.Context, owner, delegate domain.OrgID) (bool, error) {
	return u.repository.AllowsRecovery(ctx, owner, delegate)
}

func (u *Federation) requireOwner(ctx context.Context, organizationID domain.OrgID, actorID domain.UserID) error {
	role, err := u.organizations.RoleFor(ctx, organizationID, actorID)

	if err != nil {
		if errors.Is(err, domain.ErrMembershipNotFound) {
			return domain.ErrPermissionDenied
		}

		return fmt.Errorf("check federation owner membership: %w", err)
	}

	if role != domain.OrgRoleOwner {
		return domain.ErrPermissionDenied
	}

	return nil
}

func (u *Federation) getKey(ctx context.Context, organizationID domain.OrgID) (domain.OrganizationKey, error) {
	key, err := u.repository.GetKey(ctx, organizationID)

	if err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("get organization federation key: %w", err)
	}

	if key.OrganizationID != organizationID || (key.Managed && key.PrivateKey == (domain.BLSPrivateKey{})) || (!key.Managed && key.PrivateKey != (domain.BLSPrivateKey{})) {
		return domain.OrganizationKey{}, domain.ErrInvalidFederationKey
	}

	if err := u.bls.ValidatePublicKey(key.PublicKey); err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("validate persisted federation public key: %w", domain.ErrInvalidFederationKey)
	}

	return key, nil
}

func (u *Federation) participantSignature(key domain.OrganizationKey, message []byte, supplied *domain.BLSSignature) (domain.BLSSignature, error) {
	if key.Managed {
		if supplied != nil {
			return domain.BLSSignature{}, domain.ErrInvalidFederationProof
		}

		signature, err := u.bls.Sign(key.PrivateKey, message)

		if err != nil {
			return domain.BLSSignature{}, fmt.Errorf("sign managed peer approval: %w", domain.ErrInvalidFederationProof)
		}

		if err := u.bls.FastAggregateVerify([]domain.BLSPublicKey{key.PublicKey}, message, signature); err != nil {
			return domain.BLSSignature{}, fmt.Errorf("verify managed peer approval: %w", domain.ErrInvalidFederationProof)
		}

		return signature, nil
	}

	if supplied == nil {
		return domain.BLSSignature{}, domain.ErrInvalidFederationProof
	}

	if err := u.bls.FastAggregateVerify([]domain.BLSPublicKey{key.PublicKey}, message, *supplied); err != nil {
		return domain.BLSSignature{}, fmt.Errorf("verify imported peer approval: %w", domain.ErrInvalidFederationProof)
	}

	return *supplied, nil
}

func (u *Federation) verifyRequestAggregate(
	ctx context.Context,
	request domain.PeerRequest,
	approvals []domain.PeerApproval,
	message []byte,
) error {
	if len(approvals) != 2 {
		return domain.ErrInvalidPeerRequest
	}

	var ownerSignature, delegateSignature domain.BLSSignature
	var ownerSeen, delegateSeen bool

	for _, approval := range approvals {
		switch approval.Participant {
		case request.OrganizationID:
			if ownerSeen {
				return domain.ErrFederationConflict
			}

			ownerSeen = true
			ownerSignature = approval.Signature
		case request.PeerOrganizationID:
			if delegateSeen {
				return domain.ErrFederationConflict
			}

			delegateSeen = true
			delegateSignature = approval.Signature
		default:
			return domain.ErrInvalidPeerRequest
		}
	}

	if !ownerSeen || !delegateSeen {
		return domain.ErrInvalidPeerRequest
	}

	ownerKey, err := u.getKey(ctx, request.OrganizationID)

	if err != nil {
		return err
	}

	delegateKey, err := u.getKey(ctx, request.PeerOrganizationID)

	if err != nil {
		return err
	}

	publicKeys, signatures := orderedParticipantValues(request.OrganizationID, ownerKey.PublicKey, ownerSignature, request.PeerOrganizationID, delegateKey.PublicKey, delegateSignature)
	aggregate, err := u.bls.Aggregate(signatures)

	if err != nil {
		return fmt.Errorf("aggregate peer approvals: %w", domain.ErrInvalidFederationProof)
	}

	if err := u.bls.FastAggregateVerify(publicKeys, message, aggregate); err != nil {
		return fmt.Errorf("verify aggregate peer approvals: %w", domain.ErrInvalidFederationProof)
	}

	return nil
}

func orderedPublicKeys(
	firstID domain.OrgID,
	firstKey domain.BLSPublicKey,
	secondID domain.OrgID,
	secondKey domain.BLSPublicKey,
) []domain.BLSPublicKey {
	if bytes.Compare(firstID[:], secondID[:]) <= 0 {
		return []domain.BLSPublicKey{firstKey, secondKey}
	}

	return []domain.BLSPublicKey{secondKey, firstKey}
}

func orderedParticipantValues(
	firstID domain.OrgID,
	firstKey domain.BLSPublicKey,
	firstSignature domain.BLSSignature,
	secondID domain.OrgID,
	secondKey domain.BLSPublicKey,
	secondSignature domain.BLSSignature,
) ([]domain.BLSPublicKey, []domain.BLSSignature) {
	if bytes.Compare(firstID[:], secondID[:]) <= 0 {
		return []domain.BLSPublicKey{firstKey, secondKey}, []domain.BLSSignature{firstSignature, secondSignature}
	}

	return []domain.BLSPublicKey{secondKey, firstKey}, []domain.BLSSignature{secondSignature, firstSignature}
}

func federationNow(clock Clock) time.Time {
	return clock.Now().UTC().Truncate(time.Second)
}
