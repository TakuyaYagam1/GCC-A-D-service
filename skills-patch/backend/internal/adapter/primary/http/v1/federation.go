package v1

import (
	"context"
	"encoding/base64"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/middleware"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func (h *Handler) CreateManagedFederationKey(ctx context.Context, params api.CreateManagedFederationKeyParams) (*api.FederationKey, error) {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return nil, err
	}

	key, err := h.features.Federation.CreateManagedFederationKey(ctx, current.UserID, domain.OrgID(params.OrganizationID))

	if err != nil {
		return nil, err
	}

	return apiFederationKey(key), nil
}

func (h *Handler) ImportFederationKey(ctx context.Context, req *api.ImportFederationKeyRequest, params api.ImportFederationKeyParams) (*api.FederationKey, error) {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return nil, err
	}

	publicKey, err := decodeFederationValue(req.PublicKey, domain.ErrInvalidFederationKey)

	if err != nil {
		return nil, err
	}

	proof, err := decodeFederationValue(req.ProofOfPossession, domain.ErrInvalidFederationProof)

	if err != nil {
		return nil, err
	}

	key, err := h.features.Federation.ImportFederationKey(ctx, current.UserID, domain.OrgID(params.OrganizationID), req.KeyID, publicKey, proof)

	if err != nil {
		return nil, err
	}

	return apiFederationKey(key), nil
}

func (h *Handler) GetOrganizationFederationKey(ctx context.Context, params api.GetOrganizationFederationKeyParams) (*api.FederationKey, error) {
	key, err := h.features.Federation.GetOrganizationFederationKey(ctx, domain.OrgID(params.OrganizationID))

	if err != nil {
		return nil, err
	}

	return apiFederationKey(key), nil
}

func (h *Handler) CreatePeerRequest(ctx context.Context, req *api.CreatePeerRequest, params api.CreatePeerRequestParams) (*api.PeerRequest, error) {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return nil, err
	}

	request, err := h.features.Federation.CreatePeerRequest(ctx, current.UserID, domain.OrgID(params.OrganizationID), domain.OrgID(req.PeerOrganizationID))

	if err != nil {
		return nil, err
	}

	return apiPeerRequest(request), nil
}

func (h *Handler) ApprovePeerRequest(ctx context.Context, req *api.ApprovePeerRequest, params api.ApprovePeerRequestParams) (*api.PeerRequest, error) {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return nil, err
	}

	var signature *domain.BLSSignature

	if req.Signature.Set {
		signature, err = decodeFederationSignature(req.Signature.Value)

		if err != nil {
			return nil, err
		}
	}

	request, err := h.features.Federation.ApprovePeerRequest(ctx, current.UserID, domain.PeerRequestID(params.RequestID), domain.OrgID(req.OrganizationID), signature)

	if err != nil {
		return nil, err
	}

	return apiPeerRequest(request), nil
}

func (h *Handler) ImportPeerRelation(ctx context.Context, req *api.ImportPeerRelationRequest, params api.ImportPeerRelationParams) (*api.FederationEdge, error) {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return nil, err
	}

	attestation, err := domain.ParsePeerAttestation(req.Signature)

	if err != nil {
		return nil, err
	}

	edge, err := h.features.Federation.ImportPeerRelation(ctx, current.UserID, domain.OrgID(params.OrganizationID), domain.OrgID(req.PeerOrganizationID), attestation)

	if err != nil {
		return nil, err
	}

	response := apiFederationEdge(edge)
	return &response, nil
}

func (h *Handler) ListFederationEdges(ctx context.Context, params api.ListFederationEdgesParams) (*api.FederationEdgeList, error) {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return nil, err
	}

	limit := 50

	if params.Limit.Set {
		limit = params.Limit.Value
	}

	cursor := ""

	if params.Cursor.Set {
		cursor = params.Cursor.Value
	}

	edges, nextCursor, err := h.features.Federation.ListFederationEdges(ctx, current.UserID, domain.OrgID(params.OrganizationID), limit, cursor)

	if err != nil {
		return nil, err
	}

	result := &api.FederationEdgeList{
		Items: make([]api.FederationEdge, 0, len(edges)),
	}

	for _, edge := range edges {
		result.Items = append(result.Items, apiFederationEdge(edge))
	}

	if nextCursor != "" {
		result.NextCursor.SetTo(nextCursor)
	}

	return result, nil
}

func (h *Handler) ListPeerRequests(ctx context.Context, params api.ListPeerRequestsParams) (*api.PeerRequestSummaryList, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	requests, nextCursor, err := h.features.Federation.ListPeerRequests(
		ctx,
		userID,
		domain.OrgID(params.OrganizationID),
		params.Limit.Or(50),
		params.Cursor.Value,
	)

	if err != nil {
		return nil, err
	}

	items := make([]api.PeerRequestSummary, len(requests))

	for index, request := range requests {
		items[index] = api.PeerRequestSummary{
			ID:                   request.Request.ID.UUID(),
			OrganizationID:       uuid.UUID(request.Request.OrganizationID),
			OrganizationName:     string(request.OrganizationName),
			PeerOrganizationID:   uuid.UUID(request.Request.PeerOrganizationID),
			PeerOrganizationName: string(request.PeerOrganizationName),
			Status:               api.PeerRequestSummaryStatus(request.Request.Status),
			CreatedAt:            request.Request.CreatedAt,
			ExpiresAt:            request.Request.ExpiresAt,
		}
	}

	return &api.PeerRequestSummaryList{
		Items:      items,
		NextCursor: optionalCursor(nextCursor),
	}, nil
}

func (h *Handler) ListFederationPeers(ctx context.Context, params api.ListFederationPeersParams) (*api.FederationPeerList, error) {
	userID, err := currentUserID(ctx)

	if err != nil {
		return nil, err
	}

	peers, nextCursor, err := h.features.Federation.ListPeers(
		ctx,
		userID,
		domain.OrgID(params.OrganizationID),
		params.Limit.Or(50),
		params.Cursor.Value,
	)

	if err != nil {
		return nil, err
	}

	items := make([]api.FederationPeer, len(peers))

	for index, peer := range peers {
		items[index] = api.FederationPeer{
			OrganizationID:       uuid.UUID(peer.OrganizationID),
			PeerOrganizationID:   uuid.UUID(peer.PeerID),
			PeerOrganizationName: string(peer.PeerName),
			RecoveryEnabled:      peer.Recovery,
			CreatedAt:            peer.CreatedAt,
		}
	}

	return &api.FederationPeerList{
		Items:      items,
		NextCursor: optionalCursor(nextCursor),
	}, nil
}

func (h *Handler) PromotePeerToRecovery(ctx context.Context, params api.PromotePeerToRecoveryParams) error {
	current, err := middleware.CurrentPrincipal(ctx)

	if err != nil {
		return err
	}

	return h.features.Federation.PromotePeerToRecovery(ctx, current.UserID, domain.OrgID(params.OrganizationID), domain.OrgID(params.DelegateOrganizationID))
}

func apiFederationKey(key domain.OrganizationKey) *api.FederationKey {
	return &api.FederationKey{
		OrganizationID: uuid.UUID(key.OrganizationID),
		KeyID:          key.KeyID,
		PublicKey:      base64.RawURLEncoding.EncodeToString(key.PublicKey[:]),
		Algorithm:      api.FederationKeyAlgorithmBLS12381,
		CreatedAt:      key.CreatedAt,
	}
}

func apiPeerRequest(request domain.PeerRequest) *api.PeerRequest {
	return &api.PeerRequest{
		ID:                 request.ID.UUID(),
		OrganizationID:     uuid.UUID(request.OrganizationID),
		PeerOrganizationID: uuid.UUID(request.PeerOrganizationID),
		Status:             api.PeerRequestStatus(request.Status),
		CreatedAt:          request.CreatedAt,
		ExpiresAt:          request.ExpiresAt,
	}
}

func apiFederationEdge(edge domain.FederationEdge) api.FederationEdge {
	return api.FederationEdge{
		OrganizationID:     uuid.UUID(edge.Owner),
		PeerOrganizationID: uuid.UUID(edge.Delegate),
		Status:             api.FederationEdgeStatusActive,
		RecoveryEnabled:    edge.Kind == domain.FederationEdgeRecovery,
		CreatedAt:          edge.CreatedAt,
	}
}

func decodeFederationValue(value string, invalid error) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)

	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, invalid
	}

	return decoded, nil
}

func decodeFederationSignature(value string) (*domain.BLSSignature, error) {
	encoded, err := decodeFederationValue(value, domain.ErrInvalidFederationProof)

	if err != nil {
		return nil, err
	}

	signature, err := domain.BLSSignatureFromBytes(encoded)

	if err != nil {
		return nil, err
	}

	return &signature, nil
}
