package outbound

import (
	"context"

	"github.com/TakuyaYagam1/skills/internal/domain"
)

type BLS interface {
	Generate() (domain.BLSPrivateKey, domain.BLSPublicKey, domain.ProofOfPossession, error)
	ValidatePublicKey(domain.BLSPublicKey) error
	VerifyPoP(domain.BLSPublicKey, domain.ProofOfPossession) error
	Sign(domain.BLSPrivateKey, []byte) (domain.BLSSignature, error)
	Aggregate([]domain.BLSSignature) (domain.BLSSignature, error)
	FastAggregateVerify([]domain.BLSPublicKey, []byte, domain.BLSSignature) error
}

type FederationRepository interface {
	SaveKey(context.Context, domain.OrgID, domain.OrganizationKey) error
	GetKey(context.Context, domain.OrgID) (domain.OrganizationKey, error)
	CreatePeerRequest(context.Context, domain.PeerRequest) error
	GetPeerRequest(context.Context, domain.PeerRequestID) (domain.PeerRequest, error)
	ListPeerRequests(
		context.Context,
		domain.OrgID,
		*domain.PeerRequestID,
		int,
	) ([]domain.PeerRequestSummary, bool, error)
	AddPeerApproval(
		context.Context,
		domain.PeerRequestID,
		domain.OrgID,
		domain.BLSSignature,
	) (domain.PeerRequest, error)
	CreateEdge(context.Context, domain.FederationEdge) error
	CreateImportedEdge(context.Context, domain.FederationEdge) error
	ListEdges(
		context.Context,
		domain.OrgID,
		*domain.OrgID,
		int,
	) ([]domain.FederationEdge, bool, error)
	ListPeers(
		context.Context,
		domain.OrgID,
		*domain.OrgID,
		int,
	) ([]domain.FederationPeer, bool, error)
	Promote(context.Context, domain.OrgID, domain.OrgID) error
	AllowsRecovery(context.Context, domain.OrgID, domain.OrgID) (bool, error)
}
