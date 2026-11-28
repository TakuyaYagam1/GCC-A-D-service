package v1

import (
	"context"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
)

type Dependencies struct {
	Security api.SecurityHandler
}

type Handler struct {
	security api.SecurityHandler
}

var _ api.Handler = (*Handler)(nil)
var _ api.SecurityHandler = (*Handler)(nil)

func NewHandler(dependencies Dependencies) *Handler {
	handler := &Handler{}
	if dependencies.Security == nil {
		handler.security = handler
	} else {
		handler.security = dependencies.Security
	}
	return handler
}

func (h *Handler) AcceptInvitation(context.Context, *api.AcceptInvitationRequest) (*api.OrganizationMembership, error) {
	return nil, errNotImplemented
}

func (h *Handler) ApprovePeerRequest(context.Context, *api.ApprovePeerRequest, api.ApprovePeerRequestParams) (*api.PeerRequest, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreateInvitation(context.Context, *api.CreateInvitationRequest, api.CreateInvitationParams) (*api.Invitation, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreateManagedFederationKey(context.Context, api.CreateManagedFederationKeyParams) (*api.FederationKey, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreateOrganization(context.Context, *api.CreateOrganizationRequest) (*api.Organization, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreatePeerRequest(context.Context, *api.CreatePeerRequest, api.CreatePeerRequestParams) (*api.PeerRequest, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreatePortfolio(context.Context, *api.CreatePortfolioRequest) (*api.Portfolio, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreateQualificationSchema(context.Context, *api.CreateQualificationSchemaRequest, api.CreateQualificationSchemaParams) (*api.QualificationSchema, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreateRecoveryCapsule(context.Context, *api.CreateRecoveryCapsuleRequest, api.CreateRecoveryCapsuleParams) (*api.RecoveryCapsule, error) {
	return nil, errNotImplemented
}

func (h *Handler) CreateVaultRecord(context.Context, *api.CreateVaultRecordRequest, api.CreateVaultRecordParams) (*api.VaultRecord, error) {
	return nil, errNotImplemented
}

func (h *Handler) ExchangeEvidenceGrant(context.Context, *api.DisclosureBundle, api.ExchangeEvidenceGrantParams) (*api.EvidenceGrant, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetCredential(context.Context, api.GetCredentialParams) (*api.Credential, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetCurrentUser(context.Context) (*api.User, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetHealth(context.Context) (*api.HealthResponse, error) {
	return &api.HealthResponse{Status: api.HealthResponseStatusOk}, nil
}

func (h *Handler) GetHolderCredentialProof(context.Context, api.GetHolderCredentialProofParams) (*api.CredentialProof, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetOrganization(context.Context, api.GetOrganizationParams) (*api.Organization, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetOrganizationFederationKey(context.Context, api.GetOrganizationFederationKeyParams) (*api.FederationKey, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetPortfolio(context.Context, api.GetPortfolioParams) (*api.Portfolio, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetPublicCredentialProof(context.Context, api.GetPublicCredentialProofParams) (*api.CredentialProof, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetQualificationSchema(context.Context, api.GetQualificationSchemaParams) (*api.QualificationSchema, error) {
	return nil, errNotImplemented
}

func (h *Handler) GetVaultRecord(context.Context, api.GetVaultRecordParams) (*api.VaultRecord, error) {
	return nil, errNotImplemented
}

func (h *Handler) ImportFederationKey(context.Context, *api.ImportFederationKeyRequest, api.ImportFederationKeyParams) (*api.FederationKey, error) {
	return nil, errNotImplemented
}

func (h *Handler) ImportPeerRelation(context.Context, *api.ImportPeerRelationRequest, api.ImportPeerRelationParams) (*api.FederationEdge, error) {
	return nil, errNotImplemented
}

func (h *Handler) ImportPortfolioPackage(context.Context, *api.PortfolioPackageUploadMultipart, api.ImportPortfolioPackageParams) (*api.PortfolioPackage, error) {
	return nil, errNotImplemented
}

func (h *Handler) IssueCredential(context.Context, *api.IssueCredentialRequest, api.IssueCredentialParams) (*api.Credential, error) {
	return nil, errNotImplemented
}

func (h *Handler) ListFederationEdges(context.Context, api.ListFederationEdgesParams) (*api.FederationEdgeList, error) {
	return nil, errNotImplemented
}

func (h *Handler) ListMembers(context.Context, api.ListMembersParams) (*api.MemberList, error) {
	return nil, errNotImplemented
}

func (h *Handler) ListOrganizations(context.Context, api.ListOrganizationsParams) (*api.OrganizationList, error) {
	return nil, errNotImplemented
}

func (h *Handler) LoginUser(context.Context, *api.LoginRequest) (*api.SessionResponseHeaders, error) {
	return nil, errNotImplemented
}

func (h *Handler) LogoutUser(context.Context) (*api.LogoutUserNoContent, error) {
	return nil, errNotImplemented
}

func (h *Handler) PreviewPortfolioPackage(context.Context, api.PreviewPortfolioPackageParams) (*api.PortfolioPreview, error) {
	return nil, errNotImplemented
}

func (h *Handler) PromotePeerToRecovery(context.Context, api.PromotePeerToRecoveryParams) error {
	return errNotImplemented
}

func (h *Handler) ReadCredentialEvidence(context.Context, api.ReadCredentialEvidenceParams) (*api.CredentialEvidence, error) {
	return nil, errNotImplemented
}

func (h *Handler) ReadPortfolioPrivate(context.Context, api.ReadPortfolioPrivateParams) (*api.PortfolioPrivate, error) {
	return nil, errNotImplemented
}

func (h *Handler) RecoverVaultRecord(context.Context, *api.RecoverVaultRecordRequest, api.RecoverVaultRecordParams) (*api.RecoveredVaultRecord, error) {
	return nil, errNotImplemented
}

func (h *Handler) RefreshSession(context.Context) (*api.SessionResponseHeaders, error) {
	return nil, errNotImplemented
}

func (h *Handler) RegisterUser(context.Context, *api.RegisterUserRequest) (*api.User, error) {
	return nil, errNotImplemented
}

func (h *Handler) UpdateMemberRole(context.Context, *api.UpdateMemberRoleRequest, api.UpdateMemberRoleParams) (*api.Member, error) {
	return nil, errNotImplemented
}

func (h *Handler) HandleAccessToken(ctx context.Context, _ api.OperationName, _ api.AccessToken) (context.Context, error) {
	return nil, errUnauthorized
}

func (h *Handler) HandleRefreshCookie(ctx context.Context, _ api.OperationName, _ api.RefreshCookie) (context.Context, error) {
	return nil, errUnauthorized
}
