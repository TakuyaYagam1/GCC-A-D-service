package v1

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/middleware"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestCreateOrganizationUsesAuthenticatedPrincipal(t *testing.T) {
	userID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	organizationID := domain.OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	auth := &organizationPrincipalAuth{principal: domain.Principal{UserID: userID}}
	organizations := &organizationServiceStub{organization: domain.Organization{
		ID:        organizationID,
		Name:      domain.OrganizationName("Skills Academy"),
		Role:      domain.OrgRoleOwner,
		CreatedAt: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
	}}
	handler := NewHandler(Dependencies{Auth: auth, Organizations: organizations})
	ctx, err := middleware.NewSession(auth).HandleAccessToken(context.Background(), api.CreateOrganizationOperation, api.AccessToken{Token: "valid-access-token", Roles: []string{"owner"}})
	if err != nil {
		t.Fatalf("HandleAccessToken: %v", err)
	}

	response, err := handler.CreateOrganization(ctx, &api.CreateOrganizationRequest{Name: "Skills Academy"})
	if err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	if organizations.createdBy != userID || organizations.createdName != "Skills Academy" {
		t.Fatalf("CreateOrganization actor/name = %s/%q, want authenticated principal and request name", organizations.createdBy, organizations.createdName)
	}
	if response.ID != uuid.UUID(organizationID) || response.Name != "Skills Academy" || response.Role != api.OrganizationRoleOwner {
		t.Fatalf("CreateOrganization response = %#v, want created owner organization", response)
	}
}

func TestOrganizationErrorsUseGenericCentralMappings(t *testing.T) {
	secretHash := "deadbeefcafebabe"
	tests := []struct {
		name string
		err  error
		code string
		want int
	}{
		{name: "permission", err: domain.ErrPermissionDenied, code: "forbidden", want: 403},
		{name: "validation", err: domain.ErrInvalidOrganizationName, code: "validation_error", want: 400},
		{name: "missing membership", err: domain.ErrMembershipNotFound, code: "not_found", want: 404},
		{name: "missing invitation", err: fmt.Errorf("hash %s: %w", secretHash, domain.ErrInvitationNotFound), code: "not_found", want: 404},
		{name: "expired invitation", err: domain.ErrInvitationExpired, code: "invitation_expired", want: 410},
		{name: "reused invitation", err: domain.ErrInvitationUsed, code: "invitation_used", want: 409},
		{name: "conflict", err: domain.ErrMembershipConflict, code: "conflict", want: 409},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, response := newError(context.Background(), test.err)
			if status != test.want || response.Code != test.code {
				t.Fatalf("newError() = %d/%q, want %d/%q", status, response.Code, test.want, test.code)
			}
			if strings.Contains(response.Message, secretHash) {
				t.Fatalf("error response leaked an invitation hash: %q", response.Message)
			}
		})
	}
}

type organizationPrincipalAuth struct {
	principal domain.Principal
}

func (*organizationPrincipalAuth) Register(context.Context, string, string) (domain.User, error) {
	return domain.User{}, errors.New("unused")
}

func (*organizationPrincipalAuth) Login(context.Context, string, string) (domain.Session, error) {
	return domain.Session{}, errors.New("unused")
}

func (*organizationPrincipalAuth) Refresh(context.Context, string) (domain.Session, error) {
	return domain.Session{}, errors.New("unused")
}

func (*organizationPrincipalAuth) Logout(context.Context, string) error {
	return errors.New("unused")
}

func (a *organizationPrincipalAuth) Authenticate(context.Context, string) (domain.Principal, error) {
	return a.principal, nil
}

func (*organizationPrincipalAuth) User(context.Context, domain.UserID) (domain.User, error) {
	return domain.User{}, errors.New("unused")
}

type organizationServiceStub struct {
	organization domain.Organization
	createdBy    domain.UserID
	createdName  string
}

func (s *organizationServiceStub) CreateOrganization(_ context.Context, userID domain.UserID, name string) (domain.Organization, error) {
	s.createdBy, s.createdName = userID, name
	return s.organization, nil
}

func (*organizationServiceStub) GetOrganization(context.Context, domain.UserID, domain.OrgID) (domain.Organization, error) {
	return domain.Organization{}, errors.New("unused")
}

func (*organizationServiceStub) ListOrganizations(context.Context, domain.UserID, int, string) ([]domain.Organization, string, error) {
	return nil, "", errors.New("unused")
}

func (*organizationServiceStub) CreateInvitation(context.Context, domain.UserID, domain.OrgID, domain.OrgRole) (domain.Invitation, error) {
	return domain.Invitation{}, errors.New("unused")
}

func (*organizationServiceStub) AcceptInvitation(context.Context, domain.UserID, string) (domain.OrganizationMembership, error) {
	return domain.OrganizationMembership{}, errors.New("unused")
}

func (*organizationServiceStub) ListMembers(context.Context, domain.UserID, domain.OrgID, int, string) ([]domain.Member, string, error) {
	return nil, "", errors.New("unused")
}

func (*organizationServiceStub) UpdateMemberRole(context.Context, domain.UserID, domain.OrgID, domain.UserID, domain.OrgRole) (domain.Member, error) {
	return domain.Member{}, errors.New("unused")
}
