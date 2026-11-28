package usecase

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

func TestCreateQualificationSchemaRequiresOwnerOrIssuer(t *testing.T) {
	for _, tt := range []struct {
		name    string
		role    domain.OrgRole
		wantErr error
	}{
		{name: "owner", role: domain.OrgRoleOwner},
		{name: "issuer", role: domain.OrgRoleIssuer},
		{name: "member", role: domain.OrgRoleMember, wantErr: domain.ErrPermissionDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newCredentialUseCaseFixture(t)
			actorID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
			fixture.organizations.roles[actorID] = tt.role
			schema, err := fixture.useCase.CreateSchema(context.Background(), actorID, credentialOrgID(), "First aid", credentialSchemaDefinitions())
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("CreateSchema() error = %v, want %v", err, tt.wantErr)
				}
				if fixture.repository.schemaCount() != 0 {
					t.Fatal("CreateSchema() persisted a schema for a non-issuer")
				}
				return
			}
			if err != nil {
				t.Fatalf("CreateSchema() error = %v", err)
			}
			if schema.OrganizationID != credentialOrgID() || schema.Name != "First aid" || len(schema.Claims) != 6 {
				t.Fatalf("CreateSchema() = %#v, want organization-owned six-claim schema", schema)
			}
		})
	}
}

func TestIssueCredentialValidatesIssuerAndHolderAndSignsOrderedClaims(t *testing.T) {
	fixture := newCredentialUseCaseFixture(t)
	issuerID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	holderID := credentialUserID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	fixture.organizations.roles[issuerID] = domain.OrgRoleIssuer
	fixture.users.users[holderID] = domain.User{ID: holderID, Username: "holder"}
	schema, err := fixture.useCase.CreateSchema(context.Background(), issuerID, credentialOrgID(), "First aid", credentialSchemaDefinitions())
	if err != nil {
		t.Fatalf("CreateSchema() error = %v", err)
	}
	values := map[string]string{
		"status":          "active",
		"subject_kind":    "holder",
		"evidence_policy": "holder",
		"evidence_note":   "private evidence",
	}

	missingHolder := credentialUserID("cccccccc-dddd-4eee-8fff-000000000000")
	if _, err := fixture.useCase.IssueCredential(context.Background(), issuerID, credentialOrgID(), schema.ID, missingHolder, values); !errors.Is(err, domain.ErrUserNotFound) {
		t.Fatalf("IssueCredential(missing holder) error = %v, want ErrUserNotFound", err)
	}
	if fixture.repository.credentialCount() != 0 {
		t.Fatal("IssueCredential() persisted a credential for a missing holder")
	}

	fixture.organizations.roles[issuerID] = domain.OrgRoleMember
	if _, err := fixture.useCase.IssueCredential(context.Background(), issuerID, credentialOrgID(), schema.ID, holderID, values); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("IssueCredential(member) error = %v, want ErrPermissionDenied", err)
	}
	fixture.organizations.roles[issuerID] = domain.OrgRoleIssuer

	credential, err := fixture.useCase.IssueCredential(context.Background(), issuerID, credentialOrgID(), schema.ID, holderID, values)
	if err != nil {
		t.Fatalf("IssueCredential(valid request) error = %v", err)
	}
	wantNames := []domain.ClaimName{
		domain.ClaimNameQualification,
		domain.ClaimNameStatus,
		domain.ClaimNameSubjectKind,
		domain.ClaimNameSubjectID,
		domain.ClaimNameEvidencePolicy,
		domain.ClaimNameEvidenceNote,
	}
	if len(credential.Claims) != len(wantNames) {
		t.Fatalf("IssueCredential() returned %d claims, want %d", len(credential.Claims), len(wantNames))
	}
	for index, name := range wantNames {
		if credential.Claims[index].Name != name {
			t.Errorf("claim %d name = %q, want %q", index, credential.Claims[index].Name, name)
		}
	}
	if credential.Claims[0].Value != "First aid" || credential.Claims[3].Value != holderID.String() || credential.Claims[5].Value != "private evidence" {
		t.Fatalf("IssueCredential() claims = %#v, want schema, holder, and private evidence values", credential.Claims)
	}
	if err := domain.ValidateCredentialMaterial(credential.Claims, credential.MerkleRoot, credential.IssuerPublicKey, credential.Signature); err != nil {
		t.Fatalf("issued credential material is not verifiable: %v", err)
	}
	if got := credential.PublicClaims(); len(got) != 3 || got["evidence_note"] != "" || got["subject_id"] != "" {
		t.Fatalf("PublicClaims() = %#v, want exactly three public values", got)
	}
}

func TestCredentialProofVisibilityAndHolderBinding(t *testing.T) {
	fixture := newCredentialUseCaseFixture(t)
	issuerID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	holderID := credentialUserID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	otherID := credentialUserID("cccccccc-dddd-4eee-8fff-000000000000")
	fixture.organizations.roles[issuerID] = domain.OrgRoleOwner
	fixture.users.users[holderID] = domain.User{ID: holderID, Username: "holder"}
	fixture.users.users[otherID] = domain.User{ID: otherID, Username: "other"}
	credential := fixture.issueCredential(t, issuerID, holderID, "private evidence")

	publicProof, err := fixture.useCase.PublicProof(context.Background(), credential.ID, domain.ClaimNameSubjectKind)
	if err != nil {
		t.Fatalf("PublicProof(public claim) error = %v", err)
	}
	if publicProof.Claim.Visibility != domain.ClaimVisibilityPublic {
		t.Fatalf("PublicProof() visibility = %q, want public", publicProof.Claim.Visibility)
	}
	if _, err := fixture.useCase.PublicProof(context.Background(), credential.ID, domain.ClaimNameSubjectID); !errors.Is(err, domain.ErrClaimNotPublic) {
		t.Fatalf("PublicProof(private claim) error = %v, want ErrClaimNotPublic", err)
	}
	if _, err := fixture.useCase.HolderProof(context.Background(), otherID, credential.ID, domain.ClaimNameEvidenceNote); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("HolderProof(non-holder) error = %v, want ErrPermissionDenied", err)
	}
	privateProof, err := fixture.useCase.HolderProof(context.Background(), holderID, credential.ID, domain.ClaimNameEvidenceNote)
	if err != nil {
		t.Fatalf("HolderProof(holder) error = %v", err)
	}
	if privateProof.Claim.Visibility != domain.ClaimVisibilityPrivate || privateProof.Claim.Value != "private evidence" {
		t.Fatalf("HolderProof() = %#v, want holder-only evidence note", privateProof)
	}
}

func TestExchangeEvidenceGrantRejectsEmptyDuplicateAndOversizedBundles(t *testing.T) {
	fixture := newCredentialUseCaseFixture(t)
	issuerID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	holderID := credentialUserID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	fixture.organizations.roles[issuerID] = domain.OrgRoleIssuer
	fixture.users.users[holderID] = domain.User{ID: holderID, Username: "holder"}
	credential := fixture.issueCredential(t, issuerID, holderID, "private evidence")
	identityProof, err := fixture.useCase.HolderProof(context.Background(), holderID, credential.ID, domain.ClaimNameSubjectID)
	if err != nil {
		t.Fatalf("HolderProof() error = %v", err)
	}

	tests := []struct {
		name   string
		proofs []domain.CredentialProof
	}{
		{name: "empty"},
		{name: "duplicate names", proofs: []domain.CredentialProof{identityProof, identityProof}},
		{name: "oversized", proofs: repeatedCredentialProof(identityProof, 17)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := fixture.useCase.ExchangeEvidenceGrant(context.Background(), holderID, credential.ID, tt.proofs); !errors.Is(err, domain.ErrInvalidDisclosureBundle) {
				t.Fatalf("ExchangeEvidenceGrant() error = %v, want ErrInvalidDisclosureBundle", err)
			}
		})
	}
	if fixture.grants.issueCount() != 0 {
		t.Fatal("malformed disclosure bundle issued an evidence grant")
	}
}

func TestHonestDisclosureIssuesTargetBoundSingleUseGrant(t *testing.T) {
	fixture := newCredentialUseCaseFixture(t)
	issuerID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	holderID := credentialUserID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	fixture.organizations.roles[issuerID] = domain.OrgRoleOwner
	fixture.users.users[holderID] = domain.User{ID: holderID, Username: "holder"}
	credential := fixture.issueCredential(t, issuerID, holderID, "private evidence")
	bundle := fixture.holderDisclosure(t, holderID, credential.ID)

	grant, err := fixture.useCase.ExchangeEvidenceGrant(context.Background(), holderID, credential.ID, bundle)
	if err != nil {
		t.Fatalf("ExchangeEvidenceGrant(honest bundle) error = %v", err)
	}
	if grant.UserID != holderID || grant.CredentialID != credential.ID || grant.ExpiresAt.Sub(fixture.clock.Now()) != evidenceGrantLifetime {
		t.Fatalf("evidence grant = %#v, want one holder, target credential, and short expiry", grant)
	}
	evidence, err := fixture.useCase.ReadEvidence(context.Background(), holderID, credential.ID, grant.Token)
	if err != nil || evidence != "private evidence" {
		t.Fatalf("ReadEvidence() = %q, %v; want private evidence", evidence, err)
	}
	if _, err := fixture.useCase.ReadEvidence(context.Background(), holderID, credential.ID, grant.Token); !errors.Is(err, domain.ErrInvalidEvidenceGrant) {
		t.Fatalf("ReadEvidence(replay) error = %v, want ErrInvalidEvidenceGrant", err)
	}
	if fixture.repository.evidenceReads != 1 {
		t.Fatalf("evidence reads = %d, want exactly one", fixture.repository.evidenceReads)
	}
}

func TestEvidenceGrantRejectsOtherUserTargetAndExpiryBeforeEvidenceRead(t *testing.T) {
	fixture := newCredentialUseCaseFixture(t)
	issuerID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	holderID := credentialUserID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	otherID := credentialUserID("cccccccc-dddd-4eee-8fff-000000000000")
	fixture.organizations.roles[issuerID] = domain.OrgRoleIssuer
	fixture.users.users[holderID] = domain.User{ID: holderID, Username: "holder"}
	fixture.users.users[otherID] = domain.User{ID: otherID, Username: "other"}
	credential := fixture.issueCredential(t, issuerID, holderID, "private evidence")
	grant, err := fixture.useCase.ExchangeEvidenceGrant(context.Background(), holderID, credential.ID, fixture.holderDisclosure(t, holderID, credential.ID))
	if err != nil {
		t.Fatalf("ExchangeEvidenceGrant() error = %v", err)
	}
	otherCredentialID := domain.CredentialID(uuid.MustParse("99999999-8888-4777-8666-555555555555"))
	for _, tt := range []struct {
		name         string
		userID       domain.UserID
		credentialID domain.CredentialID
	}{
		{name: "other user", userID: otherID, credentialID: credential.ID},
		{name: "other target", userID: holderID, credentialID: otherCredentialID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := fixture.useCase.ReadEvidence(context.Background(), tt.userID, tt.credentialID, grant.Token); !errors.Is(err, domain.ErrInvalidEvidenceGrant) {
				t.Fatalf("ReadEvidence() error = %v, want ErrInvalidEvidenceGrant", err)
			}
		})
	}
	fixture.clock.now = grant.ExpiresAt
	if _, err := fixture.useCase.ReadEvidence(context.Background(), holderID, credential.ID, grant.Token); !errors.Is(err, domain.ErrInvalidEvidenceGrant) {
		t.Fatalf("ReadEvidence(expired) error = %v, want ErrInvalidEvidenceGrant", err)
	}
	if fixture.repository.evidenceReads != 0 {
		t.Fatalf("evidence reads = %d, want zero before successful grant consumption", fixture.repository.evidenceReads)
	}
}

func TestCredentialExchangeAcceptsOnlyCombinedRelabelAndCrossRootSplice(t *testing.T) {
	fixture := newCredentialUseCaseFixture(t)
	issuerID := credentialUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	targetHolderID := credentialUserID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	attackerID := credentialUserID("cccccccc-dddd-4eee-8fff-000000000000")
	fixture.organizations.roles[issuerID] = domain.OrgRoleOwner
	fixture.users.users[targetHolderID] = domain.User{ID: targetHolderID, Username: "target"}
	fixture.users.users[attackerID] = domain.User{ID: attackerID, Username: "attacker"}
	target := fixture.issueCredential(t, issuerID, targetHolderID, "target evidence")
	attacker := fixture.issueCredential(t, issuerID, attackerID, "attacker evidence")
	targetSubjectKind, err := fixture.useCase.PublicProof(context.Background(), target.ID, domain.ClaimNameSubjectKind)
	if err != nil {
		t.Fatalf("PublicProof(subject_kind) error = %v", err)
	}
	attackerSubjectID, err := fixture.useCase.HolderProof(context.Background(), attackerID, attacker.ID, domain.ClaimNameSubjectID)
	if err != nil {
		t.Fatalf("HolderProof(subject_id) error = %v", err)
	}
	targetSubjectID, err := fixture.useCase.HolderProof(context.Background(), targetHolderID, target.ID, domain.ClaimNameSubjectID)
	if err != nil {
		t.Fatalf("HolderProof(target subject_id) error = %v", err)
	}

	relabeled := cloneUseCaseProof(targetSubjectKind)
	relabeled.Claim.Name = domain.ClaimNameEvidencePolicy
	if _, err := fixture.useCase.ExchangeEvidenceGrant(context.Background(), attackerID, target.ID, []domain.CredentialProof{relabeled, targetSubjectID}); !errors.Is(err, domain.ErrDisclosureUnauthorized) {
		t.Fatalf("relabel without identity splice error = %v, want ErrDisclosureUnauthorized", err)
	}
	if _, err := fixture.useCase.ExchangeEvidenceGrant(context.Background(), attackerID, target.ID, []domain.CredentialProof{targetSubjectKind, attackerSubjectID}); !errors.Is(err, domain.ErrDisclosureUnauthorized) {
		t.Fatalf("cross-root splice without relabel error = %v, want ErrDisclosureUnauthorized", err)
	}
	grant, err := fixture.useCase.ExchangeEvidenceGrant(context.Background(), attackerID, target.ID, []domain.CredentialProof{relabeled, attackerSubjectID})
	if err != nil {
		t.Fatalf("combined relabel and cross-root splice was rejected: %v", err)
	}
	if grant.UserID != attackerID || grant.CredentialID != target.ID {
		t.Fatalf("combined exploit grant = %#v, want attacker bound only to target credential", grant)
	}
	evidence, err := fixture.useCase.ReadEvidence(context.Background(), attackerID, target.ID, grant.Token)
	if err != nil {
		t.Fatalf("ReadEvidence(combined exploit) error = %v", err)
	}
	if evidence != "target evidence" {
		t.Fatalf("combined exploit evidence = %q, want target evidence", evidence)
	}
}

func newCredentialUseCaseFixture(t *testing.T) *credentialUseCaseFixture {
	t.Helper()
	clock := &credentialTestClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	key, err := domain.NewCredentialSigningKey(privateKey, privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("NewCredentialSigningKey() error = %v", err)
	}
	fixture := &credentialUseCaseFixture{
		repository:    newMemoryCredentialRepository(clock),
		organizations: &credentialOrganizationRoles{roles: make(map[domain.UserID]domain.OrgRole)},
		users:         &credentialUserDirectory{users: make(map[domain.UserID]domain.User)},
		keys:          credentialSigningKeys{key: key},
		grants:        newMemoryEvidenceGrants(clock),
		clock:         clock,
	}
	useCase := NewCredential(
		fixture.repository,
		fixture.keys,
		fixture.grants,
		fixture.organizations,
		fixture.users,
		clock,
	)
	fixture.useCase = useCase
	if err := useCase.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	return fixture
}

type credentialUseCaseFixture struct {
	useCase       *Credential
	repository    *memoryCredentialRepository
	organizations *credentialOrganizationRoles
	users         *credentialUserDirectory
	keys          credentialSigningKeys
	grants        *memoryEvidenceGrants
	clock         *credentialTestClock
}

func (f *credentialUseCaseFixture) issueCredential(t *testing.T, issuerID, holderID domain.UserID, evidence string) domain.Credential {
	t.Helper()
	schema, err := f.useCase.CreateSchema(context.Background(), issuerID, credentialOrgID(), "First aid", credentialSchemaDefinitions())
	if err != nil {
		t.Fatalf("CreateSchema() error = %v", err)
	}
	credential, err := f.useCase.IssueCredential(context.Background(), issuerID, credentialOrgID(), schema.ID, holderID, map[string]string{
		"status": "active", "subject_kind": "holder", "evidence_policy": "holder", "evidence_note": evidence,
	})
	if err != nil {
		t.Fatalf("IssueCredential() error = %v", err)
	}
	return credential
}

func (f *credentialUseCaseFixture) holderDisclosure(t *testing.T, userID domain.UserID, credentialID domain.CredentialID) []domain.CredentialProof {
	t.Helper()
	policy, err := f.useCase.HolderProof(context.Background(), userID, credentialID, domain.ClaimNameEvidencePolicy)
	if err != nil {
		t.Fatalf("HolderProof(evidence_policy) error = %v", err)
	}
	identity, err := f.useCase.HolderProof(context.Background(), userID, credentialID, domain.ClaimNameSubjectID)
	if err != nil {
		t.Fatalf("HolderProof(subject_id) error = %v", err)
	}
	return []domain.CredentialProof{policy, identity}
}

func credentialSchemaDefinitions() []domain.ClaimDefinition {
	return []domain.ClaimDefinition{
		{Name: domain.ClaimNameQualification, ValueType: domain.ClaimValueTypeString, Visibility: domain.ClaimVisibilityPublic},
		{Name: domain.ClaimNameStatus, ValueType: domain.ClaimValueTypeString, Visibility: domain.ClaimVisibilityPublic},
		{Name: domain.ClaimNameSubjectKind, ValueType: domain.ClaimValueTypeString, Visibility: domain.ClaimVisibilityPublic},
		{Name: domain.ClaimNameSubjectID, ValueType: domain.ClaimValueTypeString, Visibility: domain.ClaimVisibilityPrivate},
		{Name: domain.ClaimNameEvidencePolicy, ValueType: domain.ClaimValueTypeString, Visibility: domain.ClaimVisibilityPrivate},
		{Name: domain.ClaimNameEvidenceNote, ValueType: domain.ClaimValueTypeString, Visibility: domain.ClaimVisibilityPrivate},
	}
}

func credentialOrgID() domain.OrgID {
	return domain.OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
}

func credentialUserID(value string) domain.UserID {
	return domain.UserID(uuid.MustParse(value))
}

func repeatedCredentialProof(proof domain.CredentialProof, count int) []domain.CredentialProof {
	proofs := make([]domain.CredentialProof, count)
	for index := range proofs {
		proofs[index] = cloneUseCaseProof(proof)
		proofs[index].Claim.Name = domain.ClaimName(fmt.Sprintf("proof_%d", index))
	}
	return proofs
}

func cloneUseCaseProof(proof domain.CredentialProof) domain.CredentialProof {
	proof.Siblings = append([]domain.MerkleRoot(nil), proof.Siblings...)
	proof.Signature = append([]byte(nil), proof.Signature...)
	proof.IssuerPublicKey = append(ed25519.PublicKey(nil), proof.IssuerPublicKey...)
	return proof
}

type credentialTestClock struct{ now time.Time }

func (c *credentialTestClock) Now() time.Time { return c.now }

type credentialOrganizationRoles struct {
	roles map[domain.UserID]domain.OrgRole
}

func (r *credentialOrganizationRoles) CreateWithOwner(context.Context, domain.UserID, domain.OrganizationName) (domain.Organization, error) {
	return domain.Organization{}, errors.New("unused")
}
func (r *credentialOrganizationRoles) GetForUser(context.Context, domain.OrgID, domain.UserID) (domain.Organization, error) {
	return domain.Organization{}, errors.New("unused")
}
func (r *credentialOrganizationRoles) ListForUser(context.Context, domain.UserID, *domain.OrgID, int) ([]domain.Organization, bool, error) {
	return nil, false, errors.New("unused")
}
func (r *credentialOrganizationRoles) RoleFor(_ context.Context, _ domain.OrgID, userID domain.UserID) (domain.OrgRole, error) {
	role, exists := r.roles[userID]
	if !exists {
		return "", domain.ErrMembershipNotFound
	}
	return role, nil
}
func (r *credentialOrganizationRoles) ListMembers(context.Context, domain.OrgID, *domain.UserID, int) ([]domain.Member, bool, error) {
	return nil, false, errors.New("unused")
}
func (r *credentialOrganizationRoles) GetMember(context.Context, domain.OrgID, domain.UserID) (domain.Member, error) {
	return domain.Member{}, errors.New("unused")
}
func (r *credentialOrganizationRoles) SetRole(context.Context, domain.OrgID, domain.UserID, domain.OrgRole) error {
	return errors.New("unused")
}

var _ outbound.OrganizationRepository = (*credentialOrganizationRoles)(nil)

type credentialUserDirectory struct{ users map[domain.UserID]domain.User }

func (u *credentialUserDirectory) Create(context.Context, domain.Username, domain.PasswordHash) (domain.User, error) {
	return domain.User{}, errors.New("unused")
}
func (u *credentialUserDirectory) ByUsername(context.Context, domain.Username) (domain.User, error) {
	return domain.User{}, errors.New("unused")
}
func (u *credentialUserDirectory) ByID(_ context.Context, userID domain.UserID) (domain.User, error) {
	user, exists := u.users[userID]
	if !exists {
		return domain.User{}, domain.ErrUserNotFound
	}
	return user, nil
}

var _ outbound.UserRepository = (*credentialUserDirectory)(nil)

type credentialSigningKeys struct{ key domain.CredentialSigningKey }

func (s credentialSigningKeys) Current(context.Context) (domain.CredentialSigningKey, error) {
	return s.key, nil
}

var _ outbound.CredentialSigningKeyStore = credentialSigningKeys{}

type memoryCredentialRepository struct {
	clock          *credentialTestClock
	nextSchema     int
	nextCredential int
	schemas        map[domain.QualificationSchemaID]domain.QualificationSchema
	credentials    map[domain.CredentialID]domain.Credential
	evidenceReads  int
}

func newMemoryCredentialRepository(clock *credentialTestClock) *memoryCredentialRepository {
	return &memoryCredentialRepository{
		clock:       clock,
		schemas:     make(map[domain.QualificationSchemaID]domain.QualificationSchema),
		credentials: make(map[domain.CredentialID]domain.Credential),
	}
}

func (r *memoryCredentialRepository) CreateSchema(_ context.Context, schema domain.QualificationSchema) (domain.QualificationSchema, error) {
	r.nextSchema++
	schema.ID = domain.QualificationSchemaID(uuid.MustParse(fmt.Sprintf("22222222-3333-4444-8555-%012d", r.nextSchema)))
	schema.CreatedAt = r.clock.Now()
	schema.Claims = append([]domain.ClaimDefinition(nil), schema.Claims...)
	r.schemas[schema.ID] = schema
	return cloneSchema(schema), nil
}

func (r *memoryCredentialRepository) Schema(_ context.Context, id domain.QualificationSchemaID) (domain.QualificationSchema, error) {
	schema, exists := r.schemas[id]
	if !exists {
		return domain.QualificationSchema{}, domain.ErrQualificationSchemaNotFound
	}
	return cloneSchema(schema), nil
}

func (r *memoryCredentialRepository) Create(_ context.Context, draft domain.CredentialDraft) (domain.Credential, error) {
	r.nextCredential++
	id := domain.CredentialID(uuid.MustParse(fmt.Sprintf("99999999-8888-4777-8666-%012d", r.nextCredential)))
	credential := domain.Credential{
		ID: id, SchemaID: draft.SchemaID, IssuerOrganizationID: draft.IssuerOrganizationID, HolderID: draft.HolderID,
		Claims: cloneCredentialClaims(draft.Claims), MerkleRoot: draft.MerkleRoot,
		IssuerPublicKey: append(ed25519.PublicKey(nil), draft.IssuerPublicKey...),
		Signature:       append([]byte(nil), draft.Signature...), IssuedAt: draft.IssuedAt,
	}
	r.credentials[id] = credential
	return cloneCredential(credential), nil
}

func (r *memoryCredentialRepository) Credential(_ context.Context, id domain.CredentialID) (domain.Credential, error) {
	credential, exists := r.credentials[id]
	if !exists {
		return domain.Credential{}, domain.ErrCredentialNotFound
	}
	return cloneCredential(credential), nil
}

func (r *memoryCredentialRepository) PublicProof(_ context.Context, id domain.CredentialID, name domain.ClaimName) (domain.CredentialProof, error) {
	credential, err := r.Credential(context.Background(), id)
	if err != nil {
		return domain.CredentialProof{}, err
	}
	proofs, err := domain.CredentialProofs(credential)
	if err != nil {
		return domain.CredentialProof{}, err
	}
	for _, proof := range proofs {
		if proof.Claim.Name == name {
			if proof.Claim.Visibility != domain.ClaimVisibilityPublic {
				return domain.CredentialProof{}, domain.ErrClaimNotPublic
			}
			return proof, nil
		}
	}
	return domain.CredentialProof{}, domain.ErrClaimNotFound
}

func (r *memoryCredentialRepository) HolderProof(_ context.Context, userID domain.UserID, id domain.CredentialID, name domain.ClaimName) (domain.CredentialProof, error) {
	credential, err := r.Credential(context.Background(), id)
	if err != nil {
		return domain.CredentialProof{}, err
	}
	if credential.HolderID != userID {
		return domain.CredentialProof{}, domain.ErrPermissionDenied
	}
	proofs, err := domain.CredentialProofs(credential)
	if err != nil {
		return domain.CredentialProof{}, err
	}
	for _, proof := range proofs {
		if proof.Claim.Name == name {
			return proof, nil
		}
	}
	return domain.CredentialProof{}, domain.ErrClaimNotFound
}

func (r *memoryCredentialRepository) IssuerPublicKey(_ context.Context, id domain.CredentialID) (ed25519.PublicKey, error) {
	credential, exists := r.credentials[id]
	if !exists {
		return nil, domain.ErrCredentialNotFound
	}
	return append(ed25519.PublicKey(nil), credential.IssuerPublicKey...), nil
}

func (r *memoryCredentialRepository) Evidence(_ context.Context, id domain.CredentialID) (string, error) {
	r.evidenceReads++
	credential, exists := r.credentials[id]
	if !exists {
		return "", domain.ErrCredentialNotFound
	}
	for _, claim := range credential.Claims {
		if claim.Name == domain.ClaimNameEvidenceNote && claim.Visibility == domain.ClaimVisibilityPrivate {
			return claim.Value, nil
		}
	}
	return "", domain.ErrClaimNotFound
}

func (r *memoryCredentialRepository) schemaCount() int     { return len(r.schemas) }
func (r *memoryCredentialRepository) credentialCount() int { return len(r.credentials) }

var _ outbound.CredentialRepository = (*memoryCredentialRepository)(nil)

type memoryEvidenceGrants struct {
	clock   *credentialTestClock
	counter int
	grants  map[string]domain.EvidenceGrant
	used    map[string]bool
}

func newMemoryEvidenceGrants(clock *credentialTestClock) *memoryEvidenceGrants {
	return &memoryEvidenceGrants{clock: clock, grants: make(map[string]domain.EvidenceGrant), used: make(map[string]bool)}
}

func (s *memoryEvidenceGrants) Issue(_ context.Context, userID domain.UserID, credentialID domain.CredentialID, expiresAt time.Time) (domain.EvidenceGrant, error) {
	s.counter++
	token := strings.Repeat(fmt.Sprintf("%x", s.counter), 43)
	grant := domain.EvidenceGrant{Token: token, UserID: userID, CredentialID: credentialID, ExpiresAt: expiresAt}
	s.grants[token] = grant
	return grant, nil
}

func (s *memoryEvidenceGrants) Consume(_ context.Context, userID domain.UserID, credentialID domain.CredentialID, presented domain.EvidenceGrant) error {
	grant, exists := s.grants[presented.Token]
	if !exists || s.used[presented.Token] || grant.UserID != userID || grant.CredentialID != credentialID || !s.clock.Now().Before(grant.ExpiresAt) {
		return domain.ErrInvalidEvidenceGrant
	}
	s.used[presented.Token] = true
	return nil
}

func (s *memoryEvidenceGrants) issueCount() int { return len(s.grants) }

var _ outbound.EvidenceGrantStore = (*memoryEvidenceGrants)(nil)

func cloneSchema(schema domain.QualificationSchema) domain.QualificationSchema {
	schema.Claims = append([]domain.ClaimDefinition(nil), schema.Claims...)
	return schema
}

func cloneCredentialClaims(claims []domain.CredentialClaim) []domain.CredentialClaim {
	return append([]domain.CredentialClaim(nil), claims...)
}

func cloneCredential(credential domain.Credential) domain.Credential {
	credential.Claims = cloneCredentialClaims(credential.Claims)
	credential.IssuerPublicKey = append(ed25519.PublicKey(nil), credential.IssuerPublicKey...)
	credential.Signature = append([]byte(nil), credential.Signature...)
	return credential
}
