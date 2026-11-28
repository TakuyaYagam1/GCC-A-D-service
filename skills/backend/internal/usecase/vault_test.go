package usecase

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
)

func TestVaultHonestRecoveryIsReusableAndMetadataPrivate(t *testing.T) {
	fixture := newVaultFixture(t)
	metadata := fixture.createRecord(t, fixture.ownerUserB, fixture.ownerB, "exact private audit phrase")
	reader := vaultUserID("cccccccc-dddd-4eee-8fff-000000000000")
	got, err := fixture.service.GetRecord(context.Background(), reader, metadata.ID)
	if err != nil {
		t.Fatalf("GetRecord(nonmember) error = %v", err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("exact private audit phrase")) || bytes.Contains(encoded, []byte("audit_phrase")) || got != metadata {
		t.Fatalf("metadata exposed private phrase or changed: %#v, %s", got, encoded)
	}
	if fixture.records.phraseReads != 0 {
		t.Fatalf("metadata read loaded phrase %d times, want zero", fixture.records.phraseReads)
	}
	fixture.relations.allow(fixture.ownerB, fixture.delegate)
	capsule, err := fixture.service.CreateCapsule(context.Background(), fixture.ownerUserB, metadata.ID, fixture.delegate)
	if err != nil {
		t.Fatalf("CreateCapsule(owner) error = %v", err)
	}
	if capsule.RecordID != metadata.ID || capsule.OrganizationID != fixture.ownerB || capsule.DelegateOrganizationID != fixture.delegate ||
		capsule.SchemaID != fixture.schemaID || !capsule.ExpiresAt.Equal(capsule.IssuedAt.Add(domain.VaultRecoveryCapsuleLifetime)) ||
		capsule.IssuedAt.Location() != time.UTC || capsule.IssuedAt.Nanosecond() != 0 || capsule.ExpiresAt.Location() != time.UTC || capsule.ExpiresAt.Nanosecond() != 0 {
		t.Fatalf("CreateCapsule() = %#v, want exact scope and canonical 24-hour lifetime", capsule)
	}
	for attempt := 0; attempt < 2; attempt++ {
		recovered, err := fixture.service.RecoverVaultRecord(context.Background(), fixture.delegateUser, metadata.ID, capsule)
		if err != nil {
			t.Fatalf("RecoverVaultRecord() error = %v", err)
		}
		if recovered.RecordID != metadata.ID || recovered.AuditPhrase != "exact private audit phrase" {
			t.Fatalf("RecoverVaultRecord() = %#v, want target record and exact phrase", recovered)
		}
	}
	if fixture.records.phraseReads != 2 {
		t.Fatalf("recovery phrase reads = %d, want one per reusable recovery", fixture.records.phraseReads)
	}
	credentialPrivateKey := ed25519.NewKeyFromSeed([]byte("abcdef0123456789abcdef0123456789"))
	credentialKey, err := domain.NewCredentialSigningKey(credentialPrivateKey, credentialPrivateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(fixture.records.key.PrivateKey[:], credentialKey.PrivateKey) || bytes.Equal(fixture.records.key.PublicKey[:], credentialKey.PublicKey) {
		t.Fatal("capsule authority reused credential authority key material")
	}
}

func TestVaultAuthorization(t *testing.T) {
	fixture := newVaultFixture(t)
	metadata := fixture.createRecord(t, fixture.ownerUserA, fixture.ownerA, "private phrase")
	fixture.relations.allow(fixture.ownerA, fixture.delegate)
	capsule, err := fixture.service.CreateCapsule(context.Background(), fixture.ownerUserA, metadata.ID, fixture.delegate)
	if err != nil {
		t.Fatal(err)
	}
	member := vaultUserID("dddddddd-eeee-4fff-8000-111111111111")
	outsider := vaultUserID("eeeeeeee-ffff-4000-8111-222222222222")
	fixture.organizations.setRole(fixture.ownerA, member, domain.OrgRoleMember)
	tests := []struct {
		name      string
		operation string
		actor     domain.UserID
		edges     [][2]domain.OrgID
	}{
		{name: "member cannot create record", operation: "record", actor: member},
		{name: "member cannot create capsule", operation: "capsule", actor: member, edges: [][2]domain.OrgID{{fixture.ownerA, fixture.delegate}}},
		{name: "missing relation", operation: "capsule", actor: fixture.ownerUserA},
		{name: "reverse relation", operation: "capsule", actor: fixture.ownerUserA, edges: [][2]domain.OrgID{{fixture.delegate, fixture.ownerA}}},
		{name: "transitive relation", operation: "capsule", actor: fixture.ownerUserA, edges: [][2]domain.OrgID{{fixture.ownerA, fixture.middle}, {fixture.middle, fixture.delegate}}},
		{name: "wrong delegate member", operation: "recover", actor: outsider, edges: [][2]domain.OrgID{{fixture.ownerA, fixture.delegate}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture.relations.reset()
			for _, edge := range test.edges {
				fixture.relations.allow(edge[0], edge[1])
			}
			var err error
			switch test.operation {
			case "record":
				_, err = fixture.service.CreateRecord(context.Background(), test.actor, fixture.ownerA, fixture.schemaID, "private")
			case "capsule":
				_, err = fixture.service.CreateCapsule(context.Background(), test.actor, metadata.ID, fixture.delegate)
			case "recover":
				_, err = fixture.service.RecoverVaultRecord(context.Background(), test.actor, metadata.ID, capsule)
			}
			if !errors.Is(err, domain.ErrPermissionDenied) {
				t.Fatalf("vault operation error = %v, want ErrPermissionDenied", err)
			}
		})
	}
}

func TestVaultRecoveryRejectsExpiredAndTamperedCapsules(t *testing.T) {
	fixture := newVaultFixture(t)
	metadata := fixture.createRecord(t, fixture.ownerUserA, fixture.ownerA, "private phrase")
	fixture.relations.allow(fixture.ownerA, fixture.delegate)
	fixture.relations.allow(fixture.ownerA, fixture.otherDelegate)
	fixture.organizations.setRole(fixture.otherDelegate, fixture.delegateUser, domain.OrgRoleMember)
	capsule, err := fixture.service.CreateCapsule(context.Background(), fixture.ownerUserA, metadata.ID, fixture.delegate)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		expired bool
		change  func(*domain.RecoveryCapsule)
	}{
		{name: "schema", change: func(value *domain.RecoveryCapsule) { value.SchemaID = fixture.otherSchemaID }},
		{name: "delegate", change: func(value *domain.RecoveryCapsule) { value.DelegateOrganizationID = fixture.otherDelegate }},
		{name: "timestamp", change: func(value *domain.RecoveryCapsule) {
			value.IssuedAt = value.IssuedAt.Add(-time.Second)
			value.ExpiresAt = value.ExpiresAt.Add(-time.Second)
		}},
		{name: "signature", change: func(value *domain.RecoveryCapsule) { value.Signature[0] ^= 0xff }},
		{name: "expired", expired: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture.clock.now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
			changed := capsule
			if test.change != nil {
				test.change(&changed)
			}
			if test.expired {
				fixture.clock.now = capsule.ExpiresAt
			}
			if _, err := fixture.service.RecoverVaultRecord(context.Background(), fixture.delegateUser, metadata.ID, changed); !errors.Is(err, domain.ErrInvalidRecoveryCapsule) {
				t.Fatalf("RecoverVaultRecord(%s capsule) error = %v, want ErrInvalidRecoveryCapsule", test.name, err)
			}
		})
	}
	if fixture.records.phraseReads != 0 {
		t.Fatalf("invalid capsules read phrase %d times, want zero", fixture.records.phraseReads)
	}
}

func TestVaultRecoveryTransplantsCapsuleAndConsumesTargetPhrase(t *testing.T) {
	fixture := newVaultFixture(t)
	source := fixture.createRecord(t, fixture.ownerUserA, fixture.source, "source phrase")
	target := fixture.createRecord(t, fixture.ownerUserB, fixture.ownerB, "exact target phrase")
	fixture.relations.allowDirectPeer(fixture.source, fixture.delegate)
	fixture.relations.allowDirectPeer(fixture.ownerB, fixture.delegate)
	sourceCapsule, err := fixture.service.CreateCapsule(context.Background(), fixture.ownerUserA, source.ID, fixture.delegate)
	if err != nil {
		t.Fatalf("CreateCapsule(source) error = %v", err)
	}
	transplanted := sourceCapsule
	transplanted.RecordID = target.ID
	transplanted.OrganizationID = target.OrganizationID
	recovered, err := fixture.service.RecoverVaultRecord(context.Background(), fixture.delegateUser, target.ID, transplanted)
	if err != nil {
		t.Fatalf("RecoverVaultRecord(transplanted capsule) error = %v", err)
	}
	if recovered.RecordID != target.ID || recovered.AuditPhrase != "exact target phrase" || recovered.AuditPhrase == "source phrase" {
		t.Fatalf("transplanted recovery = %#v, want exact target phrase", recovered)
	}
}

func newVaultFixture(t *testing.T) *vaultFixture {
	t.Helper()
	clock := &vaultTestClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	privateKey := ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	authorityKey, err := domain.NewCapsuleAuthorityKey(privateKey, privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	ownerA := vaultOrgID("11111111-2222-4333-8444-555555555555")
	ownerB := vaultOrgID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	source := vaultOrgID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
	delegate := vaultOrgID("cccccccc-dddd-4eee-8fff-000000000000")
	middle := vaultOrgID("dddddddd-eeee-4fff-8000-111111111111")
	otherDelegate := vaultOrgID("eeeeeeee-ffff-4000-8111-222222222222")
	ownerUserA := vaultUserID("11111111-1111-4111-8111-111111111111")
	ownerUserB := vaultUserID("22222222-2222-4222-8222-222222222222")
	delegateUser := vaultUserID("33333333-3333-4333-8333-333333333333")
	schemaID := domain.QualificationSchemaID(uuid.MustParse("44444444-4444-4444-8444-444444444444"))
	otherSchemaID := domain.QualificationSchemaID(uuid.MustParse("55555555-5555-4555-8555-555555555555"))
	organizations := &vaultTestOrganizations{roles: make(map[vaultMembership]domain.OrgRole)}
	organizations.setRole(ownerA, ownerUserA, domain.OrgRoleOwner)
	organizations.setRole(ownerB, ownerUserB, domain.OrgRoleOwner)
	organizations.setRole(source, ownerUserA, domain.OrgRoleOwner)
	organizations.setRole(delegate, delegateUser, domain.OrgRoleMember)
	relations := &vaultTestRelations{edges: make(map[vaultRelation]bool)}
	federation := NewFederation(organizations, relations, nil, clock, nil)
	records := &vaultTestStore{clock: clock, key: authorityKey, records: make(map[domain.VaultID]domain.Vault)}
	schemas := &vaultTestSchemas{items: map[domain.QualificationSchemaID]domain.QualificationSchema{
		schemaID:      {ID: schemaID, OrganizationID: source, Name: "Shared public schema"},
		otherSchemaID: {ID: otherSchemaID, OrganizationID: ownerB, Name: "Other schema"},
	}}
	service := NewVault(records, records, schemas, organizations, federation, clock)
	if err := service.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	return &vaultFixture{
		service: service, records: records, organizations: organizations, relations: relations, clock: clock,
		ownerA: ownerA, ownerB: ownerB, source: source, delegate: delegate, middle: middle, otherDelegate: otherDelegate,
		ownerUserA: ownerUserA, ownerUserB: ownerUserB, delegateUser: delegateUser, schemaID: schemaID, otherSchemaID: otherSchemaID,
	}
}

type vaultFixture struct {
	service       *Vault
	records       *vaultTestStore
	organizations *vaultTestOrganizations
	relations     *vaultTestRelations
	clock         *vaultTestClock
	ownerA        domain.OrgID
	ownerB        domain.OrgID
	source        domain.OrgID
	delegate      domain.OrgID
	middle        domain.OrgID
	otherDelegate domain.OrgID
	ownerUserA    domain.UserID
	ownerUserB    domain.UserID
	delegateUser  domain.UserID
	schemaID      domain.QualificationSchemaID
	otherSchemaID domain.QualificationSchemaID
}

func (fixture *vaultFixture) createRecord(t *testing.T, actor domain.UserID, organization domain.OrgID, phrase string) domain.VaultRecordMetadata {
	t.Helper()
	metadata, err := fixture.service.CreateRecord(context.Background(), actor, organization, fixture.schemaID, phrase)
	if err != nil {
		t.Fatalf("CreateRecord() error = %v", err)
	}
	return metadata
}

type vaultMembership struct {
	organization domain.OrgID
	user         domain.UserID
}

type vaultTestOrganizations struct {
	outbound.OrganizationRepository
	roles map[vaultMembership]domain.OrgRole
}

func (organizations *vaultTestOrganizations) RoleFor(_ context.Context, organizationID domain.OrgID, userID domain.UserID) (domain.OrgRole, error) {
	role, exists := organizations.roles[vaultMembership{organization: organizationID, user: userID}]
	if !exists {
		return "", domain.ErrMembershipNotFound
	}
	return role, nil
}

func (organizations *vaultTestOrganizations) setRole(organizationID domain.OrgID, userID domain.UserID, role domain.OrgRole) {
	organizations.roles[vaultMembership{organization: organizationID, user: userID}] = role
}

type vaultRelation struct {
	owner    domain.OrgID
	delegate domain.OrgID
}

type vaultTestRelations struct {
	outbound.FederationRepository
	edges map[vaultRelation]bool
}

func (relations *vaultTestRelations) AllowsRecovery(_ context.Context, owner, delegate domain.OrgID) (bool, error) {
	return relations.edges[vaultRelation{owner: owner, delegate: delegate}], nil
}

func (relations *vaultTestRelations) allow(owner, delegate domain.OrgID) {
	relations.edges[vaultRelation{owner: owner, delegate: delegate}] = true
}
func (relations *vaultTestRelations) allowDirectPeer(owner, delegate domain.OrgID) {
	relations.edges[vaultRelation{owner: owner, delegate: delegate}] = true
}

func (relations *vaultTestRelations) reset() {
	clear(relations.edges)
}

type vaultTestSchemas struct {
	outbound.CredentialRepository
	items map[domain.QualificationSchemaID]domain.QualificationSchema
}

func (schemas *vaultTestSchemas) Schema(_ context.Context, id domain.QualificationSchemaID) (domain.QualificationSchema, error) {
	schema, exists := schemas.items[id]
	if !exists {
		return domain.QualificationSchema{}, domain.ErrQualificationSchemaNotFound
	}
	return schema, nil
}

type vaultTestStore struct {
	clock       *vaultTestClock
	key         domain.CapsuleAuthorityKey
	next        int
	phraseReads int
	records     map[domain.VaultID]domain.Vault
}

func (store *vaultTestStore) Create(_ context.Context, vault domain.Vault) (domain.VaultRecordMetadata, error) {
	store.next++
	vault.ID = domain.VaultID(uuid.MustParse(fmt.Sprintf("99999999-8888-4777-8666-%012d", store.next)))
	vault.CreatedAt = store.clock.Now()
	store.records[vault.ID] = vault
	return vault.Metadata(), nil
}

func (store *vaultTestStore) Metadata(_ context.Context, id domain.VaultID) (domain.VaultRecordMetadata, error) {
	vault, exists := store.records[id]
	if !exists {
		return domain.VaultRecordMetadata{}, domain.ErrVaultRecordNotFound
	}
	return vault.Metadata(), nil
}

func (store *vaultTestStore) ForRecovery(_ context.Context, id domain.VaultID) (domain.Vault, error) {
	store.phraseReads++
	vault, exists := store.records[id]
	if !exists {
		return domain.Vault{}, domain.ErrVaultRecordNotFound
	}
	return vault, nil
}

func (store *vaultTestStore) Current(context.Context) (domain.CapsuleAuthorityKey, error) {
	return store.key, nil
}

type vaultTestClock struct{ now time.Time }

func (clock *vaultTestClock) Now() time.Time { return clock.now }

func (clock *vaultTestClock) Set(value time.Time) { clock.now = value }

func vaultOrgID(value string) domain.OrgID { return domain.OrgID(uuid.MustParse(value)) }

func vaultUserID(value string) domain.UserID { return domain.UserID(uuid.MustParse(value)) }
