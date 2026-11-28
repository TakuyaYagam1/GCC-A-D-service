package domain

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestNormalizeOrganizationName(t *testing.T) {
	got, err := NormalizeOrganizationName("  Академия Skills  ")
	if err != nil {
		t.Fatalf("NormalizeOrganizationName: %v", err)
	}
	if got != OrganizationName("Академия Skills") {
		t.Fatalf("normalized name = %q, want trimmed name", got)
	}

	for _, value := range []string{"", " \t", strings.Repeat("a", 129), "bad\nname", string([]byte{0xff})} {
		if _, err := NormalizeOrganizationName(value); !errors.Is(err, ErrInvalidOrganizationName) {
			t.Errorf("NormalizeOrganizationName(%q) error = %v, want ErrInvalidOrganizationName", value, err)
		}
	}
}

func TestAssignableOrganizationRolesExcludeOwner(t *testing.T) {
	for _, value := range []string{"issuer", "member"} {
		if got, err := ParseAssignableOrgRole(value); err != nil || string(got) != value {
			t.Errorf("ParseAssignableOrgRole(%q) = %q, %v", value, got, err)
		}
	}
	if _, err := ParseAssignableOrgRole("owner"); !errors.Is(err, ErrInvalidOrgRole) {
		t.Fatalf("ParseAssignableOrgRole(owner) error = %v, want ErrInvalidOrgRole", err)
	}
	if _, err := ParseOrgRole("manager"); !errors.Is(err, ErrInvalidOrgRole) {
		t.Fatalf("ParseOrgRole(manager) error = %v, want ErrInvalidOrgRole", err)
	}
}

func TestOrganizationAndMemberCursorsRoundTrip(t *testing.T) {
	organizationID := OrgID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	organizationCursor := EncodeOrgCursor(organizationID)
	if len(organizationCursor) > 256 {
		t.Fatalf("organization cursor length = %d, exceeds API limit", len(organizationCursor))
	}
	if got, err := ParseOrgCursor(organizationCursor); err != nil || got != organizationID {
		t.Fatalf("ParseOrgCursor(%q) = %s, %v; want %s", organizationCursor, got, err, organizationID)
	}

	userID := UserID(uuid.MustParse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
	memberCursor := EncodeMemberCursor(userID)
	if got, err := ParseMemberCursor(memberCursor); err != nil || got != userID {
		t.Fatalf("ParseMemberCursor(%q) = %s, %v; want %s", memberCursor, got, err, userID)
	}
	if _, err := ParseOrgCursor(memberCursor); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("ParseOrgCursor(member cursor) error = %v, want ErrInvalidCursor", err)
	}
	for _, value := range []string{"org1_invalid", strings.Repeat("x", 257)} {
		if _, err := ParseOrgCursor(value); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("ParseOrgCursor(%q) error = %v, want ErrInvalidCursor", value, err)
		}
	}
	if _, err := ParseOrgCursor(EncodeOrgCursor(OrgID(uuid.Nil))); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("ParseOrgCursor(zero ID) error = %v, want ErrInvalidCursor", err)
	}
}
