package domain

import (
	"encoding/base64"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

var (
	ErrInvalidOrganizationName = errors.New("domain: invalid organization name")
	ErrInvalidOrgRole          = errors.New("domain: invalid organization role")
	ErrInvalidCursor           = errors.New("domain: invalid pagination cursor")
	ErrInvalidPageLimit        = errors.New("domain: invalid page limit")
	ErrOrganizationNotFound    = errors.New("domain: organization not found")
	ErrMembershipNotFound      = errors.New("domain: organization membership not found")
	ErrPermissionDenied        = errors.New("domain: permission denied")
	ErrInvalidInvitationToken  = errors.New("domain: invalid invitation token")
	ErrInvitationNotFound      = errors.New("domain: invitation not found")
	ErrInvitationExpired       = errors.New("domain: invitation expired")
	ErrInvitationUsed          = errors.New("domain: invitation already used")
	ErrInvitationConflict      = errors.New("domain: invitation conflict")
	ErrMembershipConflict      = errors.New("domain: membership conflict")
	ErrOwnerRoleProtected      = errors.New("domain: owner role is protected")
)

const (
	organizationNameMaxRunes = 128
	organizationCursorPrefix = "org1."
	memberCursorPrefix       = "mem1."
	cursorMaxLength          = 256
)

// OrgID identifies an organization.
type OrgID uuid.UUID

// String returns the canonical UUID representation.
func (id OrgID) String() string {
	return uuid.UUID(id).String()
}

// ParseOrgID parses an organization identifier.
func ParseOrgID(value string) (OrgID, error) {
	id, err := uuid.Parse(value)
	if err != nil {
		return OrgID{}, err
	}
	return OrgID(id), nil
}

// InvitationID identifies an invitation record without exposing its token hash.
type InvitationID uuid.UUID

// String returns the canonical UUID representation.
func (id InvitationID) String() string {
	return uuid.UUID(id).String()
}

// OrganizationName is a trimmed, non-empty organization display name.
type OrganizationName string

// NormalizeOrganizationName trims outer whitespace and validates a display name.
func NormalizeOrganizationName(value string) (OrganizationName, error) {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) == 0 || utf8.RuneCountInString(value) > organizationNameMaxRunes {
		return "", ErrInvalidOrganizationName
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return "", ErrInvalidOrganizationName
		}
	}
	return OrganizationName(value), nil
}

// OrgRole is one user's role in one organization.
type OrgRole string

const (
	OrgRoleOwner  OrgRole = "owner"
	OrgRoleIssuer OrgRole = "issuer"
	OrgRoleMember OrgRole = "member"
)

// ParseOrgRole validates a role stored on a membership.
func ParseOrgRole(value string) (OrgRole, error) {
	role := OrgRole(value)
	switch role {
	case OrgRoleOwner, OrgRoleIssuer, OrgRoleMember:
		return role, nil
	default:
		return "", ErrInvalidOrgRole
	}
}

// ParseAssignableOrgRole validates a role that an invitation or owner may assign.
func ParseAssignableOrgRole(value string) (OrgRole, error) {
	role, err := ParseOrgRole(value)
	if err != nil || role == OrgRoleOwner {
		return "", ErrInvalidOrgRole
	}
	return role, nil
}

// Organization is visible to one of its memberships and includes that user's role.
type Organization struct {
	ID        OrgID
	Name      OrganizationName
	Role      OrgRole
	CreatedAt time.Time
}

// Member is one organization membership.
type Member struct {
	UserID   UserID
	Username Username
	Role     OrgRole
	JoinedAt time.Time
}

// OrganizationMembership is the result of accepting an invitation.
type OrganizationMembership struct {
	OrganizationID   OrgID
	OrganizationName OrganizationName
	Role             OrgRole
}

// Invitation contains the one-time token only for the response that creates it.
type Invitation struct {
	ID             InvitationID
	OrganizationID OrgID
	Token          string
	Role           OrgRole
	ExpiresAt      time.Time
}

// EncodeOrgCursor encodes the last organization ID in a versioned cursor.
func EncodeOrgCursor(id OrgID) string {
	value := uuid.UUID(id)
	return organizationCursorPrefix + base64.RawURLEncoding.EncodeToString(value[:])
}

// ParseOrgCursor parses an organization pagination cursor.
func ParseOrgCursor(value string) (OrgID, error) {
	id, err := parseCursor(value, organizationCursorPrefix)
	if err != nil {
		return OrgID{}, err
	}
	return OrgID(id), nil
}

// EncodeMemberCursor encodes the last member ID in a versioned cursor.
func EncodeMemberCursor(id UserID) string {
	value := uuid.UUID(id)
	return memberCursorPrefix + base64.RawURLEncoding.EncodeToString(value[:])
}

// ParseMemberCursor parses a member pagination cursor.
func ParseMemberCursor(value string) (UserID, error) {
	id, err := parseCursor(value, memberCursorPrefix)
	if err != nil {
		return UserID{}, err
	}
	return UserID(id), nil
}

func parseCursor(value, prefix string) (uuid.UUID, error) {
	if len(value) > cursorMaxLength || !strings.HasPrefix(value, prefix) {
		return uuid.Nil, ErrInvalidCursor
	}
	encoded := strings.TrimPrefix(value, prefix)
	if len(encoded) != base64.RawURLEncoding.EncodedLen(16) {
		return uuid.Nil, ErrInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 16 || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return uuid.Nil, ErrInvalidCursor
	}
	id, err := uuid.FromBytes(raw)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, ErrInvalidCursor
	}
	return id, nil
}
