package domain

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

var (
	ErrInvalidFederationKey    = errors.New("domain: invalid federation key")
	ErrInvalidFederationProof  = errors.New("domain: invalid federation proof")
	ErrInvalidPeerMessage      = errors.New("domain: invalid peer message")
	ErrInvalidPeerRequest      = errors.New("domain: invalid peer request")
	ErrPeerRequestExpired      = errors.New("domain: peer request expired")
	ErrFederationConflict      = errors.New("domain: federation conflict")
	ErrFederationKeyNotFound   = errors.New("domain: federation key not found")
	ErrFederationKeyNotManaged = errors.New("domain: federation key is not managed")
	ErrPeerRequestNotFound     = errors.New("domain: peer request not found")
	ErrFederationEdgeNotFound  = errors.New("domain: federation edge not found")
)

const (
	BLSPrivateKeySize        = 32
	BLSPublicKeySize         = 48
	ProofOfPossessionSize    = 96
	BLSSignatureSize         = 96
	FederationKeyIDMaxBytes  = 128
	PeerMessageSchemaMaxSize = 128
	peerMessagePurpose       = "federation.peer-approval"
	peerMessageDomain        = "skills:federation:peer:v1\x00"
)

const peerRequestCursorPrefix = "req1."

type BLSPrivateKey [BLSPrivateKeySize]byte

type BLSPublicKey [BLSPublicKeySize]byte

type ProofOfPossession [ProofOfPossessionSize]byte

type BLSSignature [BLSSignatureSize]byte

func BLSPrivateKeyFromBytes(value []byte) (BLSPrivateKey, error) {
	var key BLSPrivateKey

	if len(value) != len(key) {
		return key, ErrInvalidFederationKey
	}

	copy(key[:], value)
	return key, nil
}

func BLSPublicKeyFromBytes(value []byte) (BLSPublicKey, error) {
	var key BLSPublicKey

	if len(value) != len(key) {
		return key, ErrInvalidFederationKey
	}

	copy(key[:], value)
	return key, nil
}

func ProofOfPossessionFromBytes(value []byte) (ProofOfPossession, error) {
	var proof ProofOfPossession

	if len(value) != len(proof) {
		return proof, ErrInvalidFederationProof
	}

	copy(proof[:], value)
	return proof, nil
}

func BLSSignatureFromBytes(value []byte) (BLSSignature, error) {
	var signature BLSSignature

	if len(value) != len(signature) {
		return signature, ErrInvalidFederationProof
	}

	copy(signature[:], value)
	return signature, nil
}

func NormalizeFederationKeyID(value string) (string, error) {
	if value == "" || len(value) > FederationKeyIDMaxBytes || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return "", ErrInvalidFederationKey
	}

	for _, character := range value {
		if unicode.IsControl(character) {
			return "", ErrInvalidFederationKey
		}
	}

	return value, nil
}

type OrganizationKey struct {
	OrganizationID OrgID
	KeyID          string
	PublicKey      BLSPublicKey
	PrivateKey     BLSPrivateKey
	Managed        bool
	CreatedAt      time.Time
}

type PeerRequestID uuid.UUID

func ParsePeerRequestID(value string) (PeerRequestID, error) {
	id, err := uuid.Parse(value)

	if err != nil || id == uuid.Nil {
		return PeerRequestID{}, ErrInvalidPeerRequest
	}

	return PeerRequestID(id), nil
}

func (id PeerRequestID) String() string {
	return uuid.UUID(id).String()
}

func (id PeerRequestID) UUID() uuid.UUID {
	return uuid.UUID(id)
}

func EncodePeerRequestCursor(id PeerRequestID) string {
	value := uuid.UUID(id)
	return peerRequestCursorPrefix + base64.RawURLEncoding.EncodeToString(value[:])
}

func ParsePeerRequestCursor(value string) (PeerRequestID, error) {
	id, err := parseCursor(value, peerRequestCursorPrefix)

	if err != nil {
		return PeerRequestID{}, err
	}

	return PeerRequestID(id), nil
}

type PeerRequestStatus string

const (
	PeerRequestPending  PeerRequestStatus = "pending"
	PeerRequestApproved PeerRequestStatus = "approved"
)

type PeerApproval struct {
	Participant OrgID
	Signature   BLSSignature
}

type PeerRequest struct {
	ID                 PeerRequestID
	OrganizationID     OrgID
	PeerOrganizationID OrgID
	ExpiresAt          time.Time
	CreatedAt          time.Time
	Status             PeerRequestStatus
	Approvals          []PeerApproval
}

type PeerRequestSummary struct {
	Request              PeerRequest
	OrganizationName     OrganizationName
	PeerOrganizationName OrganizationName
}

func (request PeerRequest) Message() PeerMessage {
	return PeerMessage{
		RequestID: request.ID.UUID(),
		Owner:     request.OrganizationID,
		Delegate:  request.PeerOrganizationID,
		ExpiresAt: request.ExpiresAt,
	}
}

type FederationEdgeKind string

const (
	FederationEdgePeer     FederationEdgeKind = "peer"
	FederationEdgeRecovery FederationEdgeKind = "recovery"
)

type FederationEdge struct {
	Owner     OrgID
	Delegate  OrgID
	Kind      FederationEdgeKind
	RequestID PeerRequestID
	CreatedAt time.Time
}

type FederationPeer struct {
	OrganizationID OrgID
	PeerID         OrgID
	PeerName       OrganizationName
	Recovery       bool
	CreatedAt      time.Time
}

type PeerMessage struct {
	RequestID uuid.UUID
	Owner     OrgID
	Delegate  OrgID
	Schema    string
	ExpiresAt time.Time
}

func (message PeerMessage) MarshalBinary() ([]byte, error) {
	if message.RequestID == uuid.Nil || uuid.UUID(message.Owner) == uuid.Nil || uuid.UUID(message.Delegate) == uuid.Nil || message.Owner == message.Delegate || message.ExpiresAt.IsZero() || message.ExpiresAt.Nanosecond() != 0 || message.ExpiresAt.Unix() <= 0 || !validPeerSchema(message.Schema) {
		return nil, ErrInvalidPeerMessage
	}

	capacity := len(peerMessageDomain) + 4 + len(peerMessagePurpose) + 16 + 16 + 16 + 4 + len(message.Schema) + 8
	encoded := make([]byte, 0, capacity)
	encoded = append(encoded, peerMessageDomain...)
	encoded = appendStringField(encoded, peerMessagePurpose)
	encoded = append(encoded, message.RequestID[:]...)
	encoded = append(encoded, message.Owner[:]...)
	encoded = append(encoded, message.Delegate[:]...)
	encoded = appendStringField(encoded, message.Schema)

	var expiry [8]byte

	binary.BigEndian.PutUint64(expiry[:], uint64(message.ExpiresAt.Unix()))
	encoded = append(encoded, expiry[:]...)
	return encoded, nil
}

type PeerAttestation struct {
	Message   PeerMessage
	Signature BLSSignature
}

func EncodePeerAttestation(attestation PeerAttestation) (string, error) {
	message, err := attestation.Message.MarshalBinary()

	if err != nil {
		return "", err
	}

	encoded := make([]byte, 0, len(message)+len(attestation.Signature))
	encoded = append(encoded, message...)
	encoded = append(encoded, attestation.Signature[:]...)
	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

func ParsePeerAttestation(value string) (PeerAttestation, error) {
	var attestation PeerAttestation

	if value == "" || len(value) > 512 {
		return attestation, ErrInvalidFederationProof
	}

	encoded, err := base64.RawURLEncoding.DecodeString(value)

	if err != nil || base64.RawURLEncoding.EncodeToString(encoded) != value || len(encoded) < len(peerMessageDomain)+4+len(peerMessagePurpose)+16+16+16+4+8+BLSSignatureSize {
		return attestation, ErrInvalidFederationProof
	}

	messageBytes := encoded[:len(encoded)-BLSSignatureSize]
	signature, err := BLSSignatureFromBytes(encoded[len(encoded)-BLSSignatureSize:])

	if err != nil {
		return attestation, ErrInvalidFederationProof
	}

	message, err := parsePeerMessage(messageBytes)

	if err != nil {
		return attestation, ErrInvalidFederationProof
	}

	canonical, err := message.MarshalBinary()

	if err != nil || !bytes.Equal(canonical, messageBytes) {
		return attestation, ErrInvalidFederationProof
	}

	attestation.Message = message
	attestation.Signature = signature
	return attestation, nil
}

func parsePeerMessage(encoded []byte) (PeerMessage, error) {
	var message PeerMessage

	if !bytes.HasPrefix(encoded, []byte(peerMessageDomain)) {
		return message, ErrInvalidPeerMessage
	}

	encoded = encoded[len(peerMessageDomain):]
	purpose, rest, err := readStringField(encoded)

	if err != nil || purpose != peerMessagePurpose {
		return message, ErrInvalidPeerMessage
	}

	const identifiersSize = 16 + 16 + 16

	if len(rest) < identifiersSize+4+8 {
		return message, ErrInvalidPeerMessage
	}

	copy(message.RequestID[:], rest[:16])
	rest = rest[16:]
	copy(message.Owner[:], rest[:16])
	rest = rest[16:]
	copy(message.Delegate[:], rest[:16])
	rest = rest[16:]
	message.Schema, rest, err = readStringField(rest)

	if err != nil || len(rest) != 8 {
		return PeerMessage{}, ErrInvalidPeerMessage
	}

	expiresAt := binary.BigEndian.Uint64(rest)

	if expiresAt > math.MaxInt64 {
		return PeerMessage{}, ErrInvalidPeerMessage
	}

	message.ExpiresAt = time.Unix(int64(expiresAt), 0).UTC()
	return message, nil
}

func appendStringField(dst []byte, value string) []byte {
	var length [4]byte

	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	dst = append(dst, length[:]...)
	return append(dst, value...)
}

func readStringField(encoded []byte) (string, []byte, error) {
	if len(encoded) < 4 {
		return "", nil, ErrInvalidPeerMessage
	}

	length := binary.BigEndian.Uint32(encoded[:4])
	encoded = encoded[4:]

	if uint64(length) > uint64(len(encoded)) {
		return "", nil, ErrInvalidPeerMessage
	}

	return string(encoded[:length]), encoded[length:], nil
}

func validPeerSchema(value string) bool {
	if len(value) > PeerMessageSchemaMaxSize || !utf8.ValidString(value) {
		return false
	}

	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}

	return true
}

func EncodeFederationCursor(id OrgID) string {
	encoded := make([]byte, 0, 3+16)
	encoded = append(encoded, 'f', '1', ':')
	encoded = append(encoded, id[:]...)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func ParseFederationCursor(value string) (OrgID, error) {
	var id OrgID

	encoded, err := base64.RawURLEncoding.DecodeString(value)

	if err != nil || base64.RawURLEncoding.EncodeToString(encoded) != value || len(encoded) != 3+16 || string(encoded[:3]) != "f1:" {
		return id, ErrInvalidCursor
	}

	copy(id[:], encoded[3:])

	if uuid.UUID(id) == uuid.Nil {
		return OrgID{}, ErrInvalidCursor
	}

	return id, nil
}

func (edge FederationEdge) Validate() error {
	if edge.Owner == edge.Delegate || uuid.UUID(edge.Owner) == uuid.Nil || uuid.UUID(edge.Delegate) == uuid.Nil || edge.RequestID == PeerRequestID(uuid.Nil) || (edge.Kind != FederationEdgePeer && edge.Kind != FederationEdgeRecovery) {
		return fmt.Errorf("%w: invalid federation edge", ErrInvalidPeerRequest)
	}

	return nil
}
