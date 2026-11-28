package domain

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPeerMessageBindsRequestPurposeExpirySchemaAndDirection(t *testing.T) {
	message := PeerMessage{
		RequestID: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
		Owner:     OrgID(uuid.MustParse("11111111-1111-4111-8111-111111111111")),
		Delegate:  OrgID(uuid.MustParse("22222222-2222-4222-8222-222222222222")),
		Schema:    "skills:peer:v1",
		ExpiresAt: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
	}
	canonical, err := message.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	variants := []struct {
		name   string
		mutate func(*PeerMessage)
	}{
		{name: "request identity", mutate: func(value *PeerMessage) { value.RequestID = uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb") }},
		{name: "owner", mutate: func(value *PeerMessage) { value.Owner = OrgID(uuid.MustParse("33333333-3333-4333-8333-333333333333")) }},
		{name: "delegate", mutate: func(value *PeerMessage) {
			value.Delegate = OrgID(uuid.MustParse("44444444-4444-4444-8444-444444444444"))
		}},
		{name: "expiry", mutate: func(value *PeerMessage) { value.ExpiresAt = value.ExpiresAt.Add(time.Second) }},
		{name: "schema", mutate: func(value *PeerMessage) { value.Schema = "skills:peer:v2" }},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			changed := message
			variant.mutate(&changed)
			encoded, err := changed.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			if bytes.Equal(canonical, encoded) {
				t.Fatalf("canonical message did not bind %s", variant.name)
			}
		})
	}
	if bytes.Contains(canonical, []byte("federation.peer")) == false {
		t.Fatal("canonical message does not bind its purpose")
	}
}

func TestPeerAttestationRoundTripAndRejectMalformedEncodings(t *testing.T) {
	message := PeerMessage{
		RequestID: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
		Owner:     OrgID(uuid.MustParse("11111111-1111-4111-8111-111111111111")),
		Delegate:  OrgID(uuid.MustParse("22222222-2222-4222-8222-222222222222")),
		ExpiresAt: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
	}
	var signature BLSSignature
	for index := range signature {
		signature[index] = byte(index + 1)
	}
	encoded, err := EncodePeerAttestation(PeerAttestation{Message: message, Signature: signature})
	if err != nil {
		t.Fatalf("EncodePeerAttestation: %v", err)
	}
	decoded, err := ParsePeerAttestation(encoded)
	if err != nil {
		t.Fatalf("ParsePeerAttestation: %v", err)
	}
	if decoded.Message != message || decoded.Signature != signature {
		t.Fatalf("round trip = %#v, want %#v", decoded, PeerAttestation{Message: message, Signature: signature})
	}

	decodedBytes, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode test attestation: %v", err)
	}
	trailing := base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), decodedBytes...), 0))
	malformed := []struct {
		name  string
		value string
	}{
		{name: "empty", value: ""},
		{name: "bad base64", value: "%%%"},
		{name: "truncated", value: base64.RawURLEncoding.EncodeToString(decodedBytes[:len(decodedBytes)-1])},
		{name: "trailing bytes", value: trailing},
		{name: "noncanonical base64", value: encoded + "="},
	}
	for _, test := range malformed {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParsePeerAttestation(test.value); !errors.Is(err, ErrInvalidFederationProof) {
				t.Fatalf("ParsePeerAttestation() error = %v, want ErrInvalidFederationProof", err)
			}
		})
	}
}

func TestPeerMessageRejectsInvalidParticipantsAndExpiry(t *testing.T) {
	valid := PeerMessage{
		RequestID: uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
		Owner:     OrgID(uuid.MustParse("11111111-1111-4111-8111-111111111111")),
		Delegate:  OrgID(uuid.MustParse("22222222-2222-4222-8222-222222222222")),
		ExpiresAt: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
	}
	tests := []struct {
		name   string
		mutate func(*PeerMessage)
	}{
		{name: "zero request id", mutate: func(value *PeerMessage) { value.RequestID = uuid.Nil }},
		{name: "zero owner", mutate: func(value *PeerMessage) { value.Owner = OrgID{} }},
		{name: "zero delegate", mutate: func(value *PeerMessage) { value.Delegate = OrgID{} }},
		{name: "same participants", mutate: func(value *PeerMessage) { value.Delegate = value.Owner }},
		{name: "zero expiry", mutate: func(value *PeerMessage) { value.ExpiresAt = time.Time{} }},
		{name: "subsecond expiry", mutate: func(value *PeerMessage) { value.ExpiresAt = value.ExpiresAt.Add(time.Nanosecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := valid
			test.mutate(&message)
			if _, err := message.MarshalBinary(); !errors.Is(err, ErrInvalidPeerMessage) {
				t.Fatalf("MarshalBinary() error = %v, want ErrInvalidPeerMessage", err)
			}
		})
	}
}

func TestFederationKeyAndSignatureParsersRequireExactLengths(t *testing.T) {
	tests := []struct {
		name string
		call func([]byte) error
	}{
		{name: "private key", call: func(value []byte) error { _, err := BLSPrivateKeyFromBytes(value); return err }},
		{name: "public key", call: func(value []byte) error { _, err := BLSPublicKeyFromBytes(value); return err }},
		{name: "proof", call: func(value []byte) error { _, err := ProofOfPossessionFromBytes(value); return err }},
		{name: "signature", call: func(value []byte) error { _, err := BLSSignatureFromBytes(value); return err }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call([]byte{1, 2, 3}); err == nil {
				t.Fatal("parser accepted a truncated encoding")
			}
		})
	}
}
