package vault

import (
	"encoding/binary"
	"errors"
)

const peerMessageDomain = "skills:peer:v1\x00"

type OrgID string

type EdgeKind string

const (
	EdgePeer     EdgeKind = "peer"
	EdgeRecovery EdgeKind = "recovery"
)

type Edge struct {
	Owner    OrgID
	Delegate OrgID
	Kind     EdgeKind
}

type PeerMessage struct {
	ParticipantA OrgID
	ParticipantB OrgID
	Schema       string
	Nonce        []byte
	ExpiresAt    uint64
	Purpose      string
}

func (message PeerMessage) MarshalBinary() ([]byte, error) {
	if message.ParticipantA == "" || message.ParticipantB == "" || message.ParticipantA == message.ParticipantB {
		return nil, errors.New("peer message needs two distinct participants")
	}
	if message.Schema == "" || len(message.Nonce) == 0 || message.ExpiresAt == 0 || message.Purpose == "" {
		return nil, errors.New("peer message is missing a required field")
	}

	first, second := message.ParticipantA, message.ParticipantB
	if second < first {
		first, second = second, first
	}
	capacity := len(peerMessageDomain) + 5*4 + 8 +
		len(first) + len(second) + len(message.Schema) +
		len(message.Nonce) + len(message.Purpose)
	encoded := make([]byte, 0, capacity)
	encoded = append(encoded, peerMessageDomain...)
	var err error
	encoded, err = appendStringField(encoded, string(first))
	if err != nil {
		return nil, err
	}
	encoded, err = appendStringField(encoded, string(second))
	if err != nil {
		return nil, err
	}
	encoded, err = appendStringField(encoded, message.Schema)
	if err != nil {
		return nil, err
	}
	encoded, err = appendLengthPrefixed(encoded, message.Nonce)
	if err != nil {
		return nil, err
	}
	var expiry [8]byte
	binary.BigEndian.PutUint64(expiry[:], message.ExpiresAt)
	encoded = append(encoded, expiry[:]...)
	encoded, err = appendStringField(encoded, message.Purpose)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func AllowsRecoveryVulnerable(owner, delegate OrgID, edges []Edge) bool {
	for _, edge := range edges {
		if edge.Owner == owner && edge.Delegate == delegate {
			return true
		}
	}
	return false
}

func AllowsRecoveryFixed(owner, delegate OrgID, edges []Edge) bool {
	for _, edge := range edges {
		if edge.Owner == owner && edge.Delegate == delegate && edge.Kind == EdgeRecovery {
			return true
		}
	}
	return false
}

func appendLengthPrefixed(dst, field []byte) ([]byte, error) {
	var err error
	dst, err = appendFieldLength(dst, len(field))
	if err != nil {
		return nil, err
	}
	return append(dst, field...), nil
}

func appendStringField(dst []byte, field string) ([]byte, error) {
	var err error
	dst, err = appendFieldLength(dst, len(field))
	if err != nil {
		return nil, err
	}
	return append(dst, field...), nil
}

func appendFieldLength(dst []byte, length int) ([]byte, error) {
	if uint64(length) > uint64(^uint32(0)) {
		return nil, errors.New("canonical field exceeds uint32 length")
	}
	var encodedLength [4]byte
	binary.BigEndian.PutUint32(encodedLength[:], uint32(length))
	return append(dst, encodedLength[:]...), nil
}
