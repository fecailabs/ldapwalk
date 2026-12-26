package message

import (
	"fmt"

	"github.com/fecailabs/ldapwalk/internal/ber"
)

const (
	OpBindRequest   byte = 0x60
	OpBindResponse  byte = 0x61
	OpUnbindRequest byte = 0x42
	OpSearchRequest byte = 0x63
	OpSearchEntry   byte = 0x64
	OpSearchDone    byte = 0x65
)

type Message struct {
	ID  int
	Tag byte
	Op  []byte
}

func Encode(id int, op []byte) []byte {
	return ber.Encode(ber.TagSequence, cat(ber.EncodeInt(ber.TagInteger, int64(id)), op))
}

func Unbind(id int) []byte {
	return Encode(id, ber.Encode(OpUnbindRequest, nil))
}

func Decode(data []byte) (Message, error) {
	tag, content, err := ber.Split(data)
	if err != nil {
		return Message{}, err
	}
	return DecodeParts(tag, content)
}

func DecodeParts(tag byte, content []byte) (Message, error) {
	if tag != ber.TagSequence {
		return Message{}, fmt.Errorf("ldap: expected sequence envelope, got tag 0x%02x", tag)
	}
	walker := ber.NewWalker(content)
	id, err := walker.Integer()
	if err != nil {
		return Message{}, fmt.Errorf("ldap: message id: %w", err)
	}
	opTag, opContent, err := walker.Next()
	if err != nil {
		return Message{}, fmt.Errorf("ldap: protocol op: %w", err)
	}
	return Message{ID: int(id), Tag: opTag, Op: opContent}, nil
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
