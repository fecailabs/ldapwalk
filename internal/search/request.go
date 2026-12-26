package search

import (
	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/message"
)

type Scope int

const (
	ScopeBase Scope = 0
	ScopeOne  Scope = 1
	ScopeSub  Scope = 2
)

func (s Scope) String() string {
	switch s {
	case ScopeBase:
		return "baseObject"
	case ScopeOne:
		return "singleLevel"
	case ScopeSub:
		return "wholeSubtree"
	}
	return "unknown"
}

type Request struct {
	Base       string
	Scope      Scope
	Filter     Filter
	Attributes []string
	SizeLimit  int
}

func (r Request) Encode() []byte {
	var attributes []byte
	for _, name := range r.Attributes {
		attributes = append(attributes, ber.Encode(ber.TagOctetString, []byte(name))...)
	}
	return ber.Encode(message.OpSearchRequest, cat(
		ber.Encode(ber.TagOctetString, []byte(r.Base)),
		ber.EncodeInt(ber.TagEnumerated, int64(r.Scope)),
		ber.EncodeInt(ber.TagEnumerated, 0),
		ber.EncodeInt(ber.TagInteger, int64(r.SizeLimit)),
		ber.EncodeInt(ber.TagInteger, 0),
		ber.Encode(ber.TagBoolean, []byte{0x00}),
		r.Filter.Encode(),
		ber.Encode(ber.TagSequence, attributes),
	))
}
