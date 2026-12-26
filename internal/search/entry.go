package search

import (
	"fmt"
	"strings"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/message"
)

type Attribute struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

type Entry struct {
	DN         string      `json:"dn"`
	Attributes []Attribute `json:"attributes"`
}

type Done struct {
	ResultCode int
	MatchedDN  string
	Diagnostic string
}

func ParseEntry(data []byte) (Entry, error) {
	msg, err := message.Decode(data)
	if err != nil {
		return Entry{}, err
	}
	if msg.Tag != message.OpSearchEntry {
		return Entry{}, fmt.Errorf("ldap: expected search result entry, got tag 0x%02x", msg.Tag)
	}
	return ParseEntryOp(msg.Op)
}

func ParseEntryOp(op []byte) (Entry, error) {
	walker := ber.NewWalker(op)
	dn, err := walker.OctetString()
	if err != nil {
		return Entry{}, fmt.Errorf("ldap: entry dn: %w", err)
	}
	attrsTag, attrsVal, err := walker.Next()
	if err != nil {
		return Entry{}, fmt.Errorf("ldap: entry attributes: %w", err)
	}
	if attrsTag != ber.TagSequence {
		return Entry{}, fmt.Errorf("ldap: expected attribute list, got tag 0x%02x", attrsTag)
	}
	entry := Entry{DN: dn}
	attrs := ber.NewWalker(attrsVal)
	for !attrs.Done() {
		attrTag, attrVal, err := attrs.Next()
		if err != nil {
			return Entry{}, fmt.Errorf("ldap: partial attribute: %w", err)
		}
		if attrTag != ber.TagSequence {
			return Entry{}, fmt.Errorf("ldap: expected partial attribute, got tag 0x%02x", attrTag)
		}
		attribute, err := parsePartialAttribute(attrVal)
		if err != nil {
			return Entry{}, err
		}
		entry.Attributes = append(entry.Attributes, attribute)
	}
	return entry, nil
}

func parsePartialAttribute(data []byte) (Attribute, error) {
	pa := ber.NewWalker(data)
	name, err := pa.OctetString()
	if err != nil {
		return Attribute{}, fmt.Errorf("ldap: attribute name: %w", err)
	}
	valuesTag, valuesVal, err := pa.Next()
	if err != nil {
		return Attribute{}, fmt.Errorf("ldap: attribute values: %w", err)
	}
	if valuesTag != ber.TagSet {
		return Attribute{}, fmt.Errorf("ldap: expected value set, got tag 0x%02x", valuesTag)
	}
	attribute := Attribute{Name: name}
	values := ber.NewWalker(valuesVal)
	for !values.Done() {
		_, value, err := values.Next()
		if err != nil {
			return Attribute{}, fmt.Errorf("ldap: attribute value: %w", err)
		}
		attribute.Values = append(attribute.Values, string(value))
	}
	return attribute, nil
}

func ParseDone(data []byte) (Done, error) {
	msg, err := message.Decode(data)
	if err != nil {
		return Done{}, err
	}
	if msg.Tag != message.OpSearchDone {
		return Done{}, fmt.Errorf("ldap: expected search result done, got tag 0x%02x", msg.Tag)
	}
	return ParseDoneOp(msg.Op)
}

func ParseDoneOp(op []byte) (Done, error) {
	walker := ber.NewWalker(op)
	code, err := walker.Integer()
	if err != nil {
		return Done{}, fmt.Errorf("ldap: done result code: %w", err)
	}
	matched, err := walker.OctetString()
	if err != nil {
		return Done{}, fmt.Errorf("ldap: done matched dn: %w", err)
	}
	diagnostic, err := walker.OctetString()
	if err != nil {
		return Done{}, fmt.Errorf("ldap: done diagnostic: %w", err)
	}
	return Done{ResultCode: int(code), MatchedDN: matched, Diagnostic: diagnostic}, nil
}

func (e Entry) Get(name string) []string {
	for _, attribute := range e.Attributes {
		if strings.EqualFold(attribute.Name, name) {
			return attribute.Values
		}
	}
	return nil
}

func (e Entry) Has(name string) bool {
	return len(e.Get(name)) > 0
}
