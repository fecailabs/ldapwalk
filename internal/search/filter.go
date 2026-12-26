package search

import (
	"strings"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/escape"
)

const (
	FilterAnd       byte = 0xa0
	FilterOr        byte = 0xa1
	FilterNot       byte = 0xa2
	FilterEquality  byte = 0xa3
	FilterSubstring byte = 0xa4
	FilterPresent   byte = 0x87
)

type Filter struct {
	Tag       byte
	Attribute string
	Value     string
	Initial   string
	Any       []string
	Final     string
	Children  []Filter
}

func Present(attribute string) Filter {
	return Filter{Tag: FilterPresent, Attribute: attribute}
}

func Equality(attribute, value string) Filter {
	return Filter{Tag: FilterEquality, Attribute: attribute, Value: value}
}

func Substring(attribute, initial string, any []string, final string) Filter {
	return Filter{Tag: FilterSubstring, Attribute: attribute, Initial: initial, Any: any, Final: final}
}

func Not(child Filter) Filter {
	return Filter{Tag: FilterNot, Children: []Filter{child}}
}

func And(children ...Filter) Filter {
	return Filter{Tag: FilterAnd, Children: children}
}

func Or(children ...Filter) Filter {
	return Filter{Tag: FilterOr, Children: children}
}

func (f Filter) Encode() []byte {
	switch f.Tag {
	case FilterPresent:
		return ber.Encode(FilterPresent, []byte(f.Attribute))
	case FilterEquality:
		return ber.Encode(FilterEquality, cat(
			ber.Encode(ber.TagOctetString, []byte(f.Attribute)),
			ber.Encode(ber.TagOctetString, []byte(f.Value)),
		))
	case FilterSubstring:
		var subsequences []byte
		if f.Initial != "" {
			subsequences = append(subsequences, ber.Encode(0x80, []byte(f.Initial))...)
		}
		for _, part := range f.Any {
			subsequences = append(subsequences, ber.Encode(0x81, []byte(part))...)
		}
		if f.Final != "" {
			subsequences = append(subsequences, ber.Encode(0x82, []byte(f.Final))...)
		} else if f.Initial == "" && len(f.Any) == 0 {
			subsequences = append(subsequences, ber.Encode(0x82, nil)...)
		}
		return ber.Encode(FilterSubstring, cat(
			ber.Encode(ber.TagOctetString, []byte(f.Attribute)),
			ber.Encode(ber.TagSequence, subsequences),
		))
	case FilterNot:
		return ber.Encode(FilterNot, f.Children[0].Encode())
	case FilterAnd, FilterOr:
		var content []byte
		for _, child := range f.Children {
			content = append(content, child.Encode()...)
		}
		return ber.Encode(f.Tag, content)
	}
	return nil
}

func (f Filter) String() string {
	switch f.Tag {
	case FilterPresent:
		return "(" + f.Attribute + "=*)"
	case FilterEquality:
		return "(" + f.Attribute + "=" + escape.Value(f.Value) + ")"
	case FilterSubstring:
		segments := make([]string, 0, len(f.Any)+2)
		segments = append(segments, escape.Value(f.Initial))
		for _, part := range f.Any {
			segments = append(segments, escape.Value(part))
		}
		segments = append(segments, escape.Value(f.Final))
		body := strings.Join(segments, "*")
		if !strings.Contains(body, "*") {
			body += "*"
		}
		return "(" + f.Attribute + "=" + body + ")"
	case FilterNot:
		return "(!" + f.Children[0].String() + ")"
	case FilterAnd:
		return "(" + "&" + childrenString(f.Children) + ")"
	case FilterOr:
		return "(" + "|" + childrenString(f.Children) + ")"
	}
	return ""
}

func childrenString(children []Filter) string {
	var out strings.Builder
	for _, child := range children {
		out.WriteString(child.String())
	}
	return out.String()
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
