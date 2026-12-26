package search

import (
	"testing"
)

func TestParseForms(t *testing.T) {
	cases := []struct {
		input  string
		expect Filter
	}{
		{"(uid=admin)", Equality("uid", "admin")},
		{"(objectClass=*)", Present("objectClass")},
		{"(uid=a*)", Substring("uid", "a", nil, "")},
		{"(uid=*admin*)", Substring("uid", "", []string{"admin"}, "")},
		{"(uid=*min)", Substring("uid", "", nil, "min")},
		{"(uid=**)", Substring("uid", "", []string{""}, "")},
		{"(|(uid=admin)(objectClass=*))", Or(Equality("uid", "admin"), Present("objectClass"))},
		{"(&(objectClass=person)(uid=admin))", And(Equality("objectClass", "person"), Equality("uid", "admin"))},
		{"(!(objectClass=person))", Not(Equality("objectClass", "person"))},
		{"(&(|(uid=a)(uid=b))(objectClass=x))", And(Or(Equality("uid", "a"), Equality("uid", "b")), Equality("objectClass", "x"))},
	}
	for _, c := range cases {
		parsed, err := Parse(c.input)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.input, err)
			continue
		}
		if string(parsed.Encode()) != string(c.expect.Encode()) {
			t.Errorf("Parse(%q) encoded %x, want %x", c.input, parsed.Encode(), c.expect.Encode())
		}
	}
}

func TestParseHexEscapes(t *testing.T) {
	cases := []struct {
		input string
		value string
	}{
		{"(uid=ad\\2amin)", "ad*min"},
		{"(uid=a\\00b)", "a\x00b"},
		{"(uid=\\28x\\29)", "(x)"},
		{"(uid=\\5cdir)", "\\dir"},
		{"(uid=a\\2AB)", "a*B"},
	}
	for _, c := range cases {
		parsed, err := Parse(c.input)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.input, err)
			continue
		}
		if parsed.Tag != FilterEquality || parsed.Value != c.value {
			t.Errorf("Parse(%q) = tag 0x%02x value %q, want equality %q", c.input, parsed.Tag, parsed.Value, c.value)
		}
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	inputs := []string{
		"",
		"uid=admin",
		"(uid=admin",
		"(uid=admin)extra",
		"()",
		"(&(uid=a)",
		"&(uid=a)",
		"(uid=a))",
		"(uid",
		"(>=admin)",
		"(uid>=admin)",
		"(uid:dn:=admin)",
		"(uid=\\2)",
		"(uid=\\zz)",
		"(!)",
	}
	for _, input := range inputs {
		if _, err := Parse(input); err == nil {
			t.Errorf("Parse(%q) should fail", input)
		}
	}
}

func TestParseStringRoundTrip(t *testing.T) {
	filters := []Filter{
		Equality("uid", "admin"),
		Equality("uid", "ad*(min)\":\""),
		Equality("uid", "a\x00b"),
		Present("objectClass"),
		Substring("uid", "a", nil, "min"),
		Substring("uid", "", []string{"ad", "min"}, ""),
		Substring("uid", "", []string{"a*b"}, ""),
		Not(Equality("objectClass", "person")),
		And(Equality("objectClass", "person"), Not(Equality("uid", "root"))),
		Or(Equality("uid", "a"), Equality("uid", "b"), Present("mail")),
	}
	for _, filter := range filters {
		rendered := filter.String()
		parsed, err := Parse(rendered)
		if err != nil {
			t.Errorf("Parse(%q): %v", rendered, err)
			continue
		}
		if string(parsed.Encode()) != string(filter.Encode()) {
			t.Errorf("round trip of %q changed encoding: %x vs %x", rendered, parsed.Encode(), filter.Encode())
		}
		if again := parsed.String(); again != rendered {
			t.Errorf("render %q became %q", rendered, again)
		}
	}
}

func TestValidAttribute(t *testing.T) {
	valid := []string{"uid", "objectClass", "mail", "cn-x.y_z", "attribute;binary", "héllo"}
	invalid := []string{"", "(uid", "uid=*", "a b", "uid=password", "*", "|(uid"}
	for _, name := range valid {
		if !ValidAttribute(name) {
			t.Errorf("ValidAttribute(%q) = false, want true", name)
		}
	}
	for _, name := range invalid {
		if ValidAttribute(name) {
			t.Errorf("ValidAttribute(%q) = true, want false", name)
		}
	}
}
