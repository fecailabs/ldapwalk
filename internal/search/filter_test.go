package search

import (
	"encoding/hex"
	"testing"
)

func TestFilterEncodeEquality(t *testing.T) {
	got := hex.EncodeToString(Equality("uid", "admin").Encode())
	want := "a30c0403756964040561646d696e"
	if got != want {
		t.Errorf("equality filter = %s, want %s", got, want)
	}
}

func TestFilterEncodePresent(t *testing.T) {
	got := hex.EncodeToString(Present("objectClass").Encode())
	want := "870b6f626a656374436c617373"
	if got != want {
		t.Errorf("present filter = %s, want %s", got, want)
	}
}

func TestFilterEncodeOrCompound(t *testing.T) {
	filter := Or(Present("uid"), Present("objectClass"))
	want := "a112" + "8703756964" + "870b6f626a656374436c617373"
	if got := hex.EncodeToString(filter.Encode()); got != want {
		t.Errorf("or filter = %s, want %s", got, want)
	}
}

func TestFilterEncodeAndNotCompound(t *testing.T) {
	filter := And(Present("objectClass"), Not(Present("uid")))
	want := "a014870b6f626a656374436c617373a2058703756964"
	if got := hex.EncodeToString(filter.Encode()); got != want {
		t.Errorf("and/not filter = %s, want %s", got, want)
	}
}

func TestFilterEncodeSubstringVectors(t *testing.T) {
	cases := []struct {
		name   string
		filter Filter
		want   string
	}{
		{"initial and final", Substring("uid", "a", nil, "min"), "a40f0403756964300880016182036d696e"},
		{"any only", Substring("uid", "", []string{"admin"}, ""), "a40e04037569643007810561646d696e"},
		{"final only", Substring("uid", "", nil, "min"), "a40c0403756964300582036d696e"},
		{"escaped star in any", Substring("uid", "", []string{"a*b"}, ""), "a40c040375696430058103612a62"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(c.filter.Encode()); got != c.want {
			t.Errorf("%s = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestFilterStringForms(t *testing.T) {
	cases := []struct {
		name   string
		filter Filter
		want   string
	}{
		{"equality", Equality("uid", "admin"), "(uid=admin)"},
		{"present", Present("objectClass"), "(objectClass=*)"},
		{"and", And(Equality("objectClass", "person"), Equality("uid", "admin")), "(&(objectClass=person)(uid=admin))"},
		{"or", Or(Equality("uid", "a"), Equality("uid", "b")), "(|(uid=a)(uid=b))"},
		{"not", Not(Present("objectClass")), "(!(objectClass=*))"},
		{"escaped value", Equality("uid", "ad*(min)"), "(uid=ad\\2a\\28min\\29)"},
		{"substring any", Substring("uid", "", []string{"admin"}, ""), "(uid=*admin*)"},
		{"substring initial final", Substring("uid", "a", nil, "min"), "(uid=a*min)"},
	}
	for _, c := range cases {
		if got := c.filter.String(); got != c.want {
			t.Errorf("%s: String() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFilterEncodeUnknownTagIsEmpty(t *testing.T) {
	if got := (Filter{Tag: 0xff}).Encode(); got != nil {
		t.Errorf("unknown tag encoded to %x, want nil", got)
	}
	if got := (Filter{Tag: 0xff}).String(); got != "" {
		t.Errorf("unknown tag rendered to %q, want empty", got)
	}
}
