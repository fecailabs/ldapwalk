package escape

import "testing"

func TestEscapeKnownVectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ad*(min)\":\"", "ad\\2a\\28min\\29\":\""},
		{"a*b", "a\\2ab"},
		{"a(b)c", "a\\28b\\29c"},
		{"a\\b", "a\\5cb"},
		{"a\x00b", "a\\00b"},
		{"*( )\\", "\\2a\\28 \\29\\5c"},
		{"plain", "plain"},
		{"", ""},
		{"uid=admin,dc=corp,dc=local", "uid=admin,dc=corp,dc=local"},
		{"héllo*", "h\xc3\xa9llo\\2a"},
	}
	for _, c := range cases {
		if got := Value(c.in); got != c.want {
			t.Errorf("Value(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEscapeNeverProducesRawSpecials(t *testing.T) {
	inputs := []string{"*", "(", ")", "\\", "\x00", "*()\\\x00", "**", ")("}
	for _, in := range inputs {
		out := Value(in)
		for i := 0; i < len(out); i++ {
			switch out[i] {
			case '\\':
				if i+2 >= len(out) || !isHex(out[i+1]) || !isHex(out[i+2]) {
					t.Errorf("Value(%q) = %q has malformed escape at offset %d", in, out, i)
					return
				}
				i += 2
			case '*', '(', ')', 0:
				t.Errorf("Value(%q) = %q has raw special byte at offset %d", in, out, i)
				return
			}
		}
	}
}

func TestEscapePreventsFilterCollisions(t *testing.T) {
	a := "*(\x00"
	b := "\\2a\\28\\00"
	if Value(a) == Value(b) {
		t.Errorf("distinct inputs %q and %q escaped to the same output", a, b)
	}
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
