package ber

import (
	"encoding/hex"
	"strings"
	"testing"
)

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestEncodeIntegerVectors(t *testing.T) {
	cases := []struct {
		value int64
		want  string
	}{
		{0, "020100"},
		{1, "020101"},
		{127, "02017f"},
		{128, "02020080"},
		{255, "020200ff"},
		{256, "02020100"},
		{65536, "0203010000"},
		{-1, "0201ff"},
		{-128, "020180"},
		{-129, "0202ff7f"},
		{-256, "0202ff00"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(EncodeInt(TagInteger, c.value))
		if got != c.want {
			t.Errorf("EncodeInt(TagInteger, %d) = %s, want %s", c.value, got, c.want)
		}
	}
}

func TestIntegerRoundTrip(t *testing.T) {
	values := []int64{0, 1, 42, 127, 128, 255, 256, 389, 49, 1000, 65536, 2147483, -1, -2, -128, -129, -65536}
	for _, v := range values {
		encoded := EncodeInt(TagEnumerated, v)
		tag, content, err := Split(encoded)
		if err != nil {
			t.Fatalf("Split(%d): %v", v, err)
		}
		if tag != TagEnumerated {
			t.Fatalf("tag = 0x%02x, want 0x%02x", tag, TagEnumerated)
		}
		got, err := DecodeInt(content)
		if err != nil {
			t.Fatalf("DecodeInt(%d): %v", v, err)
		}
		if got != v {
			t.Errorf("round trip %d became %d", v, got)
		}
	}
}

func TestDecodeIntegerRejectsBadContent(t *testing.T) {
	if _, err := DecodeInt(nil); err == nil {
		t.Error("DecodeInt(empty) should fail")
	}
	if _, err := DecodeInt(make([]byte, 9)); err == nil {
		t.Error("DecodeInt(9 bytes) should fail")
	}
}

func TestOctetStringRoundTrip(t *testing.T) {
	values := []string{"", "admin", "cn=admin,dc=corp,dc=local", "ad*(min)\":\""}
	for _, v := range values {
		encoded := Encode(TagOctetString, []byte(v))
		tag, content, err := Split(encoded)
		if err != nil {
			t.Fatalf("Split(%q): %v", v, err)
		}
		if tag != TagOctetString || string(content) != v {
			t.Errorf("round trip %q became tag 0x%02x %q", v, tag, content)
		}
	}
}

func TestLengthLongForm(t *testing.T) {
	got := hex.EncodeToString(Encode(TagOctetString, make([]byte, 200))[:4])
	if got != "0481c800" {
		t.Errorf("long-form prefix = %s, want 0481c800", got)
	}
}

func TestSplitRejectsShortAndTrailing(t *testing.T) {
	if _, _, err := Split([]byte{0x30}); err == nil {
		t.Error("Split(one byte) should fail")
	}
	if _, _, err := Split(mustHex(t, "300000")); err == nil {
		t.Error("Split(trailing bytes) should fail")
	}
}

func TestSplitRejectsOverlongDeclaration(t *testing.T) {
	if _, _, err := Split(mustHex(t, "300201")); err == nil {
		t.Error("Split(declared 2 bytes, 1 available) should fail")
	}
}

func TestSplitRejectsIndefiniteLength(t *testing.T) {
	if _, _, err := Split(mustHex(t, "3080")); err == nil {
		t.Error("Split(indefinite length) should fail")
	}
}

func TestAnonymousBindRequestVector(t *testing.T) {
	anonymousBind := Encode(TagSequence, cat(
		EncodeInt(TagInteger, 1),
		Encode(0x60, cat(
			EncodeInt(TagInteger, 3),
			Encode(TagOctetString, nil),
			Encode(ClassContext|0x00, nil),
		)),
	))
	want := "300c020101600702010304008000"
	if got := hex.EncodeToString(anonymousBind); got != want {
		t.Errorf("anonymous bind = %s, want %s", got, want)
	}
}

func TestBaseObjectSearchRequestVector(t *testing.T) {
	baseSearch := Encode(TagSequence, cat(
		EncodeInt(TagInteger, 2),
		Encode(0x63, cat(
			Encode(TagOctetString, nil),
			EncodeInt(TagEnumerated, 0),
			EncodeInt(TagEnumerated, 0),
			EncodeInt(TagInteger, 0),
			EncodeInt(TagInteger, 0),
			Encode(TagBoolean, []byte{0x00}),
			Encode(0x87, []byte("objectClass")),
			Encode(TagSequence, nil),
		)),
	))
	want := "3025020102632004000a01000a0100020100020100010100870b6f626a656374436c6173733000"
	if got := hex.EncodeToString(baseSearch); got != want {
		t.Errorf("base search = %s, want %s", got, want)
	}
}

func TestReaderConcatenatedTLVs(t *testing.T) {
	stream := cat(
		Encode(TagOctetString, []byte("abc")),
		EncodeInt(TagInteger, 5),
		Encode(TagSequence, nil),
	)
	reader := NewReader(strings.NewReader(string(stream)))
	wantTags := []byte{TagOctetString, TagInteger, TagSequence}
	for i, want := range wantTags {
		tag, content, err := reader.Read()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if tag != want {
			t.Errorf("read %d tag = 0x%02x, want 0x%02x", i, tag, want)
		}
		if i == 0 && string(content) != "abc" {
			t.Errorf("read %d content = %q, want abc", i, content)
		}
	}
	if _, _, err := reader.Read(); err == nil {
		t.Error("read past end should fail")
	}
}

func TestReaderRejectsOversizedLength(t *testing.T) {
	reader := NewReader(strings.NewReader(string(mustHex(t, "30847fffffff"))))
	if _, _, err := reader.Read(); err == nil {
		t.Error("oversized length should fail")
	}
}

func TestWalkerNestedIntegers(t *testing.T) {
	sequence := Encode(TagSequence, cat(
		EncodeInt(TagInteger, 2),
		EncodeInt(TagEnumerated, 49),
		Encode(TagOctetString, []byte("dc=corp,dc=local")),
	))
	_, content, err := Split(sequence)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	walker := NewWalker(content)
	if id, err := walker.Integer(); err != nil || id != 2 {
		t.Errorf("first integer = %d, %v", id, err)
	}
	if code, err := walker.Integer(); err != nil || code != 49 {
		t.Errorf("second integer = %d, %v", code, err)
	}
	if dn, err := walker.OctetString(); err != nil || dn != "dc=corp,dc=local" {
		t.Errorf("octet string = %q, %v", dn, err)
	}
	if !walker.Done() {
		t.Error("walker should be exhausted")
	}
}

func TestWalkerRejectsWrongTags(t *testing.T) {
	walker := NewWalker(Encode(TagOctetString, []byte("x")))
	if _, err := walker.Integer(); err == nil {
		t.Error("Integer on octet string should fail")
	}
	walker = NewWalker(EncodeInt(TagInteger, 1))
	if _, err := walker.OctetString(); err == nil {
		t.Error("OctetString on integer should fail")
	}
	walker = NewWalker(nil)
	if _, _, err := walker.Next(); err == nil {
		t.Error("Next on empty walker should fail")
	}
}
