package bind

import (
	"encoding/hex"
	"testing"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/message"
)

func TestAnonymousEncodeVector(t *testing.T) {
	got := hex.EncodeToString(Anonymous().Encode())
	want := "600702010304008000"
	if got != want {
		t.Errorf("anonymous bind op = %s, want %s", got, want)
	}
}

func TestSimpleEncodeVector(t *testing.T) {
	req := Request{DN: "cn=admin,dc=corp,dc=local", Password: "secret"}
	got := hex.EncodeToString(req.Encode())
	want := "60260201030419636e3d61646d696e2c64633d636f72702c64633d6c6f63616c8006736563726574"
	if got != want {
		t.Errorf("simple bind op = %s, want %s", got, want)
	}
}

func TestSimpleEncodeMultibytePassword(t *testing.T) {
	req := Request{DN: "", Password: "pä$$wörd*"}
	encoded := req.Encode()
	tag, content, err := ber.Split(encoded)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	if tag != message.OpBindRequest {
		t.Errorf("tag = 0x%02x", tag)
	}
	walker := ber.NewWalker(content)
	if version, err := walker.Integer(); err != nil || version != 3 {
		t.Errorf("version = %d, %v", version, err)
	}
	if _, err := walker.OctetString(); err != nil {
		t.Errorf("dn: %v", err)
	}
	authTag, auth, err := walker.Next()
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	if authTag != ber.ClassContext|0x00 {
		t.Errorf("auth tag = 0x%02x", authTag)
	}
	if string(auth) != "pä$$wörd*" {
		t.Errorf("password = %q", auth)
	}
}

func TestParseResponseInvalidCredentials(t *testing.T) {
	fixture := cat(
		ber.EncodeInt(ber.TagInteger, 1),
		ber.Encode(message.OpBindResponse, cat(
			ber.EncodeInt(ber.TagEnumerated, 49),
			ber.Encode(ber.TagOctetString, nil),
			ber.Encode(ber.TagOctetString, []byte("invalid credentials")),
		)),
	)
	response, err := Parse(ber.Encode(ber.TagSequence, fixture))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if response.ResultCode != InvalidCredentials {
		t.Errorf("ResultCode = %d, want 49", response.ResultCode)
	}
	if response.Diagnostic != "invalid credentials" {
		t.Errorf("Diagnostic = %q", response.Diagnostic)
	}
	if !response.Failed() {
		t.Error("49 should count as failed")
	}
	if response.Error() != "bind: invalidCredentials" {
		t.Errorf("Error() = %q", response.Error())
	}
}

func TestParseResponseSuccessVector(t *testing.T) {
	full := ber.Encode(ber.TagSequence, cat(
		ber.EncodeInt(ber.TagInteger, 1),
		ber.Encode(message.OpBindResponse, cat(
			ber.EncodeInt(ber.TagEnumerated, 0),
			ber.Encode(ber.TagOctetString, nil),
			ber.Encode(ber.TagOctetString, nil),
		)),
	))
	if got := hex.EncodeToString(full); got != "300c02010161070a010004000400" {
		t.Errorf("success bind response = %s", got)
	}
	response, err := Parse(full)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if response.ResultCode != Success || response.Failed() {
		t.Errorf("ResultCode = %d", response.ResultCode)
	}
}

func TestParseResponseWithMatchedDN(t *testing.T) {
	op := cat(
		ber.EncodeInt(ber.TagEnumerated, 49),
		ber.Encode(ber.TagOctetString, []byte("dc=corp,dc=local")),
		ber.Encode(ber.TagOctetString, []byte("bad password")),
	)
	response, err := ParseOp(op)
	if err != nil {
		t.Fatalf("ParseOp: %v", err)
	}
	if response.MatchedDN != "dc=corp,dc=local" {
		t.Errorf("MatchedDN = %q", response.MatchedDN)
	}
	if response.Error() != "bind: invalidCredentials (dc=corp,dc=local)" {
		t.Errorf("Error() = %q", response.Error())
	}
}

func TestParseRejectsWrongTag(t *testing.T) {
	wrong := ber.Encode(ber.TagSequence, cat(
		ber.EncodeInt(ber.TagInteger, 1),
		ber.Encode(message.OpSearchDone, nil),
	))
	if _, err := Parse(wrong); err == nil {
		t.Error("Parse(search done as bind response) should fail")
	}
}

func TestParseOpRejectsTruncated(t *testing.T) {
	if _, err := ParseOp(ber.EncodeInt(ber.TagEnumerated, 0)); err == nil {
		t.Error("ParseOp without matched dn should fail")
	}
}

func TestResultNames(t *testing.T) {
	cases := map[int]string{
		Success:            "success",
		OperationsError:    "operationsError",
		InvalidCredentials: "invalidCredentials",
		Unavailable:        "unavailable",
		Other:              "other",
		99:                 "unknown(99)",
	}
	for code, want := range cases {
		if got := Name(code); got != want {
			t.Errorf("Name(%d) = %q, want %q", code, got, want)
		}
	}
}
