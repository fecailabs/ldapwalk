package search

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fecailabs/ldapwalk/internal/message"
)

func TestRequestEncodeBaseVector(t *testing.T) {
	request := Request{Base: "", Scope: ScopeBase, Filter: Present("objectClass")}
	op := hex.EncodeToString(request.Encode())
	wantOp := "632004000a01000a0100020100020100010100870b6f626a656374436c6173733000"
	if op != wantOp {
		t.Errorf("base search op = %s, want %s", op, wantOp)
	}
	envelope := hex.EncodeToString(message.Encode(2, request.Encode()))
	wantEnvelope := "3025020102" + wantOp
	if envelope != wantEnvelope {
		t.Errorf("base search message = %s, want %s", envelope, wantEnvelope)
	}
}

func TestRequestEncodeSubtreeVector(t *testing.T) {
	request := Request{
		Base:      "dc=corp,dc=local",
		Scope:     ScopeSub,
		Filter:    Equality("uid", "admin"),
		SizeLimit: 100,
	}
	envelope := hex.EncodeToString(message.Encode(2, request.Encode()))
	want := "30360201026331041064633d636f72702c64633d6c6f63616c0a01020a0100020164020100010100a30c0403756964040561646d696e3000"
	if envelope != want {
		t.Errorf("subtree search message = %s, want %s", envelope, want)
	}
}

func TestRequestAttributeSelection(t *testing.T) {
	request := Request{Base: "dc=corp,dc=local", Scope: ScopeSub, Filter: Present("uid"), Attributes: []string{"cn", "uid"}}
	encoded := hex.EncodeToString(request.Encode())
	if !strings.HasSuffix(encoded, "30090402636e0403756964") {
		t.Errorf("attribute selection missing: %s", encoded)
	}
}

func TestRequestSizeLimitVector(t *testing.T) {
	request := Request{Base: "", Scope: ScopeSub, Filter: Present("uid"), SizeLimit: 5}
	envelope := hex.EncodeToString(message.Encode(3, request.Encode()))
	want := "301d020103631804000a01020a010002010502010001010087037569643000"
	if envelope != want {
		t.Errorf("size limited search message = %s, want %s", envelope, want)
	}
}

func TestScopeString(t *testing.T) {
	cases := map[Scope]string{
		ScopeBase: "baseObject",
		ScopeOne:  "singleLevel",
		ScopeSub:  "wholeSubtree",
		Scope(9):  "unknown",
	}
	for scope, want := range cases {
		if got := scope.String(); got != want {
			t.Errorf("Scope(%d).String() = %q, want %q", scope, got, want)
		}
	}
}
