package search

import (
	"encoding/hex"
	"testing"

	"github.com/fecailabs/ldapwalk/internal/ber"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return data
}

func TestParseEntryFixture(t *testing.T) {
	fixture := mustHex(t, "0419636e3d61646d696e2c64633d636f72702c64633d6c6f63616c301f300e04037569643107040561646d696e300d0402636e3107040541646d696e")
	entry, err := ParseEntryOp(fixture)
	if err != nil {
		t.Fatalf("ParseEntryOp: %v", err)
	}
	if entry.DN != "cn=admin,dc=corp,dc=local" {
		t.Errorf("DN = %q", entry.DN)
	}
	if len(entry.Attributes) != 2 {
		t.Fatalf("attributes = %d, want 2", len(entry.Attributes))
	}
	if entry.Attributes[0].Name != "uid" || len(entry.Attributes[0].Values) != 1 || entry.Attributes[0].Values[0] != "admin" {
		t.Errorf("uid attribute = %+v", entry.Attributes[0])
	}
	if entry.Attributes[1].Name != "cn" || entry.Attributes[1].Values[0] != "Admin" {
		t.Errorf("cn attribute = %+v", entry.Attributes[1])
	}
}

func TestParseEntryFromMessage(t *testing.T) {
	fixture := mustHex(t, "3041020102643c0419636e3d61646d696e2c64633d636f72702c64633d6c6f63616c301f300e04037569643107040561646d696e300d0402636e3107040541646d696e")
	entry, err := ParseEntry(fixture)
	if err != nil {
		t.Fatalf("ParseEntry: %v", err)
	}
	if entry.DN != "cn=admin,dc=corp,dc=local" {
		t.Errorf("DN = %q", entry.DN)
	}
}

func TestParseEntryMultiValuedFixture(t *testing.T) {
	fixture := mustHex(t, "040464633d78301630140403756964310d040561646d696e0404726f6f74")
	entry, err := ParseEntryOp(fixture)
	if err != nil {
		t.Fatalf("ParseEntryOp: %v", err)
	}
	values := entry.Get("uid")
	if len(values) != 2 || values[0] != "admin" || values[1] != "root" {
		t.Errorf("uid values = %v", values)
	}
}

func TestParseDoneFixture(t *testing.T) {
	invalid, err := ParseDoneOp(mustHex(t, "0a013104000400"))
	if err != nil {
		t.Fatalf("ParseDoneOp: %v", err)
	}
	if invalid.ResultCode != 49 || invalid.Diagnostic != "" {
		t.Errorf("done = %+v", invalid)
	}
	success, err := ParseDone(mustHex(t, "300c02010265070a010004000400"))
	if err != nil {
		t.Fatalf("ParseDone: %v", err)
	}
	if success.ResultCode != 0 {
		t.Errorf("done code = %d, want 0", success.ResultCode)
	}
}

func TestParseEntryRejectsWrongTag(t *testing.T) {
	done := mustHex(t, "300c02010265070a010004000400")
	if _, err := ParseEntry(done); err == nil {
		t.Error("ParseEntry(search done) should fail")
	}
	entry := mustHex(t, "3041020102643c0419636e3d61646d696e2c64633d636f72702c64633d6c6f63616c301f300e04037569643107040561646d696e300d0402636e3107040541646d696e")
	if _, err := ParseDone(entry); err == nil {
		t.Error("ParseDone(search entry) should fail")
	}
}

func TestParseEntryRejectsBadValueSet(t *testing.T) {
	op := cat(
		ber.Encode(ber.TagOctetString, nil),
		ber.Encode(ber.TagSequence, ber.Encode(ber.TagSequence, cat(
			ber.Encode(ber.TagOctetString, []byte("uid")),
			ber.Encode(ber.TagSequence, nil),
		))),
	)
	if _, err := ParseEntryOp(op); err == nil {
		t.Error("ParseEntryOp(sequence instead of value set) should fail")
	}
}

func TestEntryGetCaseInsensitive(t *testing.T) {
	entry := Entry{DN: "dc=corp,dc=local", Attributes: []Attribute{
		{Name: "uid", Values: []string{"admin"}},
		{Name: "objectClass", Values: []string{"person", "top"}},
	}}
	if values := entry.Get("UID"); len(values) != 1 || values[0] != "admin" {
		t.Errorf("Get(UID) = %v", values)
	}
	if values := entry.Get("objectclass"); len(values) != 2 {
		t.Errorf("Get(objectclass) = %v", values)
	}
	if entry.Get("mail") != nil {
		t.Error("Get(mail) should be nil")
	}
	if !entry.Has("uid") || entry.Has("mail") {
		t.Error("Has is inconsistent with Get")
	}
}
