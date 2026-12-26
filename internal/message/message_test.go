package message

import (
	"encoding/hex"
	"testing"

	"github.com/fecailabs/ldapwalk/internal/ber"
)

func TestEncodeEchoesMessageIDAndTag(t *testing.T) {
	op := ber.Encode(0x60, nil)
	encoded := Encode(7, op)
	msg, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if msg.ID != 7 {
		t.Errorf("ID = %d, want 7", msg.ID)
	}
	if msg.Tag != 0x60 {
		t.Errorf("Tag = 0x%02x, want 0x60", msg.Tag)
	}
	if reborn := ber.Encode(msg.Tag, msg.Op); string(reborn) != string(op) {
		t.Errorf("Op round trip mismatch: %x vs %x", reborn, op)
	}
}

func TestEncodeAnonymousBindVector(t *testing.T) {
	anon := Encode(1, ber.Encode(OpBindRequest, cat(
		ber.EncodeInt(ber.TagInteger, 3),
		ber.Encode(ber.TagOctetString, nil),
		ber.Encode(ber.ClassContext|0x00, nil),
	)))
	want := "300c020101600702010304008000"
	if got := hex.EncodeToString(anon); got != want {
		t.Errorf("anonymous bind message = %s, want %s", got, want)
	}
}

func TestUnbindVector(t *testing.T) {
	want := "30050201034200"
	if got := hex.EncodeToString(Unbind(3)); got != want {
		t.Errorf("unbind = %s, want %s", got, want)
	}
}

func TestDecodePartsIgnoresControls(t *testing.T) {
	controls := ber.Encode(ber.ClassContext|0x00|ber.Constructed, nil)
	content := cat(
		ber.EncodeInt(ber.TagInteger, 2),
		ber.Encode(OpSearchDone, ber.EncodeInt(ber.TagEnumerated, 0)),
		controls,
	)
	msg, err := DecodeParts(ber.TagSequence, content)
	if err != nil {
		t.Fatalf("DecodeParts: %v", err)
	}
	if msg.ID != 2 || msg.Tag != OpSearchDone {
		t.Errorf("msg = %+v, want id 2 tag 0x%02x", msg, OpSearchDone)
	}
}

func TestDecodeRejectsNonSequence(t *testing.T) {
	if _, err := Decode(ber.Encode(ber.TagSet, nil)); err == nil {
		t.Error("Decode(set) should fail")
	}
	if _, err := Decode(ber.EncodeInt(ber.TagInteger, 1)); err == nil {
		t.Error("Decode(integer) should fail")
	}
}

func TestDecodeRejectsMissingOp(t *testing.T) {
	if _, err := Decode(ber.Encode(ber.TagSequence, ber.EncodeInt(ber.TagInteger, 1))); err == nil {
		t.Error("Decode(envelope without protocol op) should fail")
	}
}

func TestDecodeRejectsShortData(t *testing.T) {
	if _, err := Decode([]byte{0x30}); err == nil {
		t.Error("Decode(one byte) should fail")
	}
}

func TestDecodeRejectsNonIntegerID(t *testing.T) {
	bad := ber.Encode(ber.TagSequence, cat(
		ber.Encode(ber.TagOctetString, []byte("one")),
		ber.Encode(OpBindResponse, nil),
	))
	if _, err := Decode(bad); err == nil {
		t.Error("Decode(envelope with string id) should fail")
	}
}
