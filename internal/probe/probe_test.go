package probe

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/fecailabs/ldapwalk/internal/ber"
	"github.com/fecailabs/ldapwalk/internal/client"
	"github.com/fecailabs/ldapwalk/internal/message"
	"github.com/fecailabs/ldapwalk/internal/search"
)

func TestVariantsShapePlainValue(t *testing.T) {
	variants := Variants("uid", "admin")
	if len(variants) != 5 {
		t.Fatalf("variants = %d, want 5", len(variants))
	}
	wantFilters := []string{
		"(uid=admin)",
		"(uid=admin*)",
		"(uid=*admin)",
		"(uid=*admin*)",
		"(uid=*)",
	}
	for i, want := range wantFilters {
		if variants[i].Text() != want {
			t.Errorf("variant %d = %q, want %q", i, variants[i].Text(), want)
		}
	}
}

func TestVariantsBreakoutValue(t *testing.T) {
	variants := Variants("uid", "admin)(objectClass=person)")
	if len(variants) != 7 {
		t.Fatalf("variants = %d, want 7", len(variants))
	}
	wantAnd := "(&(uid=admin)(objectClass=person))"
	wantOr := "(|(uid=admin)(objectClass=person))"
	if variants[5].Label != "breakout-and" || variants[5].Text() != wantAnd {
		t.Errorf("breakout-and = %+v %q", variants[5], variants[5].Text())
	}
	if variants[6].Label != "breakout-or" || variants[6].Text() != wantOr {
		t.Errorf("breakout-or = %+v %q", variants[6], variants[6].Text())
	}
}

func TestVariantsBreakoutWildcards(t *testing.T) {
	variants := Variants("uid", "admin)(uid=*)")
	found := false
	for _, variant := range variants {
		if variant.Label == "breakout-and" {
			found = true
			if variant.Text() != "(&(uid=admin)(uid=*))" {
				t.Errorf("breakout-and = %q", variant.Text())
			}
		}
	}
	if !found {
		t.Error("wildcard breakout variant missing")
	}
}

func TestVariantsPrebuiltOrInjection(t *testing.T) {
	variants := Variants("uid", "*)(|(uid=*)")
	found := false
	for _, variant := range variants {
		if variant.Label != "breakout-and" {
			continue
		}
		found = true
		if len(variant.Filter.Children) != 2 {
			t.Fatalf("breakout children = %d, want 2", len(variant.Filter.Children))
		}
		if variant.Filter.Children[0].Value != "*" {
			t.Errorf("head value = %q", variant.Filter.Children[0].Value)
		}
		if variant.Filter.Children[1].Tag != search.FilterPresent {
			t.Errorf("injected clause tag = 0x%02x", variant.Filter.Children[1].Tag)
		}
	}
	if !found {
		t.Error("prebuilt or injection breakout missing")
	}
}

func TestVariantsAllEncode(t *testing.T) {
	cases := []struct {
		attribute, value string
	}{
		{"uid", "admin"},
		{"uid", "ad*(min)"},
		{"uid", "admin)(uid=*"},
		{"uid", "*(|("},
		{"mail", ""},
		{"cn", "a\x00b\\c"},
	}
	for _, c := range cases {
		for _, variant := range Variants(c.attribute, c.value) {
			if len(variant.Filter.Encode()) == 0 {
				t.Errorf("variant %s encoded to nothing", variant.Label)
			}
		}
	}
}

func TestVariantsRoundTripThroughParser(t *testing.T) {
	cases := []struct {
		attribute, value string
	}{
		{"uid", "admin"},
		{"uid", "ad*(min)\":\""},
		{"uid", "a\x00b\\c"},
		{"uid", "admin)(uid=*"},
		{"uid", "admin)(objectClass=person)"},
	}
	for _, c := range cases {
		for _, variant := range Variants(c.attribute, c.value) {
			parsed, err := search.Parse(variant.Text())
			if err != nil {
				t.Errorf("Parse(%q) from %s: %v", variant.Text(), variant.Label, err)
				continue
			}
			if string(parsed.Encode()) != string(variant.Filter.Encode()) {
				t.Errorf("round trip of %q changed encoding", variant.Text())
			}
		}
	}
}

func TestRunAgainstFakeServer(t *testing.T) {
	addr := startProbeServer(t)
	conn, err := client.Dial(client.Options{Host: "127.0.0.1", Port: portOf(addr), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	response, err := conn.Bind("", "", time.Second)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if response.ResultCode != 0 {
		t.Fatalf("bind code = %d", response.ResultCode)
	}
	report := Run(conn, "dc=corp,dc=local", "uid", "admin)(uid=*", time.Second)
	if len(report.Findings) != 6 {
		t.Fatalf("findings = %d, want 6", len(report.Findings))
	}
	if report.Baseline.Entries != 1 || report.Baseline.Result != "success" {
		t.Errorf("baseline = %+v", report.Baseline)
	}
	if report.Target != addr {
		t.Errorf("target = %q, want %q", report.Target, addr)
	}
	for _, finding := range report.Findings {
		if finding.Entries != 2 {
			t.Errorf("%s entries = %d, want 2", finding.Label, finding.Entries)
		}
		if finding.ExtraEntries != 1 {
			t.Errorf("%s extraEntries = %d, want 1", finding.Label, finding.ExtraEntries)
		}
		if finding.CodeDiff || finding.Error != "" {
			t.Errorf("%s unexpected: %+v", finding.Label, finding)
		}
	}
	if len(report.Divergent()) != 6 {
		t.Errorf("divergent = %d, want 6", len(report.Divergent()))
	}
}

func TestDivergentFiltersQuietVariants(t *testing.T) {
	report := Report{
		Baseline: Finding{Label: "baseline-equality", Result: "success", Entries: 3},
		Findings: []Finding{
			{Label: "same", Result: "success", Entries: 3},
			{Label: "more", Result: "success", Entries: 9, ExtraEntries: 6},
			{Label: "different-code", Result: "operationsError", ResultCode: 1, CodeDiff: true},
			{Label: "broken", Error: "ldap: connection reset"},
		},
	}
	divergent := report.Divergent()
	if len(divergent) != 3 {
		t.Fatalf("divergent = %d, want 3", len(divergent))
	}
	if divergent[0].Label != "more" || divergent[1].Label != "different-code" || divergent[2].Label != "broken" {
		t.Errorf("divergent labels = %v", divergent)
	}
}

func startProbeServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go serveProbe(listener)
	return listener.Addr().String()
}

func serveProbe(listener net.Listener) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	reader := ber.NewReader(conn)
	searches := 0
	for {
		tag, content, err := reader.Read()
		if err != nil {
			return
		}
		msg, err := message.DecodeParts(tag, content)
		if err != nil {
			return
		}
		switch msg.Tag {
		case message.OpBindRequest:
			conn.Write(bindOK(msg.ID))
		case message.OpSearchRequest:
			count := 1
			if searches > 0 {
				count = 2
			}
			for i := 0; i < count; i++ {
				conn.Write(entry(msg.ID, "cn=user"+strconv.Itoa(searches)+"_"+strconv.Itoa(i)+",dc=corp,dc=local"))
			}
			conn.Write(done(msg.ID, 0))
			searches++
		case message.OpUnbindRequest:
			return
		}
	}
}

func bindOK(id int) []byte {
	return message.Encode(id, ber.Encode(message.OpBindResponse, cat(
		ber.EncodeInt(ber.TagEnumerated, 0),
		ber.Encode(ber.TagOctetString, nil),
		ber.Encode(ber.TagOctetString, nil),
	)))
}

func entry(id int, dn string) []byte {
	return message.Encode(id, ber.Encode(message.OpSearchEntry, cat(
		ber.Encode(ber.TagOctetString, []byte(dn)),
		ber.Encode(ber.TagSequence, ber.Encode(ber.TagSequence, cat(
			ber.Encode(ber.TagOctetString, []byte("uid")),
			ber.Encode(ber.TagSet, ber.Encode(ber.TagOctetString, []byte(dn))),
		))),
	)))
}

func done(id int, code int64) []byte {
	return message.Encode(id, ber.Encode(message.OpSearchDone, cat(
		ber.EncodeInt(ber.TagEnumerated, code),
		ber.Encode(ber.TagOctetString, nil),
		ber.Encode(ber.TagOctetString, nil),
	)))
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func portOf(addr string) int {
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	return port
}
