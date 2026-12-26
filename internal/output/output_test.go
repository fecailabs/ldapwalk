package output

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fecailabs/ldapwalk/internal/probe"
	"github.com/fecailabs/ldapwalk/internal/search"
)

func sampleEntries() []search.Entry {
	return []search.Entry{
		{DN: "cn=admin,dc=corp,dc=local", Attributes: []search.Attribute{
			{Name: "uid", Values: []string{"admin"}},
			{Name: "cn", Values: []string{"Admin"}},
		}},
		{DN: "dc=corp,dc=local", Attributes: []search.Attribute{
			{Name: "objectClass", Values: []string{"top", "domain"}},
		}},
	}
}

func doneOK() search.Done {
	return search.Done{}
}

func TestEntriesText(t *testing.T) {
	want := "dn: cn=admin,dc=corp,dc=local\n" +
		"uid: admin\n" +
		"cn: Admin\n" +
		"\n" +
		"dn: dc=corp,dc=local\n" +
		"objectClass: top\n" +
		"objectClass: domain\n" +
		"\n" +
		"count: 2\n"
	if got := EntriesText(sampleEntries(), false); got != want {
		t.Errorf("EntriesText = %q, want %q", got, want)
	}
}

func TestEntriesTextEmpty(t *testing.T) {
	if got := EntriesText(nil, false); got != "count: 0\n" {
		t.Errorf("EntriesText(nil) = %q", got)
	}
}

func TestEntriesTextTruncated(t *testing.T) {
	got := EntriesText(nil, true)
	if !strings.HasSuffix(got, "count: 0\nnote: sizeLimitExceeded, results truncated\n") {
		t.Errorf("EntriesText(truncated) = %q", got)
	}
}

func TestEntriesJSONShape(t *testing.T) {
	data, err := Entries(sampleEntries(), doneOK(), true)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	var document struct {
		Count   int `json:"count"`
		Entries []struct {
			DN         string `json:"dn"`
			Attributes []struct {
				Name   string   `json:"name"`
				Values []string `json:"values"`
			} `json:"attributes"`
		} `json:"entries"`
		ResultCode int  `json:"resultCode"`
		Truncated  bool `json:"truncated"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if document.Count != 2 {
		t.Errorf("count = %d, want 2", document.Count)
	}
	if len(document.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(document.Entries))
	}
	if document.Entries[0].DN != "cn=admin,dc=corp,dc=local" {
		t.Errorf("dn = %q", document.Entries[0].DN)
	}
	if len(document.Entries[0].Attributes) != 2 || document.Entries[0].Attributes[0].Values[0] != "admin" {
		t.Errorf("attributes = %+v", document.Entries[0].Attributes)
	}
	if document.ResultCode != 0 || document.Truncated {
		t.Errorf("status = %d %v", document.ResultCode, document.Truncated)
	}
}

func TestEntriesJSONTruncated(t *testing.T) {
	data, err := Entries(sampleEntries(), search.Done{ResultCode: 4}, true)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	if !strings.Contains(string(data), `"truncated": true`) || !strings.Contains(string(data), `"resultCode": 4`) {
		t.Errorf("truncation flags missing: %s", data)
	}
}

func TestEntriesJSONEmptyIsEmptySlice(t *testing.T) {
	data, err := Entries(nil, doneOK(), true)
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	if !strings.Contains(string(data), `"entries": []`) {
		t.Errorf("empty entries should render as [], got %s", data)
	}
}

func TestJSONEndsWithNewline(t *testing.T) {
	data, err := JSON(map[string]int{"a": 1})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if !strings.HasSuffix(string(data), "}\n") {
		t.Errorf("JSON should end with newline, got %q", data)
	}
}

func TestProbeTextLayout(t *testing.T) {
	report := probe.Report{
		Target: "127.0.0.1:10389", Base: "dc=corp,dc=local", Attribute: "uid", Value: "admin)(uid=*",
		Baseline: probe.Finding{Label: "baseline-equality", Filter: "(uid=admin\\29\\28uid=\\2a)", Result: "success", Entries: 1},
		Findings: []probe.Finding{
			{Label: "suffix-wildcard", Filter: "(uid=admin\\29\\28uid=\\2a*)", Result: "success", Entries: 2, ExtraEntries: 1},
			{Label: "bare-wildcard", Filter: "(uid=*)", Result: "success", Entries: 2, ExtraEntries: 1},
			{Label: "broken", Filter: "(uid=*)", Error: "ldap: connection reset"},
		},
	}
	text := ProbeText(report)
	if !strings.Contains(text, "probe 127.0.0.1:10389 base dc=corp,dc=local attribute uid value admin)(uid=*") {
		t.Errorf("header missing: %s", text)
	}
	if !strings.Contains(text, "baseline-equality") || !strings.Contains(text, "(uid=admin\\29\\28uid=\\2a)") {
		t.Errorf("baseline row missing: %s", text)
	}
	if !strings.Contains(text, " +1") {
		t.Errorf("delta column missing: %s", text)
	}
	if !strings.Contains(text, "error") || !strings.Contains(text, "3 of 3 variants diverged") {
		t.Errorf("error row or summary missing: %s", text)
	}
}

func TestProbeTextNoDivergence(t *testing.T) {
	report := probe.Report{
		Target: "127.0.0.1:10389", Base: "dc=corp,dc=local", Attribute: "uid", Value: "admin",
		Baseline: probe.Finding{Label: "baseline-equality", Result: "success", Entries: 4},
		Findings: []probe.Finding{
			{Label: "suffix-wildcard", Result: "success", Entries: 4},
		},
	}
	if !strings.Contains(ProbeText(report), "no divergent variants") {
		t.Error("quiet summary missing")
	}
}

func TestProbeJSONShape(t *testing.T) {
	report := probe.Report{
		Target: "127.0.0.1:10389", Base: "dc=corp,dc=local", Attribute: "uid", Value: "admin",
		Baseline: probe.Finding{Label: "baseline-equality", Filter: "(uid=admin)", ResultCode: 0, Result: "success", Entries: 4},
		Findings: []probe.Finding{
			{Label: "suffix-wildcard", Filter: "(uid=admin*)", ResultCode: 0, Result: "success", Entries: 9, ExtraEntries: 5, CodeDiff: false},
		},
	}
	data, err := Probe(report, true)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	var document struct {
		Target    string `json:"target"`
		Base      string `json:"base"`
		Attribute string `json:"attribute"`
		Value     string `json:"value"`
		Baseline  struct {
			Label   string `json:"label"`
			Entries int    `json:"entries"`
		} `json:"baseline"`
		Findings []struct {
			Label        string `json:"label"`
			Filter       string `json:"filter"`
			Entries      int    `json:"entries"`
			ExtraEntries int    `json:"extraEntries"`
			CodeDiff     bool   `json:"codeDiff"`
			Error        string `json:"error"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if document.Target != "127.0.0.1:10389" || document.Baseline.Entries != 4 {
		t.Errorf("document = %+v", document)
	}
	if len(document.Findings) != 1 || document.Findings[0].ExtraEntries != 5 || document.Findings[0].Error != "" {
		t.Errorf("findings = %+v", document.Findings)
	}
}
