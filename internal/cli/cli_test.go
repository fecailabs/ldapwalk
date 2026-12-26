package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestParseWalkDefaults(t *testing.T) {
	opts, err := Parse([]string{"walk", "--host", "10.0.0.1", "-b", "dc=corp,dc=local"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if opts.Mode != "walk" || opts.Host != "10.0.0.1" || opts.Base != "dc=corp,dc=local" {
		t.Errorf("opts = %+v", opts)
	}
	if opts.Port != 389 || opts.Timeout != 5 {
		t.Errorf("defaults: port %d timeout %d", opts.Port, opts.Timeout)
	}
	if opts.Filter != "(objectClass=*)" {
		t.Errorf("default filter = %q", opts.Filter)
	}
}

func TestParseProbeFlags(t *testing.T) {
	opts, err := Parse([]string{"probe", "--host", "h", "-b", "dc=x", "-a", "uid", "-v", "admin", "-D", "cn=admin", "-w", "pw", "-l", "10", "-t", "3", "--json", "-o", "/tmp/out.json"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if opts.BindDN != "cn=admin" || opts.Password != "pw" || opts.Limit != 10 || opts.Timeout != 3 {
		t.Errorf("opts = %+v", opts)
	}
	if !opts.JSON || opts.Output != "/tmp/out.json" {
		t.Errorf("json %v output %q", opts.JSON, opts.Output)
	}
	if opts.Attr != "uid" || opts.Value != "admin" {
		t.Errorf("probe inputs = %q %q", opts.Attr, opts.Value)
	}
}

func TestParseVersion(t *testing.T) {
	for _, flagName := range []string{"-version", "--version"} {
		opts, err := Parse([]string{flagName})
		if err != nil {
			t.Fatalf("Parse(%s): %v", flagName, err)
		}
		if opts.Mode != "version" {
			t.Errorf("mode = %q, want version", opts.Mode)
		}
	}
}

func TestParseRejectsUnknownMode(t *testing.T) {
	_, err := Parse([]string{"frobnicate", "--host", "h"})
	if err == nil || !strings.Contains(err.Error(), "unknown mode") {
		t.Errorf("err = %v, want unknown mode", err)
	}
}

func TestParseRejectsNoArgs(t *testing.T) {
	_, err := Parse([]string{})
	if err == nil || !strings.Contains(err.Error(), "usage: ldapwalk") {
		t.Errorf("err = %v, want usage", err)
	}
}

func TestParseRequiresModeInputs(t *testing.T) {
	cases := [][]string{
		{"rootdse"},
		{"walk", "--host", "h"},
		{"probe", "--host", "h", "-b", "dc=x"},
		{"probe", "--host", "h", "-b", "dc=x", "-a", "uid"},
		{"escape"},
		{"hexdump"},
	}
	for _, args := range cases {
		if _, err := Parse(args); err == nil || !strings.Contains(err.Error(), "missing required flag") {
			t.Errorf("Parse(%v) err = %v, want missing required flag", args, err)
		}
	}
}

func TestParseRejectsBadProbeAttribute(t *testing.T) {
	_, err := Parse([]string{"probe", "--host", "h", "-b", "dc=x", "-a", "(uid", "-v", "x"})
	if err == nil || !strings.Contains(err.Error(), "not a valid attribute") {
		t.Errorf("err = %v", err)
	}
}

func TestRunEscapeMode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"escape", "-p", "ad*(min)\":\""}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, stderr.String())
	}
	if stdout.String() != "ad\\2a\\28min\\29\":\"\n" {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestRunEscapeJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"escape", "-p", "a*b", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var document struct {
		Input   string `json:"input"`
		Escaped string `json:"escaped"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &document); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if document.Input != "a*b" || document.Escaped != "a\\2ab" {
		t.Errorf("document = %+v", document)
	}
}

func TestRunEscapeToFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	path := t.TempDir() + "/escaped.txt"
	code := Run([]string{"escape", "-p", "x(y", "-o", path}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should be empty when -o is used, got %q", stdout.String())
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if string(content) != "x\\28y\n" {
		t.Errorf("file = %q", content)
	}
}

func TestRunHexdumpMode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"hexdump", "-f", "(uid=admin)"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, stderr.String())
	}
	want := "filter (uid=admin)\nlength 14\nhex a30c0403756964040561646d696e\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestRunHexdumpJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"hexdump", "-f", "(uid=*)", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var document struct {
		Filter string `json:"filter"`
		Length int    `json:"length"`
		Hex    string `json:"hex"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &document); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if document.Filter != "(uid=*)" || document.Length != 5 || document.Hex != "8703756964" {
		t.Errorf("document = %+v", document)
	}
}

func TestRunHexdumpRejectsBadFilter(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"hexdump", "-f", "(uid=admin"}, &stdout, &stderr)
	if code != 1 || stderr.String() == "" {
		t.Errorf("exit = %d stderr = %q, want 1 with message", code, stderr.String())
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"-version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if stdout.String() != "ldapwalk "+Version+"\n" {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestRunUnknownModeExitCode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"nope"}, &stdout, &stderr)
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "unknown mode") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunEscapeMissingPayloadExitCode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"escape"}, &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "missing required flag -p") {
		t.Errorf("exit = %d stderr = %q", code, stderr.String())
	}
}
