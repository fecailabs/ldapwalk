package banner

import (
	"strings"
	"testing"
)

func TestRenderPlainContainsArtAndTag(t *testing.T) {
	out := Render("9.9.9", false)
	if !strings.Contains(out, "github.com/fecailabs  v9.9.9") {
		t.Errorf("tag missing: %q", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("plain render must not contain escape sequences")
	}
	if !strings.Contains(out, "\\  /") {
		t.Error("art shape missing")
	}
}

func TestRenderColorWrapsArt(t *testing.T) {
	out := Render("0.1.0", true)
	if !strings.HasPrefix(out, "\x1b[35m") {
		t.Error("color render should start with magenta escape")
	}
	if !strings.Contains(out, "\x1b[90m        github.com/fecailabs  v0.1.0\x1b[0m\n") {
		t.Errorf("color tag malformed: %q", out)
	}
}

func TestArtShape(t *testing.T) {
	out := Render("", false)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	art := lines[:len(lines)-1]
	if len(art) != 5 {
		t.Fatalf("art has %d rows, want 5", len(art))
	}
	for i, row := range art {
		if row == "" {
			t.Errorf("row %d is empty", i)
		}
		if len(row) > 60 {
			t.Errorf("row %d is %d chars wide, want at most 60", i, len(row))
		}
		if strings.ContainsAny(row, "\t\r") {
			t.Errorf("row %d contains tabs or carriage returns", i)
		}
	}
}
