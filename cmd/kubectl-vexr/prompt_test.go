package main

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func testPrompter(input string) *prompter {
	return &prompter{in: bufio.NewReader(strings.NewReader(input)), out: io.Discard, fd: -1}
}

func TestMultiSelect(t *testing.T) {
	items := []string{"a", "b", "c"}
	tests := []struct {
		name, keys string
		want       []int
	}{
		{"down, tick, enter", "\x1b[B \r", []int{1}},
		{"j/k and wrap around", "kjj  \r", nil}, // ticked twice: off again
		{"up wraps to the last", "\x1b[A \r", []int{2}},
		{"all", "a\r", []int{0, 1, 2}},
		{"all and back", "aa\r", nil},
		{"nothing", "\r", nil},
	}
	for _, tt := range tests {
		got, err := testPrompter(tt.keys).multiSelect("", items)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %v %v, want %v", tt.name, got, err, tt.want)
		}
	}
	for _, cancel := range []string{"q", "\x03", ""} {
		if _, err := testPrompter(cancel).multiSelect("", items); err == nil {
			t.Errorf("%q must cancel", cancel)
		} else if cancel != "" && !errors.Is(err, errCanceled) {
			t.Errorf("%q: %v", cancel, err)
		}
	}
}

func TestChoose(t *testing.T) {
	got, err := testPrompter("\x1b[B\x1b[B \r").choose("", justificationChoices)
	if err != nil || got != 2 {
		t.Errorf("got %d %v", got, err)
	}
	if _, err := testPrompter("q").choose("", justificationChoices); !errors.Is(err, errCanceled) {
		t.Errorf("cancel: %v", err)
	}
}

func TestConfirmAndLine(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "yes\n": true, "Y\n": true, "\n": false, "n\n": false, "ja\n": false} {
		if got, err := testPrompter(in).confirm("?"); err != nil || got != want {
			t.Errorf("%q: got %v %v", in, got, err)
		}
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "")
	if got, err := testPrompter("  module not loaded  \n").explanation("x"); err != nil || got != "module not loaded" {
		t.Errorf("explanation: %q %v", got, err)
	}
	if _, err := testPrompter("\n").explanation("x"); err == nil {
		t.Error("an empty explanation must be refused")
	}
}

func TestParseEditorText(t *testing.T) {
	in := "\n# Explanation for CVE-1\nxslt module not loaded,\n  libxslt not mapped.\n# trailing comment\n\n"
	if got := parseEditorText(in); got != "xslt module not loaded, libxslt not mapped." {
		t.Errorf("got %q", got)
	}
}

func TestSkippedNote(t *testing.T) {
	if got := skippedNote(0, 0, 0, 0, "P2"); got != "" {
		t.Errorf("got %q", got)
	}
	got := skippedNote(2, 1, 19, 5, "P2")
	for _, want := range []string{"19 findings below P2", "2 findings already suppressed", "end of life",
		"5 findings with a fixed version", "not offered:"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing in %q", want, got)
		}
	}
}
