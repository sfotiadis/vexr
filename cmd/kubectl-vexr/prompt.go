package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/term"
)

// errCanceled ends the interactive mode without writing anything.
var errCanceled = errors.New("canceled, nothing written")

// prompter asks questions on a terminal. The selections switch the terminal to raw mode to read
// single keys; fd is -1 in tests, where the input is a plain reader.
type prompter struct {
	in  *bufio.Reader
	out io.Writer
	fd  int
}

func newPrompter() *prompter {
	return &prompter{in: bufio.NewReader(os.Stdin), out: os.Stderr, fd: int(os.Stdin.Fd())}
}

type key int

const (
	keyOther key = iota
	keyUp
	keyDown
	keySpace
	keyEnter
	keyAll
	keyCancel
)

func (p *prompter) readKey() (key, error) {
	b, err := p.in.ReadByte()
	if err != nil {
		return keyCancel, err
	}
	switch b {
	case 0x1b: // escape sequence: ESC [ A (up) or ESC [ B (down)
		if next, err := p.in.ReadByte(); err != nil || next != '[' {
			return keyOther, err
		}
		switch b, err := p.in.ReadByte(); {
		case err != nil:
			return keyCancel, err
		case b == 'A':
			return keyUp, nil
		case b == 'B':
			return keyDown, nil
		}
		return keyOther, nil
	case 'k':
		return keyUp, nil
	case 'j':
		return keyDown, nil
	case ' ':
		return keySpace, nil
	case '\r', '\n':
		return keyEnter, nil
	case 'a':
		return keyAll, nil
	case 'q', 3: // Ctrl-C arrives as a byte in raw mode
		return keyCancel, nil
	}
	return keyOther, nil
}

func (p *prompter) raw() (restore func(), err error) {
	if p.fd < 0 {
		return func() {}, nil
	}
	state, err := term.MakeRaw(p.fd)
	if err != nil {
		return nil, err
	}
	return func() { _ = term.Restore(p.fd, state) }, nil
}

// menu draws the items and redraws them in place on every key press. Lines end in \r\n,
// because raw mode does not translate \n.
type menu struct {
	out   io.Writer
	drawn bool
	n     int
}

func (l *menu) draw(lines []string) {
	if l.drawn {
		fmt.Fprintf(l.out, "\x1b[%dA", l.n)
	}
	for _, line := range lines {
		fmt.Fprintf(l.out, "\r\x1b[2K%s\r\n", line)
	}
	l.drawn, l.n = true, len(lines)
}

// multiSelect lets the user tick items: arrow keys (or j/k) move, space ticks, a ticks all,
// enter confirms, q or Ctrl-C cancels.
func (p *prompter) multiSelect(hint string, items []string) ([]int, error) {
	restore, err := p.raw()
	if err != nil {
		return nil, err
	}
	defer restore()
	fmt.Fprintf(p.out, "%s\r\n", hint)
	chosen := make([]bool, len(items))
	cursor := 0
	l := &menu{out: p.out}
	render := func(done bool) {
		lines := make([]string, len(items))
		for i, it := range items {
			box, mark := "[ ]", "  "
			if chosen[i] {
				box = "[x]"
			}
			if i == cursor && !done {
				mark = "> "
			}
			lines[i] = mark + box + " " + it
		}
		l.draw(lines)
	}
	for {
		render(false)
		k, err := p.readKey()
		if err != nil {
			return nil, err
		}
		switch k {
		case keyUp:
			cursor = (cursor + len(items) - 1) % len(items)
		case keyDown:
			cursor = (cursor + 1) % len(items)
		case keySpace:
			chosen[cursor] = !chosen[cursor]
		case keyAll:
			all := !allTrue(chosen)
			for i := range chosen {
				chosen[i] = all
			}
		case keyEnter:
			render(true)
			var out []int
			for i, c := range chosen {
				if c {
					out = append(out, i)
				}
			}
			return out, nil
		case keyCancel:
			return nil, errCanceled
		case keyOther:
		}
	}
}

func allTrue(bs []bool) bool {
	for _, b := range bs {
		if !b {
			return false
		}
	}
	return true
}

// choose lets the user pick one item with the arrow keys and enter.
func (p *prompter) choose(question string, items []string) (int, error) {
	restore, err := p.raw()
	if err != nil {
		return 0, err
	}
	defer restore()
	fmt.Fprintf(p.out, "  %s\r\n", question)
	cursor := 0
	l := &menu{out: p.out}
	render := func(done bool) {
		if done {
			// Collapse to the answer, so that the transcript stays short.
			fmt.Fprintf(p.out, "\x1b[%dA\r\x1b[J  > %s\r\n", l.n, items[cursor])
			return
		}
		lines := make([]string, len(items))
		for i, it := range items {
			mark := "    "
			if i == cursor {
				mark = "  > "
			}
			lines[i] = mark + it
		}
		l.draw(lines)
	}
	for {
		render(false)
		k, err := p.readKey()
		if err != nil {
			return 0, err
		}
		switch k {
		case keyUp:
			cursor = (cursor + len(items) - 1) % len(items)
		case keyDown:
			cursor = (cursor + 1) % len(items)
		case keyEnter:
			render(true)
			return cursor, nil
		case keyCancel:
			return 0, errCanceled
		case keySpace, keyAll, keyOther:
		}
	}
}

// line reads one line of text in the normal (cooked) terminal mode.
func (p *prompter) line(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt)
	s, err := p.in.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || s == "") {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// confirm asks a yes/no question; anything but y/yes is no.
func (p *prompter) confirm(question string) (bool, error) {
	a, err := p.line(question + " [y/N] ")
	if err != nil {
		return false, err
	}
	a = strings.ToLower(a)
	return a == "y" || a == "yes", nil
}

// explanation asks for the impact statement: in $VISUAL or $EDITOR if set, otherwise on one line.
func (p *prompter) explanation(about string) (string, error) {
	fmt.Fprintln(p.out, "  Explanation")
	editor := strings.Fields(os.Getenv("VISUAL"))
	if len(editor) == 0 {
		editor = strings.Fields(os.Getenv("EDITOR"))
	}
	var text string
	if len(editor) == 0 || p.fd < 0 {
		t, err := p.line("  > ")
		if err != nil {
			return "", err
		}
		text = t
	} else {
		t, err := editText(editor, about)
		if err != nil {
			return "", err
		}
		text = t
		fmt.Fprintf(p.out, "  > %s\n", text)
	}
	if text == "" {
		return "", errors.New("the explanation is empty, nothing written")
	}
	return text, nil
}

func editText(editor []string, about string) (string, error) {
	f, err := os.CreateTemp("", "kubectl-vexr-*.txt")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	template := "\n# Explanation for " + about + "\n" +
		"# Why does the vulnerability not apply to this image, and how was it verified?\n" +
		"# Lines starting with # are ignored. Leave the text empty to cancel.\n"
	if _, err := f.WriteString(template); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(context.Background(), editor[0], append(editor[1:], f.Name())...) //nolint:gosec // the user's own editor
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("editor %s: %w", editor[0], err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		return "", err
	}
	return parseEditorText(string(data)), nil
}

// parseEditorText drops comment lines and joins the rest into one paragraph.
func parseEditorText(s string) string {
	var parts []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			parts = append(parts, l)
		}
	}
	return strings.Join(parts, " ")
}
