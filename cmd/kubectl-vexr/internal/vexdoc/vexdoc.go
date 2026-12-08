// Package vexdoc writes OpenVEX documents: new ones, and statements added to existing
// documents without disturbing what other tools wrote.
package vexdoc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sfotiadis/vexr/internal/vex"
)

// Context is the JSON-LD context of the OpenVEX version written by NewDocument.
const Context = "https://openvex.dev/ns/v0.2.0"

// Justifications are the justifications OpenVEX defines for status not_affected.
var Justifications = []string{
	"component_not_present",
	"vulnerable_code_not_present",
	"vulnerable_code_not_in_execute_path",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist",
}

// Statuses lists all OpenVEX statuses.
var Statuses = []string{vex.StatusNotAffected, vex.StatusAffected, vex.StatusFixed, vex.StatusUnderInvestigation}

// ValidateStatement checks the fields OpenVEX requires for a statement.
func ValidateStatement(st vex.Statement) error {
	if strings.TrimSpace(st.Vulnerability.Name) == "" {
		return errors.New("statement has no vulnerability")
	}
	if !slices.Contains(Statuses, st.Status) {
		return fmt.Errorf("invalid status %q, expected one of %s", st.Status, strings.Join(Statuses, ", "))
	}
	if st.Justification != "" && !slices.Contains(Justifications, st.Justification) {
		return fmt.Errorf("invalid justification %q, expected one of %s", st.Justification, strings.Join(Justifications, ", "))
	}
	if st.Status == vex.StatusNotAffected && st.Justification == "" && strings.TrimSpace(st.ImpactStatement) == "" {
		return errors.New("status not_affected needs a justification or an impact statement")
	}
	if len(st.Products) == 0 {
		return errors.New("statement has no products")
	}
	return nil
}

// NewDocument renders a new OpenVEX document with one statement.
func NewDocument(id, author string, now time.Time, st vex.Statement) ([]byte, error) {
	if strings.TrimSpace(author) == "" {
		return nil, errors.New("an OpenVEX document needs an author")
	}
	if err := ValidateStatement(st); err != nil {
		return nil, err
	}
	doc := struct {
		Context    string          `json:"@context"`
		ID         string          `json:"@id"`
		Author     string          `json:"author"`
		Timestamp  time.Time       `json:"timestamp"`
		Version    int             `json:"version"`
		Tooling    string          `json:"tooling"`
		Statements []vex.Statement `json:"statements"`
	}{Context, id, author, now.UTC(), 1, "kubectl-vexr", []vex.Statement{st}}
	raw, err := marshal(doc)
	if err != nil {
		return nil, err
	}
	return indent(raw)
}

// AddStatement adds a statement to an existing OpenVEX document. A statement for the same
// vulnerability and the same products is replaced; otherwise the statement is appended.
// The document's other fields and their order are kept; last_updated is set and version
// is incremented. It reports whether a statement was replaced.
func AddStatement(data []byte, now time.Time, st vex.Statement) ([]byte, bool, error) {
	if err := ValidateStatement(st); err != nil {
		return nil, false, err
	}
	if _, err := vex.Parse(data); err != nil {
		return nil, false, err
	}
	fields, err := decodeObject(data)
	if err != nil {
		return nil, false, fmt.Errorf("parsing OpenVEX document: %w", err)
	}

	var raws []json.RawMessage
	if err := json.Unmarshal(fieldValue(fields, "statements"), &raws); err != nil {
		return nil, false, fmt.Errorf("parsing statements: %w", err)
	}
	newRaw, err := marshal(st)
	if err != nil {
		return nil, false, err
	}
	replaced := false
	for i, raw := range raws {
		var old vex.Statement
		if json.Unmarshal(raw, &old) == nil && sameSubject(old, st) {
			raws[i], replaced = newRaw, true
			break
		}
	}
	if !replaced {
		raws = append(raws, newRaw)
	}

	stmts, err := marshal(raws)
	if err != nil {
		return nil, false, err
	}
	fields = setField(fields, "statements", stmts)
	ts, _ := json.Marshal(now.UTC())
	fields = setField(fields, "last_updated", ts)
	var version int
	if v := fieldValue(fields, "version"); v != nil {
		_ = json.Unmarshal(v, &version)
	}
	fields = setField(fields, "version", []byte(fmt.Sprint(version+1)))

	out, err := encodeObject(fields)
	return out, replaced, err
}

// sameSubject reports whether two statements are about the same vulnerability and products.
func sameSubject(a, b vex.Statement) bool {
	if !strings.EqualFold(a.Vulnerability.Name, b.Vulnerability.Name) {
		return false
	}
	ids := func(st vex.Statement) []string {
		out := make([]string, 0, len(st.Products))
		for _, p := range st.Products {
			out = append(out, p.ID)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(ids(a), ids(b))
}

// field is a member of a JSON object. A slice of fields keeps the order of the members,
// which a map would lose, so that rewriting a document in a repository gives a small diff.
type field struct {
	key string
	val json.RawMessage
}

func decodeObject(data []byte) ([]field, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var fields []field
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := t.(string)
		if !ok {
			return nil, errors.New("invalid object key")
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		fields = append(fields, field{key, val})
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return fields, nil
}

func encodeObject(fields []field) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		key, err := json.Marshal(f.key)
		if err != nil {
			return nil, err
		}
		b.Write(key)
		b.WriteByte(':')
		b.Write(f.val)
	}
	b.WriteByte('}')
	return indent(b.Bytes())
}

// marshal encodes without escaping <, > and &, which are common in impact statements.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

// indent formats a document with two spaces, whatever its previous formatting.
func indent(data []byte) ([]byte, error) {
	var compact, out bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		return nil, err
	}
	if err := json.Indent(&out, compact.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func fieldValue(fields []field, key string) json.RawMessage {
	for _, f := range fields {
		if f.key == key {
			return f.val
		}
	}
	return nil
}

func setField(fields []field, key string, val json.RawMessage) []field {
	for i := range fields {
		if fields[i].key == key {
			fields[i].val = val
			return fields
		}
	}
	return append(fields, field{key, val})
}
