package config

import (
	"bytes"
	"errors"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// render writes target (a changed copy of orig's document) as text, changing
// as little of orig as it can: a changed value is replaced where it stands, so
// comments, alignment and blank lines stay; a top-level section whose shape
// changed (an item added or removed) is written again on its own; the rest is
// kept byte for byte. The result is read back and must hold target's values;
// if not, the whole document is written again.
func render(orig []byte, origDoc, target *yaml.Node, s *Schema) ([]byte, error) {
	want, err := toJSON(root(target), s)
	if err != nil {
		return nil, err
	}
	if out, err := patchText(orig, root(origDoc), root(target), s); err == nil && holds(out, s, want) {
		return out, nil
	}
	out, err := encode(target)
	if err != nil {
		return nil, err
	}
	if !holds(out, s, want) {
		return nil, errors.New("config: the new file does not read back as written")
	}
	return out, nil
}

func encode(n *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if err := e.Encode(n); err != nil {
		return nil, err
	}
	return b.Bytes(), e.Close()
}

// holds reports whether text reads as the value want.
func holds(text []byte, s *Schema, want any) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		return false
	}
	got, err := toJSON(root(&doc), s)
	return err == nil && reflect.DeepEqual(got, want)
}

type edit struct {
	start, end int // byte offsets in orig
	text       string
}

var errShape = errors.New("shape changed")

func patchText(orig []byte, o, t *yaml.Node, s *Schema) ([]byte, error) {
	if o.Kind != yaml.MappingNode || t.Kind != yaml.MappingNode {
		return nil, errShape
	}
	lines := lineStarts(orig)
	type section struct {
		key, val   *yaml.Node
		start, end int // byte range of its text, from the key's line
	}
	var secs []section
	for i := 0; i+1 < len(o.Content); i += 2 {
		secs = append(secs, section{key: o.Content[i], val: o.Content[i+1]})
	}
	for i := range secs {
		if secs[i].key.Column != 1 {
			return nil, errShape
		}
		secs[i].start = offset(orig, lines, secs[i].key.Line, 1)
		next := len(lines) + 1 // line after the last
		if i+1 < len(secs) {
			next = secs[i+1].key.Line
		}
		// The section ends before the blank and comment lines that lead to
		// the next one.
		last := next - 1
		for last > secs[i].key.Line && blankOrComment(lineText(orig, lines, last)) {
			last--
		}
		secs[i].end = lineEnd(orig, lines, last)
	}
	find := func(n *yaml.Node, k string) *yaml.Node {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == k {
				return n.Content[i+1]
			}
		}
		return nil
	}
	var edits []edit
	var appended []string
	for _, sec := range secs {
		k := sec.key.Value
		tv := find(t, k)
		if tv == nil { // removed, with the comment lines above it
			start := sec.start
			for l := sec.key.Line - 1; l >= 1 && strings.HasPrefix(strings.TrimSpace(lineText(orig, lines, l)), "#"); l-- {
				start = offset(orig, lines, l, 1)
			}
			end := sec.end
			if end < len(orig) && orig[end] == '\n' {
				end++
			}
			edits = append(edits, edit{start, end, ""})
			continue
		}
		fs := s.field(k)
		a, err1 := toJSON(sec.val, fs)
		b, err2 := toJSON(tv, fs)
		if err1 != nil || err2 != nil {
			return nil, errShape
		}
		if reflect.DeepEqual(a, b) {
			continue
		}
		var mine []edit
		if err := scalarEdits(orig, lines, sec.val, tv, false, &mine); err == nil {
			edits = append(edits, mine...)
			continue
		}
		text, err := encodeSection(sec.key, tv)
		if err != nil {
			return nil, err
		}
		edits = append(edits, edit{sec.start, sec.end, strings.TrimSuffix(text, "\n")})
	}
	for i := 0; i+1 < len(t.Content); i += 2 {
		if find(o, t.Content[i].Value) == nil {
			text, err := encodeSection(t.Content[i], t.Content[i+1])
			if err != nil {
				return nil, err
			}
			appended = append(appended, text)
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := append([]byte{}, orig...)
	prev := len(out) + 1
	for _, e := range edits {
		if e.end > prev {
			return nil, errShape // overlapping
		}
		out = append(out[:e.start], append([]byte(e.text), out[e.end:]...)...)
		prev = e.start
	}
	for _, a := range appended {
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = append(out, '\n')
		out = append(out, a...)
	}
	return out, nil
}

func encodeSection(key, val *yaml.Node) (string, error) {
	k := *key
	k.HeadComment = ""
	b, err := encode(&yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{&k, val}})
	return string(b), err
}

// scalarEdits lists the text changes that turn o into t when only scalar
// values differ; errShape when anything else changed.
func scalarEdits(orig []byte, lines []int, o, t *yaml.Node, flow bool, out *[]edit) error {
	if o.Kind != t.Kind || o.Kind == yaml.AliasNode || o.Anchor != "" {
		return errShape
	}
	switch o.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		if len(o.Content) != len(t.Content) {
			return errShape
		}
		flow = flow || o.Style&yaml.FlowStyle != 0
		for i := range o.Content {
			if o.Kind == yaml.MappingNode && i%2 == 0 {
				if o.Content[i].Value != t.Content[i].Value {
					return errShape
				}
				continue
			}
			if err := scalarEdits(orig, lines, o.Content[i], t.Content[i], flow, out); err != nil {
				return err
			}
		}
		return nil
	case yaml.ScalarNode:
		if o.Value == t.Value && o.ShortTag() == t.ShortTag() {
			return nil
		}
		start, end, ok := scalarSpan(orig, lines, o, flow)
		if !ok {
			return errShape
		}
		text, ok := scalarText(t, o.Style, flow)
		if !ok {
			return errShape
		}
		// A comment after the value stays in its column when the spaces
		// before it allow.
		eol := lineEnd(orig, lines, o.Line)
		sp := end
		for sp < eol && orig[sp] == ' ' {
			sp++
		}
		if sp < eol && orig[sp] == '#' && sp > end {
			gap := sp - end
			delta := len(text) - (end - start)
			switch {
			case delta > 0:
				end += min(delta, gap-1)
			case delta < 0:
				text += strings.Repeat(" ", -delta)
			}
		}
		*out = append(*out, edit{start, end, text})
		return nil
	}
	return errShape
}

// scalarSpan finds the text of a one-line scalar.
func scalarSpan(b []byte, lines []int, n *yaml.Node, flow bool) (int, int, bool) {
	if n.Line < 1 || n.Line > len(lines) || n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return 0, 0, false
	}
	start := offset(b, lines, n.Line, n.Column)
	eol := lineEnd(b, lines, n.Line)
	if start >= eol {
		return 0, 0, false // an empty value
	}
	switch {
	case n.Style&yaml.DoubleQuotedStyle != 0:
		for i := start + 1; i < eol; i++ {
			switch b[i] {
			case '\\':
				i++
			case '"':
				return start, i + 1, true
			}
		}
		return 0, 0, false
	case n.Style&yaml.SingleQuotedStyle != 0:
		for i := start + 1; i < eol; i++ {
			if b[i] == '\'' {
				if i+1 < eol && b[i+1] == '\'' {
					i++
					continue
				}
				return start, i + 1, true
			}
		}
		return 0, 0, false
	}
	end := eol
	for i := start; i < eol; i++ {
		if b[i] == '#' && i > start && (b[i-1] == ' ' || b[i-1] == '\t') {
			end = i
			break
		}
		if flow && strings.IndexByte(",]}", b[i]) >= 0 {
			end = i
			break
		}
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t') {
		end--
	}
	if end <= start {
		return 0, 0, false
	}
	return start, end, true
}

// scalarText writes a scalar's value, quoted only when it must be (or when
// the old value was quoted).
func scalarText(t *yaml.Node, oldStyle yaml.Style, flow bool) (string, bool) {
	if strings.ContainsAny(t.Value, "\n\r") && t.ShortTag() != "!!str" {
		return "", false
	}
	if t.ShortTag() != "!!str" {
		return t.Value, true
	}
	v := t.Value
	if oldStyle&yaml.SingleQuotedStyle != 0 && !strings.ContainsAny(v, "\n\r") {
		return "'" + strings.ReplaceAll(v, "'", "''") + "'", true
	}
	if oldStyle&yaml.DoubleQuotedStyle == 0 && plainSafe(v, flow) {
		return v, true
	}
	return strconv.Quote(v), true
}

// plainSafe reports whether text can stand unquoted and still read as that
// text.
func plainSafe(v string, flow bool) bool {
	if v == "" || v != strings.TrimSpace(v) || strings.ContainsAny(v, "\n\r\t") ||
		strings.Contains(v, ": ") || strings.HasSuffix(v, ":") || strings.Contains(v, " #") ||
		strings.ContainsRune("-?:,[]{}#&*!|>'\"%@`", rune(v[0])) || flow && strings.ContainsAny(v, ",[]{}") {
		return false
	}
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("x: "+v), &n); err != nil {
		return false
	}
	val := lookup(root(&n), []string{"x"})
	return val != nil && val.Kind == yaml.ScalarNode && val.ShortTag() == "!!str" && val.Value == v
}

func lineStarts(b []byte) []int {
	starts := []int{0}
	for i, c := range b {
		if c == '\n' && i+1 < len(b) {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// offset turns a 1-based line and rune column into a byte offset.
func offset(b []byte, lines []int, line, col int) int {
	if line < 1 || line > len(lines) {
		return len(b)
	}
	i := lines[line-1]
	for c := 1; c < col && i < len(b) && b[i] != '\n'; c++ {
		_, n := utf8.DecodeRune(b[i:])
		i += n
	}
	return i
}

// lineEnd is the offset of the newline that ends a line (or the end).
func lineEnd(b []byte, lines []int, line int) int {
	if line < 1 || line > len(lines) {
		return len(b)
	}
	if i := bytes.IndexByte(b[lines[line-1]:], '\n'); i >= 0 {
		return lines[line-1] + i
	}
	return len(b)
}

func lineText(b []byte, lines []int, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimRight(string(b[lines[line-1]:lineEnd(b, lines, line)]), "\r")
}

func blankOrComment(l string) bool {
	l = strings.TrimSpace(l)
	return l == "" || strings.HasPrefix(l, "#")
}
