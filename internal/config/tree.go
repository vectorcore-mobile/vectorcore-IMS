package config

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// A configuration file is edited as its YAML node tree, so that comments and
// key order stay. Values go to and from clients as JSON values (map[string]any,
// []any, string, float64, bool, nil), typed by the Schema.

// root returns the top mapping of a document, making an empty one if needed.
func root(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode {
		if len(doc.Content) == 0 {
			doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
		}
		return doc.Content[0]
	}
	return doc
}

func isNull(n *yaml.Node) bool {
	return n == nil || n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// toJSON returns the value of a node, typed by its schema.
func toJSON(n *yaml.Node, s *Schema) (any, error) {
	n = deref(n)
	if isNull(n) {
		return nil, nil
	}
	if s == nil {
		return nil, fmt.Errorf("line %d: unknown setting", n.Line)
	}
	switch s.Kind {
	case "object", "map":
		if n.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("line %d: a mapping is expected", n.Line)
		}
		out := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			es := s.Elem
			if s.Kind == "object" {
				es = s.field(k)
			}
			v, err := toJSON(n.Content[i+1], es)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = v
		}
		return out, nil
	case "list":
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("line %d: a list is expected", n.Line)
		}
		out := []any{}
		for _, c := range n.Content {
			v, err := toJSON(c, s.Elem)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	if n.Kind != yaml.ScalarNode {
		return nil, fmt.Errorf("line %d: a value is expected", n.Line)
	}
	switch s.Kind {
	case "bool":
		var b bool
		err := n.Decode(&b)
		return b, err
	case "int":
		var v int64
		err := n.Decode(&v)
		return float64(v), err
	case "uint":
		var v uint64
		err := n.Decode(&v)
		return float64(v), err
	case "float":
		var v float64
		err := n.Decode(&v)
		return v, err
	}
	return n.Value, nil
}

// scalar fills a scalar node from a JSON value.
func scalar(n *yaml.Node, v any, s *Schema) error {
	n.Kind, n.Content, n.Alias, n.Anchor = yaml.ScalarNode, nil, nil, ""
	keepQuote := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0
	n.Style &^= yaml.LiteralStyle | yaml.FoldedStyle
	switch s.Kind {
	case "bool":
		b, ok := v.(bool)
		if !ok {
			return errors.New("true or false is expected")
		}
		n.Tag, n.Value, n.Style = "!!bool", strconv.FormatBool(b), n.Style&^(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle)
	case "int", "uint", "float":
		f, ok := v.(float64)
		if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
			return errors.New("a number is expected")
		}
		n.Style &^= yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle
		if s.Kind == "float" {
			n.Tag, n.Value = "!!float", strconv.FormatFloat(f, 'g', -1, 64)
			return nil
		}
		if f != math.Trunc(f) || s.Kind == "uint" && f < 0 || math.Abs(f) > 1<<53 {
			return errors.New("a whole number is expected")
		}
		n.Tag, n.Value = "!!int", strconv.FormatInt(int64(f), 10)
	default:
		str, ok := v.(string)
		if !ok {
			return errors.New("text is expected")
		}
		n.Tag, n.Value = "!!str", str
		if !keepQuote {
			n.Style &^= yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle
		}
	}
	return nil
}

// build makes a new node for a JSON value. Fields of a new object that are not
// optional and hold their zero value are left out: they read the same.
func build(v any, s *Schema, flow bool) (*yaml.Node, error) {
	var style yaml.Style
	if flow {
		style = yaml.FlowStyle
	}
	if v == nil {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	}
	switch s.Kind {
	case "object", "map":
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("a mapping is expected")
		}
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: style}
		var keys []string
		if s.Kind == "object" {
			for _, f := range s.Fields {
				if _, ok := m[f.Name]; ok {
					keys = append(keys, f.Name)
				}
			}
			for k := range m {
				if s.field(k) == nil {
					return nil, fmt.Errorf("%s: unknown setting", k)
				}
			}
		} else {
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
		}
		for _, k := range keys {
			es := s.Elem
			if s.Kind == "object" {
				es = s.field(k)
				if m[k] == nil || !es.Optional && isZero(m[k]) {
					continue
				}
			}
			c, err := build(m[k], es, flow)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, c)
		}
		return n, nil
	case "list":
		l, ok := v.([]any)
		if !ok {
			return nil, errors.New("a list is expected")
		}
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: style}
		for i, e := range l {
			// Lists of scalars are written on one line.
			c, err := build(e, s.Elem, flow || s.Elem.Kind != "object" && s.Elem.Kind != "map" && s.Elem.Kind != "list")
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			n.Content = append(n.Content, c)
		}
		if len(l) == 0 || s.Elem.Kind != "object" && s.Elem.Kind != "map" && s.Elem.Kind != "list" {
			n.Style |= yaml.FlowStyle
		}
		return n, nil
	}
	n := &yaml.Node{Style: style &^ yaml.FlowStyle}
	return n, scalar(n, v, s)
}

func isZero(v any) bool {
	switch x := v.(type) {
	case string:
		return x == ""
	case bool:
		return !x
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return v == nil
}

// merge changes n in place to hold v. Keys of n that v lacks are removed;
// what stays keeps its comments and order.
func merge(n *yaml.Node, v any, s *Schema) error {
	if s == nil {
		return errors.New("unknown setting")
	}
	flow := n.Style&yaml.FlowStyle != 0
	replace := func() error {
		b, err := build(v, s, flow)
		if err != nil {
			return err
		}
		b.HeadComment, b.LineComment, b.FootComment, b.Line, b.Column = n.HeadComment, n.LineComment, n.FootComment, n.Line, n.Column
		*n = *b
		return nil
	}
	if n.Kind == yaml.AliasNode || v == nil {
		return replace()
	}
	switch s.Kind {
	case "object", "map":
		m, ok := v.(map[string]any)
		if !ok {
			return errors.New("a mapping is expected")
		}
		if n.Kind != yaml.MappingNode {
			return replace()
		}
		seen := map[string]bool{}
		var content []*yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			nv, ok := m[k]
			if !ok || nv == nil || seen[k] {
				continue // removed
			}
			seen[k] = true
			es := s.Elem
			if s.Kind == "object" {
				es = s.field(k)
			}
			if err := merge(n.Content[i+1], nv, es); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
			content = append(content, n.Content[i], n.Content[i+1])
		}
		var add []string
		if s.Kind == "object" {
			for k := range m {
				if s.field(k) == nil {
					return fmt.Errorf("%s: unknown setting", k)
				}
			}
			for _, f := range s.Fields {
				if _, ok := m[f.Name]; ok && !seen[f.Name] && m[f.Name] != nil {
					add = append(add, f.Name)
				}
			}
		} else {
			for k := range m {
				if !seen[k] && m[k] != nil {
					add = append(add, k)
				}
			}
			sort.Strings(add)
		}
		for _, k := range add {
			es := s.Elem
			if s.Kind == "object" {
				es = s.field(k)
			}
			c, err := build(m[k], es, flow)
			if err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
			content = append(content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, c)
		}
		n.Content = content
		return nil
	case "list":
		l, ok := v.([]any)
		if !ok {
			return errors.New("a list is expected")
		}
		if n.Kind != yaml.SequenceNode {
			return replace()
		}
		if len(n.Content) > len(l) {
			n.Content = n.Content[:len(l)]
		}
		for i, e := range l {
			if i < len(n.Content) {
				if err := merge(n.Content[i], e, s.Elem); err != nil {
					return fmt.Errorf("[%d]: %w", i, err)
				}
				continue
			}
			scalarElem := s.Elem.Kind != "object" && s.Elem.Kind != "map" && s.Elem.Kind != "list"
			c, err := build(e, s.Elem, flow || scalarElem)
			if err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
			n.Content = append(n.Content, c)
		}
		if len(n.Content) == 0 {
			n.Style |= yaml.FlowStyle
		}
		return nil
	}
	if n.Kind != yaml.ScalarNode {
		return replace()
	}
	return scalar(n, v, s)
}

// splitPath turns "a.b.0" into its parts.
func splitPath(p string) []string {
	if p == "" {
		return nil
	}
	return strings.Split(p, ".")
}

// lookup returns the node at path (mapping keys and list indexes), or nil.
func lookup(n *yaml.Node, path []string) *yaml.Node {
	n = deref(n)
	for _, p := range path {
		switch {
		case n == nil:
			return nil
		case n.Kind == yaml.MappingNode:
			var next *yaml.Node
			for i := 0; i+1 < len(n.Content); i += 2 {
				if n.Content[i].Value == p {
					next = deref(n.Content[i+1])
				}
			}
			n = next
		case n.Kind == yaml.SequenceNode:
			i, err := strconv.Atoi(p)
			if err != nil || i < 0 || i >= len(n.Content) {
				return nil
			}
			n = deref(n.Content[i])
		default:
			return nil
		}
	}
	return n
}

// jsonAt returns the value at a path of a JSON value, and whether it is there.
func jsonAt(v any, path []string) (any, bool) {
	for _, p := range path {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[p]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(p)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// setJSON sets the value at a path of a JSON object (the parents exist or
// are made); with present false it removes it.
func setJSON(v map[string]any, path []string, val any, present bool) {
	var cur any = v
	for i, p := range path {
		last := i == len(path)-1
		switch x := cur.(type) {
		case map[string]any:
			if last {
				if present {
					x[p] = val
				} else {
					delete(x, p)
				}
				return
			}
			next, ok := x[p]
			if !ok || next == nil {
				if !present {
					return
				}
				next = map[string]any{}
				x[p] = next
			}
			cur = next
		case []any:
			j, err := strconv.Atoi(p)
			if err != nil || j < 0 || j >= len(x) {
				return
			}
			if last {
				if present {
					x[j] = val
				}
				return
			}
			cur = x[j]
		default:
			return
		}
	}
}

// copyJSON returns a deep copy.
func copyJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = copyJSON(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = copyJSON(e)
		}
		return out
	}
	return v
}

// diff lists the paths whose values differ: the deepest object field, or a
// whole list when its length changed.
func diff(a, b any, prefix string, out *[]string) {
	join := func(k string) string {
		if prefix == "" {
			return k
		}
		return prefix + "." + k
	}
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		var sorted []string
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			diff(am[k], bm[k], join(k), out)
		}
		return
	}
	al, aok := a.([]any)
	bl, bok := b.([]any)
	if aok && bok && len(al) == len(bl) {
		for i := range al {
			diff(al[i], bl[i], join(strconv.Itoa(i)), out)
		}
		return
	}
	if !reflect.DeepEqual(a, b) {
		*out = append(*out, prefix)
	}
}

// under reports whether path is p or below it.
func under(path, p string) bool {
	return path == p || strings.HasPrefix(path, p+".")
}

func anyUnder(path string, list []string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return under(path, p) })
}

// comments collects the comments next to each setting, by path.
func comments(n *yaml.Node, prefix string, out map[string]string) {
	n = deref(n)
	if n == nil {
		return
	}
	join := func(k string) string {
		if prefix == "" {
			return k
		}
		return prefix + "." + k
	}
	clean := func(parts ...string) string {
		var lines []string
		for _, p := range parts {
			for _, l := range strings.Split(p, "\n") {
				l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "#"))
				if l != "" {
					lines = append(lines, l)
				}
			}
		}
		return strings.Join(lines, "\n")
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			p := join(k.Value)
			lc := v.LineComment
			if v.Kind != yaml.ScalarNode {
				lc = ""
			}
			head := k.HeadComment
			if prefix == "" && i == 0 {
				// Above the first setting is the file's own comment.
				if c := clean(head); c != "" {
					out[""] = c
				}
				head = ""
			}
			if c := clean(head, k.LineComment, lc); c != "" {
				out[p] = c
			}
			comments(v, p, out)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			comments(c, join(strconv.Itoa(i)), out)
		}
	}
}
