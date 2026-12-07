// Package configtest checks a configuration file type against config.Manager.
package configtest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vectorcore-ims/internal/config"
)

// Check runs a Manager over a copy of example: every restart path names a
// setting; saving the file unchanged leaves it as it was; changing the live
// setting at path to value changes that one line of the file and puts the
// new value in use (applied must find it in the file it is given).
func Check(t *testing.T, example string, newFile func() config.File, restart []string, path string, value any,
	applied func(config.File) bool) {
	t.Helper()
	if err := config.CheckPaths(newFile(), restart); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	m := config.NewManager(config.ManagerOptions{Path: p, New: newFile, Locked: []string{"api"}, Restart: restart})
	if _, err := m.Load(); err != nil {
		t.Fatal(err)
	}
	var got []config.File
	m.OnApply(func(f config.File) error { got = append(got, f); return nil })
	view, err := m.View()
	if err != nil {
		t.Fatal(err)
	}
	// Through JSON, as a client sends it.
	b, _ := json.Marshal(view.Value)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	if _, err := m.Save(view.Version, v); err != nil {
		t.Fatalf("unchanged: %v", err)
	}
	if now, _ := os.ReadFile(p); string(now) != string(orig) {
		t.Fatal("saving the file unchanged changed it")
	}
	cur := any(v)
	parts := strings.Split(path, ".")
	for _, k := range parts[:len(parts)-1] {
		cur = cur.(map[string]any)[k]
	}
	cur.(map[string]any)[parts[len(parts)-1]] = value
	res, err := m.Save(view.Version, v)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(p)
	a, z := strings.Split(string(orig), "\n"), strings.Split(string(now), "\n")
	if len(a) != len(z) {
		t.Fatalf("line count %d -> %d", len(a), len(z))
	}
	changed := 0
	for i := range a {
		if a[i] != z[i] {
			changed++
		}
	}
	if changed != 1 {
		t.Errorf("%d lines changed:\n%s", changed, now)
	}
	if len(res.Changed) != 1 || res.Changed[0] != path || len(got) != 1 || !applied(got[0]) {
		t.Errorf("%+v, %d applied", res, len(got))
	}
}

// CheckEnums: for each setting with fixed values (enum tag) that the example
// file holds, the example's value is one of them, and the file is accepted
// with each of them in its place (for a list, as its only item).
func CheckEnums(t *testing.T, example string, newFile func() config.File) {
	t.Helper()
	orig, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	load := func() (*config.Manager, config.View) {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, orig, 0o644); err != nil {
			t.Fatal(err)
		}
		m := config.NewManager(config.ManagerOptions{Path: p, New: newFile})
		if _, err := m.Load(); err != nil {
			t.Fatal(err)
		}
		v, err := m.View()
		if err != nil {
			t.Fatal(err)
		}
		return m, v
	}
	_, view := load()
	type hit struct {
		path []string
		enum []string
		list bool
	}
	var hits []hit
	var walk func(s *config.Schema, v any, path []string)
	walk = func(s *config.Schema, v any, path []string) {
		switch s.Kind {
		case "object":
			m, _ := v.(map[string]any)
			for _, f := range s.Fields {
				if x, ok := m[f.Name]; ok {
					walk(f.Schema, x, append(append([]string{}, path...), f.Name))
				}
			}
		case "list":
			l, _ := v.([]any)
			if len(s.Elem.Enum) > 0 {
				for _, x := range l {
					if str, _ := x.(string); !contains(s.Elem.Enum, str) {
						t.Errorf("%s: example value %q is not among %v", strings.Join(path, "."), str, s.Elem.Enum)
					}
				}
				hits = append(hits, hit{path, s.Elem.Enum, true})
				return
			}
			for i, x := range l {
				walk(s.Elem, x, append(append([]string{}, path...), fmt.Sprint(i)))
			}
		default:
			if len(s.Enum) > 0 {
				if str, _ := v.(string); !contains(s.Enum, str) {
					t.Errorf("%s: example value %q is not among %v", strings.Join(path, "."), str, s.Enum)
				}
				hits = append(hits, hit{path, s.Enum, false})
			}
		}
	}
	walk(view.Shape, view.Value, nil)
	for _, h := range hits {
		for _, e := range h.enum {
			m, view := load()
			b, _ := json.Marshal(view.Value)
			var v any
			_ = json.Unmarshal(b, &v)
			cur := v
			for _, k := range h.path[:len(h.path)-1] {
				switch c := cur.(type) {
				case map[string]any:
					cur = c[k]
				case []any:
					var i int
					fmt.Sscan(k, &i)
					cur = c[i]
				}
			}
			last := h.path[len(h.path)-1]
			var val any = e
			if h.list {
				val = []any{e}
			}
			switch c := cur.(type) {
			case map[string]any:
				c[last] = val
			case []any:
				var i int
				fmt.Sscan(last, &i)
				c[i] = val
			}
			// Refused for itself, not for a setting that goes with it (such
			// as restoration.alternative_pcscf with method pcrf).
			if _, err := m.Save(view.Version, v); err != nil && strings.Contains(err.Error(), strings.Join(h.path, ".")+" ") {
				t.Errorf("%s = %q refused: %v", strings.Join(h.path, "."), e, err)
			}
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
