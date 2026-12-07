package config

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type testFile struct {
	Log struct {
		Level string `yaml:"level"`
	} `yaml:"log"`
	SIP struct {
		Listen string `yaml:"listen"`
		Trace  *bool  `yaml:"trace"`
	} `yaml:"sip"`
	Policy struct {
		Timeout  Duration          `yaml:"timeout"`
		Count    int               `yaml:"count"`
		Ports    []uint16          `yaml:"ports"`
		Numbers  map[string]string `yaml:"numbers"`
		Optional *string           `yaml:"optional"`
		Targets  []struct {
			URI  string `yaml:"uri"`
			Note string `yaml:"note"`
			On   bool   `yaml:"on"`
		} `yaml:"targets"`
	} `yaml:"policy"`
	API struct {
		Listen string `yaml:"listen"`
	} `yaml:"api"`
}

func (f *testFile) Validate() error {
	if f.Policy.Count < 0 {
		return errors.New("policy.count must not be negative")
	}
	if f.SIP.Trace == nil {
		return errors.New("sip.trace is required")
	}
	return nil
}

const testYAML = `# Test file.
log:
  level: info        # debug, info
sip:
  listen: 127.0.0.1:5060   # one address
  trace: false

# Policy things.
policy:
  timeout: 5s              # how long
  count: 3
  ports: [5060, 5062]
  numbers:
    "911": urn:service:sos
  targets:
    - {uri: "sip:a;lr", note: x}
    - uri: sip:b;lr

api:
  listen: 127.0.0.1:8080   # locked
`

func newTestManager(t *testing.T) (*Manager, string, *[]*testFile) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(testYAML), 0o640); err != nil {
		t.Fatal(err)
	}
	m := NewManager(ManagerOptions{Path: p, New: func() File { return &testFile{} }, Locked: []string{"api"},
		Restart: []string{"sip.listen"}, Log: slog.New(slog.DiscardHandler)})
	if _, err := m.Load(); err != nil {
		t.Fatal(err)
	}
	var applied []*testFile
	m.OnApply(func(f File) error { applied = append(applied, f.(*testFile)); return nil })
	return m, p, &applied
}

// edit gets the view, changes its value and saves it.
func saveEdit(t *testing.T, m *Manager, change func(v map[string]any)) (Result, error) {
	t.Helper()
	view, err := m.View()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(view.Value)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	change(v)
	return m.Save(view.Version, v)
}

func sub(v map[string]any, path ...string) map[string]any {
	for _, p := range path {
		v = v[p].(map[string]any)
	}
	return v
}

// A changed value is replaced where it stands; every other byte stays.
func TestSaveKeepsText(t *testing.T) {
	m, p, applied := newTestManager(t)
	res, err := saveEdit(t, m, func(v map[string]any) {
		sub(v, "policy")["timeout"] = "10s"
		sub(v, "log")["level"] = "debug"
		sub(v, "policy", "numbers")["911"] = "urn:service:sos.police"
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	want := strings.NewReplacer("timeout: 5s ", "timeout: 10s", "level: info ", "level: debug",
		"urn:service:sos\n", "urn:service:sos.police\n").Replace(testYAML)
	if string(b) != want {
		t.Errorf("got:\n%s\nwant:\n%s", b, want)
	}
	if bak, _ := os.ReadFile(p + ".bak"); string(bak) != testYAML {
		t.Error("backup is not the old file")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
	if len(*applied) != 1 || (*applied)[0].Log.Level != "debug" || time.Duration((*applied)[0].Policy.Timeout) != 10*time.Second {
		t.Fatalf("applied %+v", *applied)
	}
	if strings.Join(res.Changed, " ") != "log.level policy.numbers.911 policy.timeout" || len(res.Pending) != 0 {
		t.Errorf("%+v", res)
	}
}

// Text that would read as something else is quoted; a quoted value stays
// quoted; values in flow mappings are quoted when they hold flow characters.
func TestSaveQuotes(t *testing.T) {
	m, p, _ := newTestManager(t)
	_, err := saveEdit(t, m, func(v map[string]any) {
		sub(v, "log")["level"] = "true"
		sub(v, "sip")["listen"] = "a: b"
		ts := sub(v, "policy")["targets"].([]any)
		ts[0].(map[string]any)["uri"] = "sip:c;lr"
		ts[0].(map[string]any)["note"] = "x, y"
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for _, w := range []string{`level: "true"      # debug`, `listen: "a: b"           # one address`, `{uri: "sip:c;lr", note: "x, y"}`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("no %q in:\n%s", w, b)
		}
	}
	var f testFile
	if err := Parse(b, &f); err != nil || f.Log.Level != "true" || f.SIP.Listen != "a: b" || f.Policy.Targets[0].Note != "x, y" {
		t.Errorf("%v %+v", err, f)
	}
}

// An item added: that section is written again, the others stay as they were.
func TestSaveShapeChange(t *testing.T) {
	m, p, _ := newTestManager(t)
	_, err := saveEdit(t, m, func(v map[string]any) {
		pol := sub(v, "policy")
		pol["ports"] = []any{5060.0, 5062.0, 5064.0}
		pol["targets"] = append(pol["targets"].([]any), map[string]any{"uri": "sip:new;lr", "note": "", "on": true})
		pol["optional"] = "set"
		delete(sub(v, "policy", "numbers"), "911")
		sub(v, "policy", "numbers")["112"] = "urn:service:sos"
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	head, _, _ := strings.Cut(testYAML, "policy:")
	if !strings.HasPrefix(string(b), head) || !strings.HasSuffix(string(b), "\napi:\n  listen: 127.0.0.1:8080   # locked\n") {
		t.Errorf("other sections changed:\n%s", b)
	}
	var f testFile
	if err := Parse(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Policy.Ports) != 3 || len(f.Policy.Targets) != 3 || f.Policy.Targets[2].URI != "sip:new;lr" || !f.Policy.Targets[2].On ||
		f.Policy.Optional == nil || *f.Policy.Optional != "set" || f.Policy.Numbers["112"] == "" || f.Policy.Numbers["911"] != "" {
		t.Errorf("%+v", f.Policy)
	}
	if !strings.Contains(string(b), "# Policy things.\npolicy:") || !strings.Contains(string(b), "timeout: 5s") ||
		strings.Contains(string(b), "note: \"\"") {
		t.Errorf("section:\n%s", b)
	}
}

// Restart paths are written but keep their start value in use, and are
// reported until the file holds the start value again.
func TestSaveRestartPath(t *testing.T) {
	m, _, applied := newTestManager(t)
	res, err := saveEdit(t, m, func(v map[string]any) { sub(v, "sip")["listen"] = "127.0.0.2:5060" })
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Pending) != 1 || res.Pending[0] != "sip.listen" || len(res.Changed) != 0 || len(*applied) != 0 {
		t.Errorf("%+v %d", res, len(*applied))
	}
	res, _ = saveEdit(t, m, func(v map[string]any) { sub(v, "sip")["trace"] = true })
	if len(*applied) != 1 || (*applied)[0].SIP.Listen != "127.0.0.1:5060" || !*(*applied)[0].SIP.Trace || res.Pending[0] != "sip.listen" {
		t.Errorf("%+v %+v", res, (*applied)[0].SIP)
	}
	view, _ := m.View()
	if len(view.Pending) != 1 {
		t.Errorf("view pending %v", view.Pending)
	}
	res, _ = saveEdit(t, m, func(v map[string]any) { sub(v, "sip")["listen"] = "127.0.0.1:5060" })
	if len(res.Pending) != 0 {
		t.Errorf("%+v", res)
	}
}

// What cannot be saved leaves the file as it was.
func TestSaveRefused(t *testing.T) {
	m, p, _ := newTestManager(t)
	for name, c := range map[string]struct {
		change func(v map[string]any)
		want   error
	}{
		"locked":   {func(v map[string]any) { sub(v, "api")["listen"] = "0.0.0.0:80" }, ErrLocked},
		"invalid":  {func(v map[string]any) { sub(v, "policy")["count"] = -1.0 }, &InvalidError{}},
		"unknown":  {func(v map[string]any) { v["extra"] = 1.0 }, &InvalidError{}},
		"type":     {func(v map[string]any) { sub(v, "policy")["count"] = "x" }, &InvalidError{}},
		"fraction": {func(v map[string]any) { sub(v, "policy")["count"] = 1.5 }, &InvalidError{}},
		"required": {func(v map[string]any) { delete(sub(v, "sip"), "trace") }, &InvalidError{}},
	} {
		_, err := saveEdit(t, m, c.change)
		var inv *InvalidError
		if c.want == ErrLocked && !errors.Is(err, ErrLocked) || c.want != ErrLocked && !errors.As(err, &inv) {
			t.Errorf("%s: %v", name, err)
		}
	}
	view, _ := m.View()
	if _, err := m.Save("old", view.Value); !errors.Is(err, ErrConflict) {
		t.Errorf("conflict: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != testYAML {
		t.Errorf("file changed:\n%s", b)
	}
	if _, err := os.Stat(p + ".bak"); err == nil {
		t.Error("backup written")
	}
}

// Reload: a bad file changes nothing; an apply error is reported and the old
// settings stay in use.
func TestReload(t *testing.T) {
	m, p, applied := newTestManager(t)
	_ = os.WriteFile(p, []byte(strings.Replace(testYAML, "count: 3", "count: -3", 1)), 0o640)
	if _, err := m.Reload(); err == nil {
		t.Error("bad file accepted")
	}
	m.OnApply(func(File) error { return errors.New("no") })
	_ = os.WriteFile(p, []byte(strings.Replace(testYAML, "count: 3", "count: 4", 1)), 0o640)
	res, err := m.Reload()
	if err != nil || res.ApplyErr != "no" {
		t.Errorf("%+v %v", res, err)
	}
	m.OnApply(func(f File) error { *applied = append(*applied, f.(*testFile)); return nil })
	res, _ = m.Reload()
	if len(*applied) != 1 || (*applied)[0].Policy.Count != 4 || res.Changed[0] != "policy.count" {
		t.Errorf("%+v", res)
	}
	if res, _ = m.Reload(); len(res.Changed) != 0 {
		t.Errorf("nothing changed: %+v", res)
	}
}

func TestViewAndSchema(t *testing.T) {
	m, p, _ := newTestManager(t)
	v, err := m.View()
	if err != nil {
		t.Fatal(err)
	}
	if v.Path != p || v.Comments["log.level"] != "debug, info" || v.Comments[""] != "Test file." || v.Comments["log"] != "" || v.Comments["policy"] != "Policy things." || v.Locked[0] != "api" {
		t.Errorf("%+v", v.Comments)
	}
	pol := v.Shape.field("policy")
	if pol.field("timeout").Kind != "duration" || pol.field("ports").Elem.Kind != "uint" || pol.field("numbers").Kind != "map" ||
		!pol.field("optional").Optional || pol.field("targets").Elem.field("on").Kind != "bool" || !v.Shape.field("sip").field("trace").Optional {
		t.Errorf("%+v", pol)
	}
	// Lists are [] in JSON, never null, before any save as after.
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "null") {
		t.Errorf("null in %s", b)
	}
	if v.Value.(map[string]any)["policy"].(map[string]any)["count"] != 3.0 {
		t.Errorf("%v", v.Value)
	}
}

// FuzzSave: whatever a client sends, Save either refuses it or writes a file
// that reads back as the value sent (once validated).
func FuzzSave(f *testing.F) {
	f.Add([]byte(`{"policy":{"count":5,"targets":[{"uri":"x: y"}]}}`), []byte(testYAML))
	f.Add([]byte(`{"log":{"level":"#x"},"policy":{"numbers":{"a":"[b]"}}}`), []byte(testYAML))
	f.Add([]byte(`{"sip":{"trace":true}}`), []byte("sip:\n  trace: false\n"))
	f.Fuzz(func(t *testing.T, value, text []byte) {
		var v map[string]any
		if json.Unmarshal(value, &v) != nil {
			return
		}
		var doc yaml.Node
		if yaml.Unmarshal(text, &doc) != nil || doc.Kind == 0 {
			return
		}
		s := SchemaOf(typeOfTestFile)
		if _, err := toJSON(root(&doc), s); err != nil {
			return
		}
		var target yaml.Node
		_ = yaml.Unmarshal(text, &target)
		if merge(root(&target), v, s) != nil {
			return
		}
		want, err := toJSON(root(&target), s)
		if err != nil {
			t.Fatalf("merged tree does not read: %v", err)
		}
		out, err := render(text, &doc, &target, s)
		if err != nil {
			return // refused, not written wrong
		}
		if !holds(out, s, want) {
			t.Fatalf("render does not hold the value:\n%s", out)
		}
	})
}

var typeOfTestFile = reflect.TypeOf(&testFile{})
