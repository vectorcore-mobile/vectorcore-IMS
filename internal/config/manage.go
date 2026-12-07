package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"

	"go.yaml.in/yaml/v3"
)

// Parse reads YAML text into out (unknown fields are errors) and validates it.
func Parse(b []byte, out interface{ Validate() error }) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && err != io.EOF {
		return err
	}
	return out.Validate()
}

// File is a configuration file type: a struct with yaml tags.
type File interface{ Validate() error }

// Manager reads, saves and re-reads one configuration file while the program
// runs. Settings under Restart paths are written to the file but keep the
// values read at start until a restart; settings under Locked paths cannot be
// changed through Save.
type Manager struct {
	path    string
	newFile func() File
	schema  *Schema
	locked  []string
	restart []string
	log     *slog.Logger

	mu       sync.Mutex
	startDoc *yaml.Node // the file as read at start
	running  any        // the values in use (JSON form)
	pending  []string   // restart paths that differ from the file
	applyErr string     // why the file's values could not all be put in use
	apply    func(File) error
}

// ManagerOptions configure a Manager.
type ManagerOptions struct {
	Path string
	// New returns an empty value of the file type, e.g. &pcscf.Config{}.
	New func() File
	// Locked: shown, not changed (e.g. "api").
	Locked []string
	// Restart: in use only after a restart (e.g. "sip.listen", "diameter").
	Restart []string
	Log     *slog.Logger // nil: none until SetLog
}

// NewManager makes a Manager. Load must be called before the rest.
func NewManager(o ManagerOptions) *Manager {
	l := o.Log
	if l == nil {
		l = slog.New(slog.DiscardHandler)
	}
	return &Manager{path: o.Path, newFile: o.New, schema: SchemaOf(reflect.TypeOf(o.New())), locked: o.Locked,
		restart: o.Restart, log: l}
}

// read returns the file's text and its document.
func (m *Manager) read() ([]byte, *yaml.Node, error) {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return nil, nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", m.path, err)
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode}
	}
	root(&doc)
	return b, &doc, nil
}

// SetLog sets the logger, once the file has given its settings.
func (m *Manager) SetLog(l *slog.Logger) {
	m.mu.Lock()
	m.log = l
	m.mu.Unlock()
}

// Load reads and validates the file for the start of the program.
func (m *Manager) Load() (File, error) {
	b, doc, err := m.read()
	if err != nil {
		return nil, err
	}
	f := m.newFile()
	if err := Parse(b, f); err != nil {
		return nil, fmt.Errorf("%s: %w", m.path, err)
	}
	v, err := toJSON(root(doc), m.schema)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", m.path, err)
	}
	m.mu.Lock()
	m.startDoc, m.running = doc, v
	m.mu.Unlock()
	return f, nil
}

// OnApply sets what puts re-read settings in use: it gets the file as it will
// run (Restart paths at their start values), already validated. An error
// leaves the old settings in use.
func (m *Manager) OnApply(f func(File) error) {
	m.mu.Lock()
	m.apply = f
	m.mu.Unlock()
}

// View is the file as a client sees it.
type View struct {
	Path     string            `json:"path" doc:"The configuration file."`
	Version  string            `json:"version" doc:"Names this content of the file; Save must give it back."`
	Shape    *Schema           `json:"schema" doc:"The settings the file may hold, from the program."`
	Value    any               `json:"value" doc:"The settings in the file."`
	Comments map[string]string `json:"comments" doc:"The file's comments, by setting path (a.b.0.c); \"\" is the comment at the top of the file."`
	Locked   []string          `json:"locked" nullable:"false" doc:"Paths shown but not changed here."`
	Restart  []string          `json:"restart" nullable:"false" doc:"Paths that are put in use only by a restart."`
	Pending  []string          `json:"pending" nullable:"false" doc:"Settings in the file not in use until a restart."`
	ApplyErr string            `json:"apply_error,omitempty" doc:"Why the file's settings are not all in use."`
}

// list copies a list; never nil, so that clients get [] and not null.
func list(l []string) []string { return append([]string{}, l...) }

func version(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// View returns the file and what is in use.
func (m *Manager) View() (View, error) {
	b, doc, err := m.read()
	if err != nil {
		return View{}, err
	}
	v, err := toJSON(root(doc), m.schema)
	if err != nil {
		return View{}, err
	}
	c := map[string]string{}
	comments(root(doc), "", c)
	m.mu.Lock()
	defer m.mu.Unlock()
	return View{Path: m.path, Version: version(b), Shape: m.schema, Value: v, Comments: c,
		Locked: list(m.locked), Restart: list(m.restart), Pending: list(m.pending), ApplyErr: m.applyErr}, nil
}

// Result tells what a save or re-read did.
type Result struct {
	Version  string   `json:"version"`
	Changed  []string `json:"changed" nullable:"false" doc:"Settings put in use now."`
	Pending  []string `json:"pending" nullable:"false" doc:"Settings in the file not in use until a restart."`
	ApplyErr string   `json:"apply_error,omitempty" doc:"Why the settings in the file could not be put in use; the old ones still are."`
}

// Errors of Save.
var (
	ErrConflict = errors.New("the file changed since it was read; read it again")
	ErrLocked   = errors.New("these settings cannot be changed here")
)

// InvalidError is a value the file cannot hold.
type InvalidError struct{ Err error }

func (e *InvalidError) Error() string { return e.Err.Error() }
func (e *InvalidError) Unwrap() error { return e.Err }

// Save writes value (the whole file, as View.Value) if the file is still at
// version, keeps the old file as <path>.bak, then re-reads the file and puts
// it in use as Reload does.
func (m *Manager) Save(ver string, value any) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	orig, doc, err := m.read()
	if err != nil {
		return Result{}, err
	}
	if version(orig) != ver {
		return Result{}, ErrConflict
	}
	before, err := toJSON(root(doc), m.schema)
	if err != nil {
		return Result{}, err
	}
	var target yaml.Node
	if err := yaml.Unmarshal(orig, &target); err != nil {
		return Result{}, err
	}
	if target.Kind == 0 {
		target = yaml.Node{Kind: yaml.DocumentNode}
	}
	if _, ok := value.(map[string]any); !ok {
		return Result{}, &InvalidError{errors.New("the settings must be a mapping")}
	}
	if err := merge(root(&target), value, m.schema); err != nil {
		return Result{}, &InvalidError{err}
	}
	after, err := toJSON(root(&target), m.schema)
	if err != nil {
		return Result{}, &InvalidError{err}
	}
	for _, p := range m.locked {
		a, aok := jsonAt(before, splitPath(p))
		b, bok := jsonAt(after, splitPath(p))
		if aok != bok || !reflect.DeepEqual(a, b) {
			return Result{}, fmt.Errorf("%w: %s", ErrLocked, p)
		}
	}
	out, err := render(orig, doc, &target, m.schema)
	if err != nil {
		return Result{}, err
	}
	if err := Parse(out, m.newFile()); err != nil {
		return Result{}, &InvalidError{err}
	}
	if !bytes.Equal(out, orig) {
		if err := m.write(orig, out); err != nil {
			return Result{}, err
		}
		var changed []string
		diff(before, after, "", &changed)
		m.log.Info("settings saved", "file", m.path, "changed", strings.Join(changed, ", "))
	}
	return m.reload()
}

// write keeps the old text as <path>.bak and replaces the file in one step.
func (m *Manager) write(old, text []byte) error {
	path, err := filepath.EvalSymlinks(m.path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	put := func(dst string, b []byte) error {
		f, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
		if err != nil {
			return err
		}
		tmp := f.Name()
		_, err = f.Write(b)
		if err == nil {
			err = f.Chmod(mode)
		}
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp, dst)
		}
		if err != nil {
			_ = os.Remove(tmp)
		}
		return err
	}
	if err := put(path+".bak", old); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	return put(path, text)
}

// Reload re-reads the file and puts in use what can be without a restart.
// A file that does not validate changes nothing.
func (m *Manager) Reload() (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reload()
}

func (m *Manager) reload() (Result, error) {
	b, doc, err := m.read()
	if err != nil {
		return Result{}, err
	}
	if err := Parse(b, m.newFile()); err != nil {
		return Result{}, &InvalidError{err}
	}
	file, err := toJSON(root(doc), m.schema)
	if err != nil {
		return Result{}, &InvalidError{err}
	}
	start, err := toJSON(root(m.startDoc), m.schema)
	if err != nil {
		return Result{}, err
	}
	// What runs: the file, with the restart paths as they were at start.
	eff, _ := copyJSON(file).(map[string]any)
	if eff == nil {
		eff = map[string]any{}
	}
	var pending []string
	for _, p := range m.restart {
		sv, sok := jsonAt(start, splitPath(p))
		fv, fok := jsonAt(file, splitPath(p))
		if sok == fok && reflect.DeepEqual(sv, fv) {
			continue
		}
		pending = append(pending, p)
		setJSON(eff, splitPath(p), copyJSON(sv), sok)
	}
	res := Result{Version: version(b), Pending: pending, Changed: []string{}}
	if res.Pending == nil {
		res.Pending = []string{}
	}
	m.pending, m.applyErr = pending, ""
	var changed []string
	diff(m.running, eff, "", &changed)
	if len(changed) == 0 {
		return res, nil
	}
	f := m.newFile()
	effDoc, err := build(eff, m.schema, false)
	var text []byte
	if err == nil {
		text, err = encode(effDoc)
	}
	if err == nil {
		err = Parse(text, f)
	}
	if err == nil && m.apply != nil {
		err = m.apply(f)
	}
	if err != nil {
		m.applyErr = err.Error()
		res.ApplyErr = m.applyErr
		m.log.Warn("settings re-read but not put in use", "file", m.path, "err", err)
		return res, nil
	}
	m.running = eff
	res.Changed = changed
	m.log.Info("settings in use", "file", m.path, "changed", strings.Join(changed, ", "),
		"after_restart", strings.Join(pending, ", "))
	return res, nil
}

// ReloadOnHUP re-reads the file on each SIGHUP until ctx ends.
func (m *Manager) ReloadOnHUP(ctx context.Context) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				if _, err := m.Reload(); err != nil {
					m.log.Error("settings not re-read", "file", m.path, "err", err)
				}
			}
		}
	}()
}
