// Package logs keeps the most recent log records in memory.
package logs

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Entry is one log record.
type Entry struct {
	Time    time.Time
	Level   slog.Level
	Message string
	Fields  []Field
}

// Field is one attribute, flattened: groups become "group.key".
type Field struct{ Key, Value string }

// Ring holds the last records. It is safe for concurrent use.
type Ring struct {
	mu   sync.Mutex
	buf  []Entry
	next int
	full bool
}

// NewRing keeps the last n records; n must be positive.
func NewRing(n int) *Ring { return &Ring{buf: make([]Entry, n)} }

// Recent returns the records, oldest first.
func (r *Ring) Recent() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full {
		return slices.Clone(r.buf[:r.next])
	}
	return append(slices.Clone(r.buf[r.next:]), r.buf[:r.next]...)
}

func (r *Ring) add(e Entry) {
	r.mu.Lock()
	r.buf[r.next] = e
	r.next = (r.next + 1) % len(r.buf)
	r.full = r.full || r.next == 0
	r.mu.Unlock()
}

// Handler returns a slog handler that writes to the ring.
func (r *Ring) Handler(level slog.Leveler) slog.Handler { return &handler{r: r, level: level} }

type handler struct {
	r      *Ring
	level  slog.Leveler
	fields []Field
	prefix string // open groups, each followed by "."
}

func (h *handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

func (h *handler) Handle(_ context.Context, rec slog.Record) error {
	e := Entry{Time: rec.Time, Level: rec.Level, Message: rec.Message, Fields: slices.Clone(h.fields)}
	rec.Attrs(func(a slog.Attr) bool {
		e.Fields = flatten(e.Fields, h.prefix, a)
		return true
	})
	h.r.add(e)
	return nil
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	n := *h
	n.fields = slices.Clone(h.fields)
	for _, a := range attrs {
		n.fields = flatten(n.fields, h.prefix, a)
	}
	return &n
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	n := *h
	n.prefix += name + "."
	return &n
}

// flatten follows the rules of slog.Handler: empty attributes are left out and
// groups without a key are inlined.
func flatten(out []Field, prefix string, a slog.Attr) []Field {
	v := a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return out
	}
	if v.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, g := range v.Group() {
			out = flatten(out, prefix, g)
		}
		return out
	}
	return append(out, Field{prefix + a.Key, v.String()})
}
