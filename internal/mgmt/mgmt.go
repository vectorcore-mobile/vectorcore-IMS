// Package mgmt is the management HTTP server shared by every binary: huma API
// under /api/v1, Prometheus text at /metrics, and the embedded web UI.
package mgmt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

// BasePath is the API prefix.
const BasePath = "/api/v1"

// Limits bounds HTTP clients. Every field is required.
type Limits struct {
	ReadTimeout, IdleTimeout time.Duration
}

// Options configures a Server.
type Options struct {
	Title, Version string
	UI             fs.FS // built web UI; nil serves none
	Metrics        func(io.Writer)
	Register       func(huma.API)
}

// New builds the handler and the API description.
func New(o Options) (http.Handler, huma.API) {
	mux := http.NewServeMux()
	cfg := huma.DefaultConfig(o.Title, o.Version)
	cfg.OpenAPIPath = BasePath + "/openapi"
	cfg.SchemasPath = BasePath + "/schemas"
	// The docs page loads scripts from a CDN; isolated networks have none.
	cfg.DocsPath = ""
	api := humago.New(mux, cfg)
	if o.Register != nil {
		o.Register(api)
	}
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if o.Metrics != nil {
			o.Metrics(w)
		}
	})
	mux.HandleFunc("/api/", http.NotFound)
	if o.UI != nil {
		mux.Handle("/", ui(o.UI))
	}
	return headers(mux), api
}

func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		h.ServeHTTP(w, r)
	})
}

// ui serves files; any other path without an extension gets index.html so the
// browser-side router can handle it.
func ui(files fs.FS) http.Handler {
	fileServer := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && path.Ext(name) == "" {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	})
}

// Server is a running management server.
type Server struct {
	http *http.Server
	addr string
}

// Start listens on addr and serves h.
func Start(addr string, h http.Handler, l Limits, log *slog.Logger) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("management API: %w", err)
	}
	s := &Server{&http.Server{Handler: h, ReadTimeout: l.ReadTimeout, IdleTimeout: l.IdleTimeout}, ln.Addr().String()}
	go func() {
		if err := s.http.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Error("management API stopped", "err", err)
		}
	}()
	return s, nil
}

// Addr returns the bound address.
func (s *Server) Addr() string { return s.addr }

// Stop shuts the server down.
func (s *Server) Stop(ctx context.Context) error { return s.http.Shutdown(ctx) }
