// Package sbi sends and receives requests on a 5G service based interface
// (TS 29.500): HTTP/2 with JSON bodies, directly to the producer or through an
// SCP.
//
// TS 29.500 §5.2.1 — HTTP/2 (RFC 7540) is used. "http" URIs use HTTP/2 without
// TLS (prior knowledge, RFC 7540 §3.4), "https" URIs HTTP/2 over TLS.
//
// OPEN: TS 29.500 §6.7 / TS 33.501 §13.4.1 — OAuth2 access tokens are not
// requested; the producer must accept requests without them.
// OPEN: TS 29.500 §6.10.3.3 / TS 29.510 — the consumer is not registered with an
// NRF. Not needed to reach a PCF directly or through an SCP with delegated
// discovery; needed if the SCP must discover consumers (default subscriptions).
package sbi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Config holds the client settings.
type Config struct {
	// SCP is the apiRoot of the SCP, or "" to send directly (TS 29.500 §6.10).
	SCP string
	// NFType is our NF type (TS 29.510 table 6.1.6.3.3-1), for User-Agent and
	// the requester-nf-type discovery header.
	NFType string
	// Name follows the NF type in User-Agent.
	Name string
	// Timeout is the longest wait for an answer.
	Timeout time.Duration
	// MaxBody is the largest answer body read.
	MaxBody int64
	// CAFile has the CAs (PEM) that sign the certificates of "https" servers;
	// "" for the CAs of the system.
	CAFile string
	// CertFile and KeyFile are our client certificate, with any intermediate
	// CAs after it, and its key (PEM); both "" for none. The certificate must be
	// for NFType.
	CertFile, KeyFile string
}

// Validate reports every problem at once.
func (c Config) Validate() error {
	var errs []error
	if c.SCP != "" {
		if _, err := APIRoot(c.SCP); err != nil {
			errs = append(errs, fmt.Errorf("scp: %w", err))
		}
	}
	if c.NFType == "" {
		errs = append(errs, errors.New("NF type is required"))
	}
	if c.Timeout <= 0 || c.MaxBody <= 0 {
		errs = append(errs, errors.New("timeout and body limit must be positive"))
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		errs = append(errs, errors.New("client certificate and key must be set together"))
	}
	return errors.Join(errs...)
}

// APIRoot checks an apiRoot (TS 29.501 §4.4.1): scheme "http" or "https", an
// authority, an optional deployment-specific prefix, no query or fragment. The
// result has no trailing slash.
func APIRoot(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%q: want http://host[:port][/prefix] or https://…", s)
	}
	return strings.TrimRight(s, "/"), nil
}

// Client sends requests.
type Client struct {
	cfg  Config
	http *http.Client
	// certHint says why no client certificate was sent on the last TLS
	// connection although the server asked for one; "" otherwise.
	certHint atomic.Value
}

// New creates a Client. It reads the certificate files.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("sbi: %w", err)
	}
	cfg.SCP = strings.TrimRight(cfg.SCP, "/")
	c := &Client{cfg: cfg}
	tc, err := c.tlsConfig()
	if err != nil {
		return nil, fmt.Errorf("sbi: %w", err)
	}
	var p http.Protocols
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(true) // "http" URIs: prior knowledge, no HTTP/1.1 upgrade
	tr := &http.Transport{Protocols: &p, ForceAttemptHTTP2: true, TLSClientConfig: tc, ResponseHeaderTimeout: cfg.Timeout, IdleConnTimeout: 90 * time.Second}
	c.http = &http.Client{Transport: tr, Timeout: cfg.Timeout,
		// TS 29.500 §6.10.9 — redirects are not followed here; the caller sees them.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

// Request is one request. Target is the absolute URI of the resource at the
// producer; with an SCP and delegated discovery it may have no apiRoot (it
// starts with "/") and Discovery says what to look for.
type Request struct {
	Method      string
	Target      string
	ContentType string // "" with no body
	Body        []byte
	// Discovery are TS 29.500 §5.2.3.2.7 headers, by discovery parameter name
	// (TS 29.510 table 6.2.3.2.3.1-1), e.g. "target-nf-type": "PCF". Sent only
	// to an SCP.
	Discovery map[string]string
}

// Response is an answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// ErrNoSCP is a Target without an apiRoot while no SCP is set.
var ErrNoSCP = errors.New("sbi: target has no apiRoot and no SCP is set")

// Do sends r and reads the answer. An error means no answer came.
func (c *Client) Do(ctx context.Context, r Request) (*Response, error) {
	target, extra, err := c.route(r)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, target, body)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	if r.ContentType != "" {
		req.Header.Set("Content-Type", r.ContentType)
	}
	// TS 29.500 §5.4 — JSON, and problem details for errors (TS 29.501 §4.8).
	req.Header.Set("Accept", "application/json, application/problem+json")
	// TS 29.500 table 5.2.2.2-1 — the NF type, "-", then anything.
	req.Header.Set("User-Agent", c.cfg.NFType+"-"+c.cfg.Name)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.explain(target, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.cfg.MaxBody+1))
	if err != nil {
		return nil, c.explain(target, err)
	}
	if int64(len(b)) > c.cfg.MaxBody {
		return nil, fmt.Errorf("sbi: answer body over %d bytes", c.cfg.MaxBody)
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: b}, nil
}

// route returns the URI to send to and the headers that routing adds.
//
// TS 29.500 §6.10.2.4 — through an SCP, the request goes to the SCP's apiRoot
// with the target's path, without the target's deployment-specific prefix.
// §6.10.2.5 — the target's apiRoot, with that prefix, goes in
// 3gpp-Sbi-Target-apiRoot when it is known. §6.10.3.2 — discovery factors go in
// 3gpp-Sbi-Discovery-* headers.
func (c *Client) route(r Request) (string, map[string]string, error) {
	root, path := splitTarget(r.Target)
	if c.cfg.SCP == "" {
		if root == "" {
			return "", nil, ErrNoSCP
		}
		return r.Target, nil, nil
	}
	h := map[string]string{}
	if root != "" {
		h["3gpp-Sbi-Target-apiRoot"] = root
	}
	for k, v := range r.Discovery {
		h["3gpp-Sbi-Discovery-"+k] = v
	}
	if _, ok := r.Discovery["requester-nf-type"]; !ok && len(r.Discovery) > 0 {
		h["3gpp-Sbi-Discovery-requester-nf-type"] = c.cfg.NFType
	}
	return c.cfg.SCP + path, h, nil
}

// splitTarget splits an absolute URI into its apiRoot (with any prefix) and
// the rest, which starts at the API name: the first path segment that names
// a service, such as "npcf-policyauthorization" (TS 29.501 §4.4.1:
// {apiRoot}/{apiName}/{apiVersion}/…). A URI whose path has no such segment
// keeps all of its path. A target starting with "/" has no apiRoot.
func splitTarget(t string) (root, rest string) {
	if strings.HasPrefix(t, "/") {
		return "", t
	}
	u, err := url.Parse(t)
	if err != nil || u.Host == "" {
		return "", t
	}
	base := u.Scheme + "://" + u.Host
	p := u.EscapedPath()
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range segs {
		if isAPIName(s) && i+1 < len(segs) && isVersion(segs[i+1]) {
			prefix := strings.Join(segs[:i], "/")
			if prefix != "" {
				base += "/" + prefix
			}
			rest = "/" + strings.Join(segs[i:], "/")
			if u.RawQuery != "" {
				rest += "?" + u.RawQuery
			}
			return base, rest
		}
	}
	rest = p
	if u.RawQuery != "" {
		rest += "?" + u.RawQuery
	}
	return base, rest
}

// isAPIName: TS 29.501 §4.4.1 — "n" + NF name + "-" + service, lower case.
func isAPIName(s string) bool {
	if len(s) < 4 || s[0] != 'n' || !strings.Contains(s, "-") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// isVersion: TS 29.501 §4.4.1 — "v" + major version.
func isVersion(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	for _, r := range s[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Problem is ProblemDetails (TS 29.571 §5.2.4.1), the parts used here.
type Problem struct {
	Status int    `json:"status,omitempty"`
	Title  string `json:"title,omitempty"`
	Detail string `json:"detail,omitempty"`
	Cause  string `json:"cause,omitempty"`
}

// ProblemOf reads the problem details of an error answer; zero when there are
// none or they cannot be read.
func ProblemOf(r *Response) Problem {
	var p Problem
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/problem+json") ||
		strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		_ = json.Unmarshal(r.Body, &p)
	}
	return p
}

// WriteProblem answers with problem details (TS 29.501 §4.8).
func WriteProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Status: status, Cause: cause, Detail: detail})
}

// Serve answers requests to h on addr with HTTP/2 until the server is shut
// down: over TLS with tc (ServerTLS), or without it (prior knowledge) when tc
// is nil. readTimeout bounds the reading of one request.
func Serve(addr string, h http.Handler, tc *tls.Config, readTimeout time.Duration, log *slog.Logger) (*http.Server, error) {
	var p http.Protocols
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(tc == nil)
	srv := &http.Server{Addr: addr, Handler: h, Protocols: &p, TLSConfig: tc, ReadHeaderTimeout: readTimeout, ReadTimeout: readTimeout,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("sbi: %w", err)
	}
	serve := srv.Serve
	if tc != nil {
		serve = func(l net.Listener) error { return srv.ServeTLS(l, "", "") }
	}
	go func() {
		if err := serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("sbi server stopped", "addr", addr, "err", err)
		}
	}()
	return srv, nil
}
