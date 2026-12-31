package sbi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
)

// tlsConfig returns the TLS setup for "https" URIs. The CAs, the certificate
// and its key are read here, once.
//
// TS 33.501 §13.1.0 — NFs support mutually authenticated TLS, with client-side
// certificates; clients include SNI (crypto/tls does, for a host name).
// TS 33.210 §6.2 — TLS 1.1 and older are not supported.
// ref: VectorCore HSS 248d862 internal/sbi/clienttls.go (reading of the files)
func (c *Client) tlsConfig() (*tls.Config, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.cfg.CAFile != "" {
		pool, err := loadCAs(c.cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		t.RootCAs = pool
	}
	cert := &tls.Certificate{} // empty: none is sent
	if c.cfg.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(c.cfg.CertFile, c.cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		if err := checkNFType(pair.Leaf, c.cfg.NFType); err != nil {
			return nil, fmt.Errorf("client certificate %s: %w", c.cfg.CertFile, err)
		}
		cert = &pair
	}
	// With TLS 1.3 a server refuses our certificate after the handshake is over
	// for us, and the request may then fail with no more than "connection reset".
	// So what the server asked for is kept, for the error (explain).
	// VerifyConnection comes before GetClientCertificate, which is called only if
	// the server asks.
	t.VerifyConnection = func(tls.ConnectionState) error {
		c.certHint.Store("")
		return nil
	}
	t.GetClientCertificate = func(r *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if len(cert.Certificate) == 0 {
			c.certHint.Store("the server asks for a client certificate and none is set")
			return cert, nil
		}
		if err := r.SupportsCertificate(cert); err != nil {
			c.certHint.Store("the server does not take our client certificate: " + err.Error())
			return &tls.Certificate{}, nil // as crypto/tls does without this function
		}
		return cert, nil
	}
	return t, nil
}

// explain adds to the error of a request what is known of the client
// certificate, if the server wanted one that we do not have.
func (c *Client) explain(target string, err error) error {
	hint, _ := c.certHint.Load().(string)
	var op *net.OpError
	if hint == "" || !strings.HasPrefix(target, "https:") || errors.As(err, &op) && op.Op == "dial" {
		return err
	}
	return fmt.Errorf("%w (%s)", err, hint)
}

// loadCAs reads one or more certificates. Unlike AppendCertsFromPEM it does
// not skip a damaged one: the servers of that CA would be refused later,
// without a hint why.
func loadCAs(path string) (*x509.CertPool, error) {
	rest, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blocks := bytes.Count(rest, []byte("-----BEGIN "))
	pool, n := x509.NewCertPool(), 0
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s: has a %q, want only certificates", path, b.Type)
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", path, n+1, err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 || n != blocks { // pem.Decode skips a damaged block
		return nil, fmt.Errorf("%s: %d of %d PEM blocks can be read, want at least one and all", path, n, blocks)
	}
	return pool, nil
}

// RFC 9310 §3 — id-pe-nftype, the certificate extension with the NF types.
var idPeNFType = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 34}

// checkNFType checks that the certificate is for our NF type.
//
// TS 33.310 §6.1.3c.3 — nfTypes "shall (in TLS client and server certificates)
// contain NF type for the Network Function instance", as in TS 29.510
// §6.1.6.3.3. Checked at the start, because a producer that does not allow the
// type answers 403, which looks like a refusal of the call itself.
func checkNFType(cert *x509.Certificate, want string) error {
	types, err := nfTypes(cert)
	if err != nil {
		return err
	}
	if len(types) == 0 {
		return fmt.Errorf("has no NF type extension (RFC 9310), want one with %s", want)
	}
	if !slices.Contains(types, want) {
		return fmt.Errorf("is for the NF type %s, want %s", strings.Join(types, ", "), want)
	}
	return nil
}

// nfTypes returns the NF types in a certificate, none without the extension.
func nfTypes(cert *x509.Certificate) ([]string, error) {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(idPeNFType) {
			continue
		}
		var types []string
		if rest, err := asn1.Unmarshal(e.Value, &types); err != nil || len(rest) > 0 {
			return nil, errors.New("the NF type extension (RFC 9310) cannot be read")
		}
		return types, nil
	}
	return nil, nil
}

// ServerTLS returns the TLS setup of a server that others reach as host. It
// has the certificate and key of the client side, and asks every client for a
// certificate of the CAs in caFile, which is required: the CAs of the system
// sign for anyone.
//
// TS 33.501 §13.1.0 — mutually authenticated TLS, with server-side
// certificates. TS 33.210 §6.2 — TLS 1.2 or later.
func ServerTLS(certFile, keyFile, caFile, host string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("server TLS needs a certificate, its key and a CA file")
	}
	pool, err := loadCAs(caFile)
	if err != nil {
		return nil, fmt.Errorf("CA file: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	// Clients would refuse these; found here at the start instead of at the
	// first request to us.
	if err := cert.Leaf.VerifyHostname(host); err != nil {
		return nil, fmt.Errorf("server certificate %s: %w", certFile, err)
	}
	// TS 33.310 table 6.1.3c.3-1 — id-kp-serverAuth for TLS servers.
	if !slices.Contains(cert.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, fmt.Errorf("server certificate %s: extendedKeyUsage has no serverAuth", certFile)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}, nil
}

// RequireNFType lets only requests through whose client certificate has one of
// the NF types. It is for a server with ServerTLS.
//
// TS 33.501 §13.1.0 — "The identities in the end entity certificates shall be
// used for authentication and policy checks."
func RequireNFType(h http.Handler, log *slog.Logger, allowed ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			WriteProblem(w, http.StatusForbidden, "", "a client certificate is required")
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		types, err := nfTypes(cert)
		if err != nil || !slices.ContainsFunc(types, func(t string) bool { return slices.Contains(allowed, t) }) {
			log.Warn("sbi request refused: NF type of the client certificate", "from", r.RemoteAddr, "types", types, "want", allowed,
				"certificate", cert.Subject.String(), "err", err)
			WriteProblem(w, http.StatusForbidden, "", "the NF type in the client certificate may not use this")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// KeyFileExposed reports whether other users can read a private key file, and
// its mode. If the file belongs to another user, such as root, its group is
// how we may read it, so only "others" count then.
func KeyFileExposed(path string) (os.FileMode, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false // reported where the file is used
	}
	bad := os.FileMode(0o044)
	if s, ok := info.Sys().(*syscall.Stat_t); ok && int(s.Uid) != os.Geteuid() {
		bad = 0o004
	}
	mode := info.Mode().Perm()
	return mode, mode&bad != 0
}
