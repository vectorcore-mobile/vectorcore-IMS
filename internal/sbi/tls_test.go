package sbi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func sign(t *testing.T, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	tmpl.SerialNumber, _ = rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func newCA(t *testing.T, name string) testCA {
	der, key := sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue returns a certificate and key (PEM) with the NF type extension, or
// without it when types is nil.
func (ca testCA) issue(t *testing.T, types []string) (cert, key []byte) {
	tmpl := &x509.Certificate{Subject: pkix.Name{Organization: []string{"test"}}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if types != nil {
		var raw []asn1.RawValue
		for _, s := range types {
			raw = append(raw, asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(s)})
		}
		v, err := asn1.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{{Id: idPeNFType, Value: v}}
	}
	der, k := sign(t, tmpl, ca.cert, ca.key)
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func write(t *testing.T, b ...[]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f.pem")
	var all []byte
	for _, x := range b {
		all = append(all, x...)
	}
	if err := os.WriteFile(p, all, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func tlsClient(ca, cert, key string) (*Client, error) {
	return New(Config{NFType: "PCSCF", Name: "test", Timeout: 5 * time.Second, MaxBody: 1 << 16, CAFile: ca, CertFile: cert, KeyFile: key})
}

// TS 33.501 §13.1.0 — mutually authenticated TLS.
func TestTLS(t *testing.T) {
	ca, other := newCA(t, "core"), newCA(t, "other")
	srvCert, srvKey := ca.issue(t, []string{"PCF"})
	pair, err := tls.X509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	server := func(auth tls.ClientAuthType, version uint16) string {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Proto+" "+r.TLS.ServerName)
		}))
		s.EnableHTTP2 = true
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: auth, MaxVersion: version}
		s.StartTLS()
		t.Cleanup(s.Close)
		return strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	}
	ourCert, ourKey := ca.issue(t, []string{"AF", "PCSCF"})
	cf, kf := write(t, ourCert), write(t, ourKey)
	oCert, oKey := other.issue(t, []string{"PCSCF"})
	ocf, okf := write(t, oCert), write(t, oKey)
	good, both, wrong := write(t, ca.pem), write(t, other.pem, ca.pem), write(t, other.pem)

	for _, v := range []struct {
		name    string
		version uint16
	}{{"1.2", tls.VersionTLS12}, {"1.3", tls.VersionTLS13}} {
		plain, mutual := server(tls.NoClientCert, v.version), server(tls.RequireAndVerifyClientCert, v.version)
		for _, c := range []struct{ name, url, ca, cert, key, err string }{
			{"right CA", plain, good, "", "", ""},
			{"two CAs", plain, both, "", "", ""},
			{"wrong CA", plain, wrong, "", "", "unknown authority"},
			{"CAs of the system", plain, "", "", "", "unknown authority"},
			{"certificate not asked for", plain, good, cf, kf, ""},
			{"certificate", mutual, good, cf, kf, ""},
			{"no certificate", mutual, good, "", "", "none is set"},
			{"certificate of another CA", mutual, good, ocf, okf, "does not take our client certificate"},
		} {
			t.Run(v.name+" "+c.name, func(t *testing.T) {
				cl, err := tlsClient(c.ca, c.cert, c.key)
				if err != nil {
					t.Fatal(err)
				}
				defer cl.http.CloseIdleConnections()
				resp, err := cl.Do(context.Background(), Request{Method: "GET", Target: c.url + "/x"})
				if c.err != "" {
					if err == nil || !strings.Contains(err.Error(), c.err) {
						t.Fatalf("got %v, want an error with %q", err, c.err)
					}
					return
				}
				if err != nil || string(resp.Body) != "HTTP/2.0 localhost" {
					t.Fatalf("got %v %v", resp, err)
				}
			})
		}
	}
}

func TestTLSFiles(t *testing.T) {
	ca := newCA(t, "core")
	cert, key := ca.issue(t, []string{"PCSCF"})
	smf, smfKey := ca.issue(t, []string{"SMF"})
	none, noneKey := ca.issue(t, nil)
	cf, kf := write(t, cert), write(t, key)
	damaged := []byte(strings.Replace(string(ca.pem), "MII", "!!!", 1))
	for _, c := range []struct{ name, ca, cert, key, err string }{
		{"all", write(t, ca.pem), cf, kf, ""},
		{"no CA file", "/nonexistent", "", "", "no such file"},
		{"empty CA file", write(t), "", "", "0 of 0"},
		{"damaged CA", write(t, ca.pem, damaged), "", "", "1 of 2"},
		{"key in the CA file", write(t, ca.pem, key), "", "", "want only certificates"},
		{"certificate alone", "", cf, "", "set together"},
		{"key alone", "", "", kf, "set together"},
		{"no certificate file", "", "/nonexistent", kf, "no such file"},
		{"other key", "", cf, write(t, smfKey), "does not match"},
		{"other NF type", "", write(t, smf), write(t, smfKey), "NF type SMF, want PCSCF"},
		{"no NF type", "", write(t, none), write(t, noneKey), "no NF type extension"},
	} {
		_, err := tlsClient(c.ca, c.cert, c.key)
		if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.err)
		}
	}
}

func TestKeyFileExposed(t *testing.T) {
	p := write(t, []byte("k"))
	for mode, want := range map[os.FileMode]bool{0o600: false, 0o640: true, 0o604: true} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, got := KeyFileExposed(p); got != want {
			t.Errorf("%v: got %v", mode, got)
		}
	}
}

// TS 33.501 §13.1.0 — the callback server: who calls is decided by the
// certificate, its CA first and then its NF type.
func TestServeTLS(t *testing.T) {
	ca, other := newCA(t, "core"), newCA(t, "other")
	files := func(ca testCA, types ...string) (string, string) {
		c, k := ca.issue(t, types)
		return write(t, c), write(t, k)
	}
	caFile := write(t, ca.pem)
	cf, kf := files(ca, "PCSCF")
	tc, err := ServerTLS(cf, kf, caFile, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.DiscardHandler)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	srv, err := Serve(addr, RequireNFType(h, quiet, "PCF", "SCP"), tc, time.Second, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	_, port, _ := net.SplitHostPort(addr)
	for _, c := range []struct {
		name   string
		ca     testCA
		typ    string // "" for no certificate, "-" for one without NF types
		scheme string
		status int // 0: no answer
	}{
		{"PCF", ca, "PCF", "https", 200},
		{"SCP", ca, "SCP", "https", 200},
		{"SMF", ca, "SMF", "https", 403},
		{"no NF type", ca, "-", "https", 403},
		{"no certificate", ca, "", "https", 0},
		{"PCF of another CA", other, "PCF", "https", 0},
		{"without TLS", ca, "", "http", 0},
	} {
		cfg := &tls.Config{RootCAs: tc.ClientCAs}
		if c.typ != "" {
			var types []string
			if c.typ != "-" {
				types = []string{c.typ}
			}
			ce, ke := c.ca.issue(t, types)
			pair, err := tls.X509KeyPair(ce, ke)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Certificates = []tls.Certificate{pair}
		}
		var p http.Protocols
		p.SetHTTP2(true)
		p.SetUnencryptedHTTP2(true)
		tr := &http.Transport{Protocols: &p, TLSClientConfig: cfg}
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(c.scheme + "://localhost:" + port + "/")
		status := 0
		if err == nil {
			status = resp.StatusCode
			if status == 200 && resp.Proto != "HTTP/2.0" {
				t.Errorf("%s: %s", c.name, resp.Proto)
			}
			_ = resp.Body.Close()
		}
		tr.CloseIdleConnections()
		if status != c.status {
			t.Errorf("%s: got %d %v, want %d", c.name, status, err, c.status)
		}
	}
	for name, e := range map[string]struct{ cert, key, ca, host, err string }{
		"no CA file":  {cf, kf, "", "localhost", "needs a certificate"},
		"other name":  {cf, kf, caFile, "pcscf.example.net", "not pcscf.example.net"},
		"address":     {cf, kf, caFile, "192.0.2.50", "192.0.2.50"},
		"missing key": {cf, "/nonexistent", caFile, "localhost", "no such file"},
	} {
		if _, err := ServerTLS(e.cert, e.key, e.ca, e.host); err == nil || !strings.Contains(err.Error(), e.err) {
			t.Errorf("%s: got %v, want %q", name, err, e.err)
		}
	}
	der, key := sign(t, &x509.Certificate{DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca.cert, ca.key)
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	co, ko := write(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), write(t, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
	if _, err := ServerTLS(co, ko, caFile, "localhost"); err == nil || !strings.Contains(err.Error(), "serverAuth") {
		t.Errorf("client only: got %v", err)
	}
}
