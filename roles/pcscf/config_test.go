package pcscf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vectorcore-ims/internal/config"
)

func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/pcscf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	load := func(s string) error {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return config.Load(p, &Config{})
	}
	s := string(b)
	if err := load(s); err != nil {
		t.Fatalf("example config: %v", err)
	}
	off, _, _ := strings.Cut(s, "diameter:")
	off = strings.ReplaceAll(off, "enabled: true", "enabled: false") + s[strings.Index(s, "\napi:"):]
	if err := load(off); err != nil {
		t.Errorf("without Rx and IPsec: %v", err)
	}
	for _, on := range []bool{true, false} {
		y := s
		if !on {
			y = strings.Replace(s, "  enabled: true\n  window: 2s ", "  enabled: false\n  window: 0s ", 1)
		}
		p := filepath.Join(t.TempDir(), "f.yaml")
		_ = os.WriteFile(p, []byte(y), 0o600)
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Fatalf("flood %v: %v", on, err)
		}
		if set, err := c.Settings(); err != nil || (set.Flood != nil) != on {
			t.Errorf("flood %v: %v %+v", on, err, set.Flood)
		}
	}
	for _, on := range []bool{true, false} {
		y := s
		if !on {
			y = strings.Replace(s, "  enabled: true\n  # longest session", "  enabled: false\n  # longest session", 1)
		}
		p := filepath.Join(t.TempDir(), "s.yaml")
		_ = os.WriteFile(p, []byte(y), 0o600)
		var c Config
		if err := config.Load(p, &c); err != nil {
			t.Fatalf("session timer %v: %v", on, err)
		}
		if set, err := c.Settings(); err != nil || (set.SessionInterval == 30*time.Minute) != on || !on && set.SessionInterval != 0 {
			t.Errorf("session timer %v: %v %v", on, err, set.SessionInterval)
		}
	}
	if err := load(strings.Replace(s, "127.0.0.1:8080", "0.0.0.0:8080", 1)); err != nil {
		t.Errorf("API on every address: %v", err)
	}
	for name, bad := range map[string]string{
		"empty":           "",
		"log level":       strings.Replace(s, "level: info ", "level: loud ", 1),
		"no log file":     strings.Replace(s, "  file: \"\"", "", 1),
		"no recent":       strings.Replace(s, "recent: 50", "recent: 0", 1),
		"keep UDP":        strings.Replace(s, "keepalive_udp: 29s", "keepalive_udp: 1500ms", 1),
		"keep TCP idle":   strings.Replace(s, "keepalive_tcp: 120s", "keepalive_tcp: 300s", 1),
		"recent big":      strings.Replace(s, "recent: 50", "recent: 1001", 1),
		"sos not URN":     strings.Replace(s, "urns: [urn:service:sos,", "urns: [urn:service:counselling,", 1),
		"number no URN":   strings.Replace(s, `"112": urn:service:sos`, `"112": urn:service:sos.coastguard`, 1),
		"number letters":  strings.Replace(s, `"112": urn:service:sos`, `"1x2": urn:service:sos`, 1),
		"ecscf no lr":     strings.Replace(s, `"sip:192.0.2.70:5060;lr"`, `"sip:192.0.2.70:5060"`, 1),
		"ecscf not core":  strings.Replace(s, `"192.0.2.52", "192.0.2.70"]`, `"192.0.2.52"]`, 1),
		"no ecscf":        strings.Replace(s, `ecscf: ["sip:192.0.2.70:5060;lr"]`, `ecscf: []`, 1),
		"bad esnet":       strings.Replace(s, `resource_priority: ""`, `resource_priority: "esnet.9"`, 1),
		"no esnet":        strings.Replace(s, `resource_priority: ""`, ``, 1),
		"bad sos rx":      strings.Replace(s, "rx_no_answer: continue", "rx_no_answer: maybe", 1),
		"bad action":      strings.Replace(s, `action: ""`, `action: "initial-registration"`, 1),
		"no reason":       strings.Replace(s, `reason: "Emergency calls are not available here"`, `reason: ""`, 1),
		"no sos enabled":  strings.Replace(s, "emergency calls (TS 24.229 5.2.10)\n  enabled: true", "x", 1),
		"no sos guests":   strings.Replace(s, "  unregistered: false", "", 1),
		"unknown field":   s + "\nextra: 1\n",
		"session short":   strings.Replace(s, "interval: 1800s", "interval: 60s", 1),
		"session ms":      strings.Replace(s, "interval: 1800s", "interval: 1800500ms", 1),
		"session none":    strings.Replace(s, "interval: 1800s", "interval: 0s", 1),
		"session enabled": strings.Replace(s, "  enabled: true\n  # longest session", "  # longest session", 1),
		"bad API":         strings.Replace(s, "127.0.0.1:8080", "nowhere", 1),
		"bad duration":    strings.Replace(s, "shutdown_timeout: 5s", "shutdown_timeout: 5", 1),
		"no rx":           strings.Replace(s, "bearer\n  enabled: true", "bearer", 1),
		"no ipsec":        strings.Replace(s, "# needs root or CAP_NET_ADMIN\n  enabled: true", "", 1),
		"MD5":             strings.Replace(s, `suites: ["null/aes-gcm"`, `suites: ["hmac-md5-96/null"`, 1),
		"two ports":       strings.Replace(s, "[5100, 5101, 5102, 5103]", "[5100, 5101]", 1),
		"same port":       strings.Replace(s, "server_port: 6100", "server_port: 5101", 1),
		"main port":       strings.Replace(s, "server_port: 6100", "server_port: 5060", 1),
		"low SPI":         strings.Replace(s, "spi_min: 1000000000", "spi_min: 999999999", 1),
		"short D":         strings.Replace(s, "timer_d: 129s", "timer_d: 1s", 1),
		"no policy":       strings.Replace(s, "policy: backup", "policy: x", 1),
		"long wait":       strings.Replace(s, "answer_timeout: 3s", "answer_timeout: 32s", 1),
		"no relay":        strings.Replace(s, "through rtpengine\n  enabled: true", "through rtpengine", 1),
		"no server":       strings.Replace(s, `servers: ["192.0.2.60:2223"]`, "servers: []", 1),
		"no port":         strings.Replace(s, `"192.0.2.60:2223"`, `"192.0.2.60"`, 1),
		"same server":     strings.Replace(s, `"192.0.2.60:2223"`, `"192.0.2.60:2223", "192.0.2.60:2223"`, 1),
		"no repeat":       strings.Replace(s, "retransmit: 250ms", "retransmit: 1s", 1),
		"no ping":         strings.Replace(s, "ping_interval: 10s", "ping_interval: 0s", 1),
		"relay policy":    strings.Replace(s, "ping_interval: 10s       # look this often whether a server works\n  no_answer: reject", "ping_interval: 10s\n  no_answer: maybe", 1),
		"codec name":      strings.Replace(s, "[AMR-WB, AMR,", "[AMR/WB, AMR,", 1),
		"codec twice":     strings.Replace(s, "[AMR-WB, AMR,", "[amr, AMR,", 1),
		"no codecs":       strings.Replace(s, "[AMR-WB, AMR, EVS, PCMA, PCMU, G722, opus, G729]", "[]", 1),
		"both too long":   strings.Replace(s, "timeout: 1s ", "timeout: 29s ", 1),
		"no transport":    strings.Replace(s, "transport: tcp", "transport: udp", 1),
		"no answer":       strings.Replace(s, "no_answer: reject", "no_answer: maybe", 1),
		"no watch":        strings.Replace(s, "  registration: true", "", 1),
		"no retry time":   strings.Replace(s, "  retry_for: 10m", "", 1),
		"no retry gap":    strings.Replace(s, "retry_interval: 30s", "retry_interval: 0s", 1),
		"no restoration":  strings.Replace(s, "  restoration: false", "", 1),
		"no apn":          strings.Replace(strings.Replace(s, "restoration: false", "restoration: true", 1), "  apn: ims ", "  apn: \"\" ", 1),
		"no guest limit":  strings.Replace(strings.Replace(s, "unregistered: false", "unregistered: true", 1), "  guest_call_limit: 2h", "", 1),
		"no wait":         strings.Replace(s, "  release_wait: 5s", "", 1),
		"no flood switch": strings.Replace(s, "  enabled: true\n  window: 2s", "  window: 2s", 1),
		"no flood limit":  strings.Replace(s, "  limit: 16 ", "  limit: 0 ", 1),
		"no flood window": strings.Replace(s, "  window: 2s ", "  window: 0s ", 1),
		"no ban":          strings.Replace(s, "  ban: 5m ", "  ban: 0s ", 1),
	} {
		if load(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ims.scscf_* may be left out; the wait must end before the transaction does.
func TestSCSCFRestorationConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/pcscf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	load := func(change func(line string) string) (Settings, error) {
		var out []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "  scscf_") {
				l = change(l)
			}
			out = append(out, l)
		}
		p := filepath.Join(t.TempDir(), "c.yaml")
		_ = os.WriteFile(p, []byte(strings.Join(out, "\n")), 0o600)
		var c Config
		if err := config.Load(p, &c); err != nil {
			return Settings{}, err
		}
		return c.Settings()
	}
	want := SCSCFRestoration{Enabled: true, Wait: 4 * time.Second, Reason: "Please register again"}
	for name, change := range map[string]func(string) string{
		"example": func(l string) string { return l }, "left out": func(string) string { return "" }} {
		if s, err := load(change); err != nil || s.SCSCFRestoration != want {
			t.Errorf("%s: %v %+v", name, err, s.SCSCFRestoration)
		}
	}
	if s, err := load(func(l string) string { return strings.Replace(l, "restoration: true", "restoration: false", 1) }); err != nil || s.SCSCFRestoration.Enabled {
		t.Errorf("off: %v", err)
	}
	for _, v := range []string{"32s", "-1s"} {
		if _, err := load(func(l string) string { return strings.Replace(l, "timeout: 4s", "timeout: "+v, 1) }); err == nil {
			t.Errorf("scscf_timeout %s accepted", v)
		}
	}
}

// n5.tls_* may be left out; a bad one is found when the file is read.
func TestN5TLSConfig(t *testing.T) {
	b, err := os.ReadFile("../../config/pcscf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, n5, _ := strings.Cut(string(b), "\nn5:")
	n5, _, _ = strings.Cut(n5, "\nnat:")
	load := func(edit func(string) string) error {
		y := strings.Replace(string(b), n5, edit(strings.Replace(n5, "enabled: false", "enabled: true", 1)), 1)
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		return config.Load(p, &Config{})
	}
	set := func(name string) func(string) string {
		return func(s string) string { return strings.Replace(s, name+`: ""`, name+`: /nonexistent`, 1) }
	}
	for name, c := range map[string]struct {
		edit func(string) string
		err  string
	}{
		"empty": {func(s string) string { return s }, ""},
		"left out": {func(s string) string {
			for _, k := range []string{"tls_ca_file", "tls_cert_file", "tls_key_file"} {
				s = strings.Replace(s, k+`: ""`, "", 1)
			}
			return s
		}, ""},
		"no CA file": {set("tls_ca_file"), "CA file"},
		"https callbacks without files": {func(s string) string {
			return strings.Replace(s, `notify_uri: "http:`, `notify_uri: "https:`, 1)
		}, "needs n5.tls_ca_file"},
		"callbacks without a scheme": {func(s string) string {
			return strings.Replace(s, `notify_uri: "http://`, `notify_uri: "`, 1)
		}, "http:// or https://"},
		"certificate alone": {set("tls_cert_file"), "n5.tls_cert_file and n5.tls_key_file"},
		"key alone":         {set("tls_key_file"), "n5.tls_cert_file and n5.tls_key_file"},
	} {
		err := load(c.edit)
		if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: got %v, want %q", name, err, c.err)
		}
	}
	for _, k := range []string{"n5.tls_ca_file", "n5.tls_cert_file", "n5.tls_key_file"} {
		if !slices.Contains(RestartPaths, k) {
			t.Errorf("%s: not in RestartPaths", k)
		}
	}
}
