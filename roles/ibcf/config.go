package ibcf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/txn"
)

// RestartPaths are the settings put in use only at start (the rest apply when
// the file is saved or re-read): the addresses and name, DNS and rtpengine.
var RestartPaths = append(slices.DeleteFunc(slices.Clone(config.CommonRestart), func(p string) bool { return p == "diameter" }),
	"outside.listen", "ims.host", "ims.dns_server", "ims.dns_timeout", "rtpengine")

// Config is the IBCF configuration file. Every field is required.
type Config struct {
	Log             config.Log      `yaml:"log"`
	ShutdownTimeout config.Duration `yaml:"shutdown_timeout"`
	// SIP is the inside interface, toward our network; its limits apply to
	// the outside one too.
	SIP     config.SIP `yaml:"sip"`
	Outside struct {
		Listen string `yaml:"listen"`
	} `yaml:"outside"`
	Transactions config.Transactions `yaml:"transactions"`
	IMS          struct {
		Host       string          `yaml:"host"`
		Trusted    []string        `yaml:"trusted"`
		DNSServer  string          `yaml:"dns_server"`
		DNSTimeout config.Duration `yaml:"dns_timeout"`
	} `yaml:"ims"`
	Inbound struct {
		ICSCF         []string        `yaml:"icscf"`
		ECSCF         []string        `yaml:"ecscf"`
		TargetTimeout config.Duration `yaml:"target_timeout"`
	} `yaml:"inbound"`
	Peers     []PeerConfig `yaml:"peers"`
	RTPEngine struct {
		Enabled      *bool           `yaml:"enabled"`
		Servers      []string        `yaml:"servers"`
		Timeout      config.Duration `yaml:"timeout"`
		Retransmit   config.Duration `yaml:"retransmit"`
		PingInterval config.Duration `yaml:"ping_interval"`
		Codecs       []string        `yaml:"codecs"`
	} `yaml:"rtpengine"`
	API config.API `yaml:"api"`
}

// PeerConfig is one interconnected network.
type PeerConfig struct {
	Name      string   `yaml:"name"`
	Addresses []string `yaml:"addresses"`
	URI       string   `yaml:"uri"`
	Trusted   *bool    `yaml:"trusted"`
	Emergency *bool    `yaml:"emergency"`
	Register  *bool    `yaml:"register"`
	TelToSIP  *bool    `yaml:"tel_to_sip"`
	Refer     *bool    `yaml:"refer"`
	Subscribe *bool    `yaml:"subscribe"`
	Identity  *bool    `yaml:"accept_identity"`
	FromAsID  *bool    `yaml:"from_as_identity"`
	AddPlus   int      `yaml:"add_plus_digits"`
	Auth      *struct {
		User     string `yaml:"user"`
		Password string `yaml:"password"`
	} `yaml:"auth"`
	// Registration is required when register is true, and not allowed
	// otherwise.
	Registration *struct {
		Registrar     string          `yaml:"registrar"`
		AOR           string          `yaml:"aor"`
		Expires       config.Duration `yaml:"expires"`
		RefreshBefore config.Duration `yaml:"refresh_before"`
		Retry         config.Duration `yaml:"retry"`
		RetryMax      config.Duration `yaml:"retry_max"`
	} `yaml:"registration"`
	Remove []string `yaml:"remove_headers"`
	Codecs []string `yaml:"codecs"`
	SRTP   string   `yaml:"srtp"`
}

// ApplyConfig puts the settings of a re-read file in use.
func (x *IBCF) ApplyConfig(c *Config) error {
	set, err := c.Settings()
	if err != nil {
		return err
	}
	return x.Apply(set)
}

// Settings returns the IBCF settings, or an error for a bad value.
func (c *Config) Settings() (Settings, error) {
	s := Settings{Host: c.IMS.Host, TargetTimeout: time.Duration(c.Inbound.TargetTimeout),
		Timers: c.Transactions.Timers(), DNSTimeout: time.Duration(c.IMS.DNSTimeout),
		Media: c.RTPEngine.Enabled != nil && *c.RTPEngine.Enabled, Codecs: c.RTPEngine.Codecs}
	var err error
	if s.Inside, err = netip.ParseAddrPort(c.SIP.Listen); err != nil {
		return s, fmt.Errorf("sip.listen: %w", err)
	}
	if s.Outside, err = netip.ParseAddrPort(c.Outside.Listen); err != nil {
		return s, fmt.Errorf("outside.listen: %w", err)
	}
	for _, v := range c.IMS.Trusted {
		p, err := config.ParsePrefix(v)
		if err != nil {
			return s, fmt.Errorf("ims.trusted: %w", err)
		}
		s.Trusted = append(s.Trusted, p)
	}
	s.ICSCF, s.ECSCF = c.Inbound.ICSCF, c.Inbound.ECSCF
	for i, p := range c.Peers {
		peer := Peer{Name: p.Name, URI: p.URI, Remove: p.Remove, Codecs: p.Codecs, SRTP: SRTPMode(p.SRTP)}
		where := fmt.Sprintf("peers[%d] (%s)", i, p.Name)
		for _, v := range p.Addresses {
			a, err := config.ParsePrefix(v)
			if err != nil {
				return s, fmt.Errorf("%s.addresses: %w", where, err)
			}
			peer.Addresses = append(peer.Addresses, a)
		}
		for name, v := range map[string]*bool{"trusted": p.Trusted, "emergency": p.Emergency, "register": p.Register, "tel_to_sip": p.TelToSIP} {
			if v == nil {
				return s, fmt.Errorf("%s.%s must be true or false", where, name)
			}
		}
		peer.Trusted, peer.Emergency, peer.TelToSIP = *p.Trusted, *p.Emergency, *p.TelToSIP
		// Off unless set (operator decision 2026-12-13).
		peer.Refer = p.Refer != nil && *p.Refer
		peer.Subscribe = p.Subscribe != nil && *p.Subscribe
		peer.AcceptIdentity = p.Identity != nil && *p.Identity // off unless set (operator decision 2026-12-23)
		peer.FromAsIdentity = p.FromAsID != nil && *p.FromAsID // the same
		peer.AddPlus = p.AddPlus
		peer.Register = *p.Register
		if peer.Register != (p.Registration != nil) {
			return s, fmt.Errorf("%s: registration is required with register: true, and only then", where)
		}
		if r := p.Registration; r != nil {
			peer.Registration = &Registration{Registrar: r.Registrar, AOR: r.AOR, Expires: time.Duration(r.Expires),
				RefreshBefore: time.Duration(r.RefreshBefore), Retry: time.Duration(r.Retry), RetryMax: time.Duration(r.RetryMax)}
		}
		if p.Auth != nil {
			peer.Auth = &Credentials{User: p.Auth.User, Password: p.Auth.Password}
		}
		s.Peers = append(s.Peers, peer)
	}
	return s, s.Validate()
}

// RTPEngineConfig returns the rtpengine settings.
func (c *Config) RTPEngineConfig() (rtpengine.Config, error) {
	x := c.RTPEngine
	out := rtpengine.Config{Timeout: time.Duration(x.Timeout), Retransmit: time.Duration(x.Retransmit),
		PingInterval: time.Duration(x.PingInterval), Codecs: c.allCodecs()}
	for _, v := range x.Servers {
		a, err := netip.ParseAddrPort(v)
		if err != nil {
			return out, fmt.Errorf("rtpengine.servers: %w", err)
		}
		out.Servers = append(out.Servers, a)
	}
	return out, out.Validate()
}

// allCodecs are the codecs any offer may get: tested at each server.
func (c *Config) allCodecs() []string {
	var out []string
	add := func(list []string) {
		for _, n := range list {
			if !slices.ContainsFunc(out, func(v string) bool { return strings.EqualFold(v, n) }) {
				out = append(out, n)
			}
		}
	}
	add(c.RTPEngine.Codecs)
	for _, p := range c.Peers {
		add(p.Codecs)
	}
	return out
}

// Resolver returns the DNS client.
func (c *Config) Resolver() resolve.DNS {
	return resolve.NewClient(c.IMS.DNSServer, time.Duration(c.IMS.DNSTimeout))
}

// Validate reports every problem at once.
func (c *Config) Validate() error {
	errs := []error{c.Log.Validate(), c.SIP.Validate(), c.Transactions.Validate(), c.API.Validate()}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := c.Settings(); err != nil {
		errs = append(errs, err)
	}
	if _, err := netip.ParseAddrPort(c.IMS.DNSServer); err != nil {
		errs = append(errs, fmt.Errorf("ims.dns_server: %w", err))
	}
	if c.RTPEngine.Enabled == nil {
		errs = append(errs, errors.New("rtpengine.enabled must be true or false"))
	} else if *c.RTPEngine.Enabled {
		if _, err := c.RTPEngineConfig(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Settings are the IBCF's own settings.
type Settings struct {
	Inside  netip.AddrPort // our address toward our network
	Outside netip.AddrPort // our address toward the peers
	Host    string         // our name inside: a Route with it names us
	// Trusted lists who inside may send new requests to us: the BGCFs (and
	// any other exit toward a peer).
	Trusted []netip.Prefix
	// ICSCF and ECSCF are the entry pools, tried in order (TS 24.229
	// §5.10.3.2 step 4 and 2C; NOTE 4 of §5.10.3.1: "provisioned in the
	// IBCF").
	ICSCF, ECSCF []string
	// TargetTimeout: a pool entry that has sent no response at all by then
	// is given up and the next tried (local policy).
	TargetTimeout time.Duration
	Peers         []Peer
	Media         bool     // rtpengine is used
	Codecs        []string // codecs added to offers sent inside (annex T.2)
	Timers        txn.Timers
	DNSTimeout    time.Duration
}

// Peer is one interconnected network (TS 23.228 §4.14).
type Peer struct {
	Name      string
	Addresses []netip.Prefix // requests from these come from the peer
	URI       string         // where requests to the peer go
	// Trusted: inside our trust domain (TS 24.229 §4.4.1 NOTE 1: "dependent
	// on operator policy"). An untrusted peer gets the trust boundary
	// screening of screen.go.
	Trusted bool
	// Emergency: the peer may send emergency calls, which go to an E-CSCF
	// (§5.10.3.2 step 2C). Without it they are refused (operator decision
	// 2026-12-12: a carrier routes its own subscribers' emergency calls).
	Emergency bool
	// TelToSIP: a tel URI in the Request-URI is sent to the peer as a SIP
	// URI at the peer's host (RFC 3261 §19.1.6), for peers that take no
	// tel URIs.
	TelToSIP bool
	// Refer, Subscribe: REFER (RFC 3515) and SUBSCRIBE (RFC 6665) may cross
	// to and from the peer, outside a dialog or inside one; without them
	// they get 403 (§5.10.1, local policy; operator decision 2026-12-13:
	// off unless set). NOTIFY follows the subscription it belongs to.
	Refer, Subscribe bool
	// AcceptIdentity: P-Asserted-Identity from an untrusted peer is kept
	// (screenIn). Local policy: TS 24.229 §5.10.6.2 — "The IBCF may add, or
	// omit any P-Asserted-Identity header fields prior to forwarding SIP
	// messages according to local policy"; §4.4.1 — the trust domains of the
	// header fields "need not have the same boundaries". For a peer whose
	// identities the operator relies on (operator decision 2026-12-23).
	AcceptIdentity bool
	// FromAsIdentity: a new request from an untrusted peer that is left
	// without P-Asserted-Identity gets one made of From (fromAsIdentity).
	// The same local policy, for a peer that sends the caller only in From
	// (operator decision 2026-12-23).
	FromAsIdentity bool
	// AddPlus: from an untrusted peer, a Request-URI number (and with
	// FromAsIdentity a From number) of exactly this
	// many digits without "+" is taken as a global number (entryURI); 0
	// for none.
	AddPlus int
	// Register: we register with the peer (register.go). TS 24.229
	// §5.10.5 — "The IBCF ... does not initiate any registration of its
	// associated addresses. These are assumed to be known by peer-to-peer
	// arrangements within the IM CN subsystem." Read as covering peers
	// inside the IM CN subsystem only: registering with a SIP trunk
	// outside it is allowed, for untrusted peers only (operator decision
	// 2026-12-13).
	Register     bool
	Registration *Registration
	Auth         *Credentials // answers the peer's digest challenges
	Remove       []string     // header fields removed in both directions
	Codecs       []string     // codecs added to offers sent to the peer
	SRTP         SRTPMode     // encrypted media toward the peer (media.go)
}

// SRTPMode is how a peer's media is encrypted.
type SRTPMode string

// The SRTP modes; see media.go.
const (
	SRTPPass      SRTPMode = "pass"      // as each side offers; SRTP crosses unchanged
	SRTPTerminate SRTPMode = "terminate" // always SRTP toward the peer, plain RTP inside
	SRTPOpportune SRTPMode = "osrtp"     // SRTP toward the peer when it takes it (RFC 8643)
)

// Registration is how we register with a peer (RFC 3261 §10.2).
type Registration struct {
	// Registrar is the Request-URI of the REGISTER; "" for the host of the
	// AOR (§10.2.6).
	Registrar string
	AOR       string // our account at the peer: To and From
	// Expires is asked for; the binding is refreshed RefreshBefore its
	// expiry (§10.2.4); a failure is retried after Retry, doubling up to
	// RetryMax (§10.2.7).
	Expires, RefreshBefore, Retry, RetryMax time.Duration
}

// Credentials answer a peer's challenges (RFC 3261 §22.2).
type Credentials struct{ User, Password string }

// maxPool bounds a pool: each entry is tried in turn.
const maxPool = 10

// Validate reports every problem at once.
func (s Settings) Validate() error {
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New(text))
		}
	}
	bad(s.Host == "", "ims.host is required")
	bad(s.Inside == s.Outside, "outside.listen must differ from sip.listen (another address, or another port)")
	bad(len(s.Trusted) == 0, "ims.trusted must list the BGCFs that send to us")
	bad(len(s.ICSCF) == 0 || len(s.ICSCF) > maxPool, fmt.Sprintf("inbound.icscf needs 1 to %d I-CSCFs", maxPool))
	bad(len(s.ECSCF) > maxPool, fmt.Sprintf("inbound.ecscf takes at most %d E-CSCFs", maxPool))
	for _, list := range [][]string{s.ICSCF, s.ECSCF} {
		for _, u := range list {
			bad(!looseSIP(u), fmt.Sprintf("inbound: %q must be a sip: URI with lr and no header fields", u))
		}
	}
	bad(s.TargetTimeout <= 0 || s.TargetTimeout >= 64*s.Timers.T1, "inbound.target_timeout must be positive and less than 64 times transactions.t1")
	names := map[string]bool{}
	for i, p := range s.Peers {
		where := fmt.Sprintf("peers[%d] (%s)", i, p.Name)
		bad(p.Name == "" || names[p.Name], where+": a name is required, one per peer")
		names[p.Name] = true
		bad(len(p.Addresses) == 0, where+": addresses must list where the peer sends from")
		u, err := sip.ParseURI(p.URI)
		bad(err != nil || !u.IsSIP() || u.Host == "" || u.Headers != "" || u.HasUser, where+": uri must be a sip: URI of a host, without user or header fields")
		bad(p.Emergency && len(s.ECSCF) == 0, where+": emergency needs inbound.ecscf")
		bad(p.Auth != nil && (p.Auth.User == "" || p.Auth.Password == ""), where+": auth needs user and password")
		for _, h := range p.Remove {
			bad(ownHeader(h), where+": remove_headers cannot name "+h+": it is built here")
		}
		bad(len(p.Codecs) > 0 && !s.Media, where+": codecs need rtpengine")
		// ITU-T E.164 §6 — at most 15 digits.
		bad(p.AddPlus < 0 || p.AddPlus > 15, where+": add_plus_digits must be 0 to 15")
		bad(p.AddPlus != 0 && p.Trusted, where+": add_plus_digits is for an untrusted peer")
		bad(p.AcceptIdentity && p.Trusted, where+": accept_identity is for an untrusted peer: a trusted one's identities are kept")
		bad(p.FromAsIdentity && p.Trusted, where+": from_as_identity is for an untrusted peer")
		bad(p.FromAsIdentity && p.Subscribe, where+": from_as_identity cannot go with subscribe: true, as accept_identity")
		// TS 24.229 §5.4.2.1.1 1) — the S-CSCF gives a user's registration
		// state to whom P-Asserted-Identity names as that user.
		bad(p.AcceptIdentity && p.Subscribe, where+": accept_identity cannot go with subscribe: true: the peer could read a user's registration state by claiming their number")
		bad(p.Register != (p.Registration != nil), where+": registration is required with register: true, and only then")
		if r := p.Registration; r != nil {
			bad(p.Trusted, where+": register is for a peer outside the IM CN subsystem: not with trusted: true (TS 24.229 §5.10.5)")
			a, err := sip.ParseURI(r.AOR)
			bad(err != nil || !a.IsSIP() || !a.HasUser || a.Host == "" || a.Headers != "", where+": registration.aor must be a sip: URI with a user part")
			if r.Registrar != "" {
				g, err := sip.ParseURI(r.Registrar)
				bad(err != nil || !g.IsSIP() || g.HasUser || g.Host == "" || g.Headers != "", where+": registration.registrar must be a sip: URI of a host, without user")
			}
			bad(r.Expires < time.Second, where+": registration.expires must be at least 1s")
			bad(r.RefreshBefore <= 0 || r.RefreshBefore >= r.Expires, where+": registration.refresh_before must be positive and less than expires")
			bad(r.Retry <= 0 || r.RetryMax < r.Retry, where+": registration.retry must be positive and retry_max at least retry")
		}
		switch p.SRTP {
		case SRTPPass:
		case SRTPTerminate, SRTPOpportune:
			bad(!s.Media, where+": srtp "+string(p.SRTP)+" needs rtpengine")
		default:
			bad(true, where+": srtp must be pass, terminate or osrtp")
		}
	}
	bad(len(s.Codecs) > 0 && !s.Media, "rtpengine.codecs need rtpengine")
	if err := s.Timers.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("transactions: %w", err))
	}
	bad(s.DNSTimeout <= 0, "ims.dns_timeout must be positive")
	return errors.Join(errs...)
}

// looseSIP checks a SIP URI used as a Route entry (RFC 3261 §16.12).
func looseSIP(v string) bool {
	u, err := sip.ParseURI(v)
	_, lr := u.Params.Get("lr")
	return err == nil && u.IsSIP() && u.Host != "" && lr && u.Headers == ""
}
