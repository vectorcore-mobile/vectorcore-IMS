package scscf

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"vectorcore-ims/internal/resolve"
	"vectorcore-ims/internal/sip"
)

// Routing configures what the S-CSCF does with the Request-URI of a request
// from a served user that no AS takes (TS 24.229 §5.4.3.2 steps 10 and 11).
type Routing struct {
	// ICSCF is where requests for our own domains go (TS 23.228 §5.6.2: the
	// originating S-CSCF sends to an I-CSCF of the destination network).
	ICSCF string
	// HomeDomains are the domains of our network.
	HomeDomains []string
	// DefaultRoute takes what translation does not place: "a BGCF or any
	// other appropriate entity" (step 10). "" refuses the request instead.
	DefaultRoute string
	// LocalAnalysis turns local numbers into E.164 numbers before translation;
	// nil follows the spec (see localRule).
	LocalAnalysis []localRule
	// Static rules, tried first; nil when switched off.
	Static []staticRule
	// ENUM translates what no static rule matched (RFC 6116); "" when off.
	ENUMSuffix string
}

// localRule is a quirk for labs, off by default (docs/quirks.md): TS 24.229
// §5.4.3.2 step 10 leaves a local number to "the appropriate AS" for "local
// number analysis and handling"; without one the S-CSCF forwards it to a
// BGCF or answers with an error. A rule turns a matching local number into
// prefix+number, which is then translated as an E.164 number.
type localRule struct {
	match  *regexp.Regexp
	prefix string
}

// staticRule is our "other available database" of step 10: a matching E.164
// number either gets a new Request-URI (uri, with {number} replaced) or is
// sent, Request-URI unchanged, to a next hop (route).
type staticRule struct {
	match      *regexp.Regexp
	uri, route string
}

// RoutingConfig is the YAML form of Routing.
type RoutingConfig struct {
	ICSCF        string   `yaml:"icscf"`
	HomeDomains  []string `yaml:"home_domains"`
	DefaultRoute string   `yaml:"default_route"`
	LocalNumber  struct {
		Enabled bool `yaml:"enabled"`
		Rules   []struct {
			Match  string `yaml:"match"`
			Prefix string `yaml:"prefix"`
		} `yaml:"rules"`
	} `yaml:"local_number_analysis"`
	Static struct {
		Enabled bool `yaml:"enabled"`
		Rules   []struct {
			Match string `yaml:"match"`
			URI   string `yaml:"uri"`
			Route string `yaml:"route"`
		} `yaml:"rules"`
	} `yaml:"static"`
	ENUM struct {
		Enabled bool   `yaml:"enabled"`
		Suffix  string `yaml:"suffix"`
	} `yaml:"enum"`
}

// enumDefault is the ENUM suffix when none is configured (RFC 6116 §2.4).
const enumDefault = "e164.arpa"

// Settings checks the routing configuration and compiles its rules.
func (c RoutingConfig) Settings() (Routing, error) {
	r := Routing{ICSCF: c.ICSCF, DefaultRoute: c.DefaultRoute}
	var errs []error
	if !sipURI(c.ICSCF) {
		errs = append(errs, errors.New("routing.icscf must be a SIP URI"))
	}
	for _, d := range c.HomeDomains {
		if d = strings.TrimSpace(d); d != "" {
			r.HomeDomains = append(r.HomeDomains, strings.ToLower(d))
		}
	}
	if len(r.HomeDomains) == 0 {
		errs = append(errs, errors.New("routing.home_domains must list our domains"))
	}
	if c.DefaultRoute != "" && !sipURI(c.DefaultRoute) {
		errs = append(errs, errors.New("routing.default_route must be a SIP URI or empty"))
	}
	if c.LocalNumber.Enabled {
		if len(c.LocalNumber.Rules) == 0 {
			errs = append(errs, errors.New("routing.local_number_analysis: enabled with no rules"))
		}
		for i, x := range c.LocalNumber.Rules {
			re, err := regexp.CompilePOSIX(x.Match)
			if err != nil || x.Match == "" {
				errs = append(errs, fmt.Errorf("routing.local_number_analysis.rules[%d].match: %v", i, err))
				continue
			}
			if !e164(x.Prefix + "1") {
				errs = append(errs, fmt.Errorf("routing.local_number_analysis.rules[%d].prefix must be \"+\" and digits", i))
				continue
			}
			r.LocalAnalysis = append(r.LocalAnalysis, localRule{re, x.Prefix})
		}
	}
	if c.Static.Enabled {
		if len(c.Static.Rules) == 0 {
			errs = append(errs, errors.New("routing.static: enabled with no rules"))
		}
		for i, x := range c.Static.Rules {
			re, err := regexp.CompilePOSIX(x.Match)
			switch {
			case err != nil || x.Match == "":
				errs = append(errs, fmt.Errorf("routing.static.rules[%d].match: %v", i, err))
			case (x.URI == "") == (x.Route == ""):
				errs = append(errs, fmt.Errorf("routing.static.rules[%d]: give uri or route, not both", i))
			case x.URI != "" && !sipURI(strings.ReplaceAll(x.URI, "{number}", "+1")):
				errs = append(errs, fmt.Errorf("routing.static.rules[%d].uri must be a SIP URI", i))
			case x.Route != "" && !sipURI(x.Route):
				errs = append(errs, fmt.Errorf("routing.static.rules[%d].route must be a SIP URI", i))
			default:
				r.Static = append(r.Static, staticRule{re, x.URI, x.Route})
			}
		}
	}
	if c.ENUM.Enabled {
		r.ENUMSuffix = strings.TrimSuffix(strings.TrimSpace(c.ENUM.Suffix), ".")
		if r.ENUMSuffix == "" {
			r.ENUMSuffix = enumDefault
		}
	}
	return r, errors.Join(errs...)
}

func sipURI(v string) bool {
	u, err := sip.ParseURI(v)
	return err == nil && u.IsSIP()
}

// e164 reports "+" and digits (RFC 3966 global-number-digits without separators).
func e164(n string) bool {
	return len(n) > 1 && n[0] == '+' && strings.Trim(n[1:], "0123456789") == ""
}

// home reports one of our domains.
func (r Routing) home(host string) bool {
	for _, d := range r.HomeDomains {
		if strings.EqualFold(host, d) {
			return true
		}
	}
	return false
}

// destination is where step 10 sends a request: uri is the Request-URI to
// use, next the hop to put in Route ("" routes on the Request-URI itself).
type destination struct {
	uri, next string
	how       string // for the log
}

// errNoRoute: translation found nothing and there is no default route.
var errNoRoute = errors.New("no route for the number")

// translate is TS 24.229 §5.4.3.2 step 10 (and the choice of hop of step 11).
func (s *SCSCF) translate(ctx context.Context, ruri string) (destination, error) {
	r := s.cfg().Routing
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return destination{}, err
	}
	number := ""
	switch {
	case u.Scheme == "tel":
		number = dialled(u.Opaque)
	case u.IsSIP() && userParam(u) == "phone" && r.home(u.Host):
		// Step 10 — a SIP URI with user=phone is translated "if configured per
		// local operator policy". Operator decision 2026-12-05: only for our
		// own domains; elsewhere it is routed as a SIP URI.
		number = dialled(u.User)
	case u.IsSIP() && userParam(u) == "dialstring" && r.home(u.Host):
		return s.fallback(ruri, "dialstring") // step 10, third case
	case u.IsSIP():
		return s.domain(ruri, u, "sip"), nil
	default:
		// OPEN: step 10 — pres:, im: (RFC 3861) and service URNs are not
		// routed yet; the proxy accepts only sip and tel.
		return destination{}, fmt.Errorf("scheme %s is not routed", u.Scheme)
	}
	how := "number"
	if !e164(number) {
		// A local number (RFC 3966 §5.1.5). Without the quirk: step 10, BGCF or error.
		global := ""
		for _, l := range r.LocalAnalysis {
			if l.match.MatchString(number) {
				global = l.prefix + number
				break
			}
		}
		if global == "" || !e164(global) {
			return s.fallback(ruri, "local number")
		}
		number, how = global, "local number analysis"
	}
	for _, st := range r.Static {
		if !st.match.MatchString(number) {
			continue
		}
		if st.route != "" {
			return destination{uri: ruri, next: st.route, how: how + ", static route"}, nil
		}
		nu, _ := sip.ParseURI(strings.ReplaceAll(st.uri, "{number}", number))
		return s.domain(nu.String(), nu, how+", static"), nil
	}
	if r.ENUMSuffix != "" {
		lctx, cancel := context.WithTimeout(ctx, s.cfg().DNSTimeout)
		defer cancel()
		found, err := resolve.ENUM(lctx, s.dns, number, r.ENUMSuffix)
		if err != nil {
			s.log.Warn("ENUM lookup failed", "number", number, "err", err)
		}
		if nu, perr := sip.ParseURI(found); found != "" && perr == nil {
			return s.domain(found, nu, how+", ENUM"), nil
		}
	}
	// "When forwarding the request to a BGCF or any other appropriate entity,
	// the S-CSCF shall leave the original Request-URI ... unmodified."
	return s.fallback(ruri, how+" not found")
}

// domain routes a SIP URI: our domain via the I-CSCF, any other by DNS
// (step 11; RFC 3263).
func (s *SCSCF) domain(ruri string, u sip.URI, how string) destination {
	if s.cfg().Routing.home(u.Host) {
		return destination{uri: ruri, next: s.cfg().Routing.ICSCF, how: how + ", home"}
	}
	return destination{uri: ruri, how: how + ", other domain"}
}

// fallback is the default route of step 10, or errNoRoute.
func (s *SCSCF) fallback(ruri, how string) (destination, error) {
	if s.cfg().Routing.DefaultRoute == "" {
		return destination{how: how}, errNoRoute
	}
	return destination{uri: ruri, next: s.cfg().Routing.DefaultRoute, how: how + ", default route"}, nil
}

// dialled is the number of a tel URI or user=phone user part: before any
// parameter, visual separators removed (RFC 3966 §3, §5.1.1).
func dialled(v string) string {
	n, _, _ := strings.Cut(v, ";")
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("-.()", r) {
			return -1
		}
		return r
	}, n)
}

// userParam is the "user" URI parameter, lower case.
func userParam(u sip.URI) string {
	v, _ := u.Params.Get("user")
	return strings.ToLower(v)
}
