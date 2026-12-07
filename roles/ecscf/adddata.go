package ecscf

import (
	"bytes"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/sip"
)

// Additional data (RFC 7852): the E-CSCF, as the telecom provider in the
// path of the call, adds its own Data Provider and Service Information
// blocks (§6.1: "Each service provider in the path of an emergency call MUST
// insert its own"). 911 service providers ask for both (ref: Motorola VESTA
// Router i3 SIP OSP interface specification v3.0, "i3 SIP").
//
// They go by reference: RFC 7852 §6.1 — RFC 3261 forbids proxies to alter
// message bodies, so by value is for a B2BUA. The Call-Info URIs are HTTPS
// (§6.1: "an HTTPS URI MUST be included") and name one call's blocks with a
// random reference; they are served to addresses in ims.trusted only
// (§9: access to the data is to be limited).
//
// Not built: Device Information (§4.3) and Owner/Subscriber (§4.4): the
// E-CSCF has no data for them. OPEN: whether the subscriber block is wanted
// (VESTA: "may include ... if information is known").

// AdditionalData is the additional_data section.
type AdditionalData struct {
	Enabled  bool
	Listen   string // HTTPS address the blocks are served on
	URL      string // https://host[:port] that reaches Listen, from the PSAP side
	CertFile string
	KeyFile  string
	Keep     time.Duration // how long a call's blocks can be fetched
	// Data Provider block, RFC 7852 §4.1.
	ProviderName     string   // <DataProviderString>
	ProviderID       string   // <ProviderID>: urn:nena:companyid:... or our domain
	ProviderIDSeries string   // <ProviderIDSeries>: NENA, EENA or domain
	ContactURI       string   // <ContactURI>: 24/7 support for PSAPs, a tel URI
	Languages        []string // <Language>, preferred first
	// Service Information block, RFC 7852 §4.2.
	ServiceType        string // <ServiceType>, e.g. wireless
	ServiceMobility    string // <ServiceMobility>
	ServiceEnvironment string // <ServiceEnvironment>, "" for wireless
}

// RFC 7852 registries: §4.1.3 figure 1, §4.2.1 figure 4, §4.2.2 figure 5,
// §4.2.3 figure 6.
var (
	idSeries     = []string{"NENA", "EENA", "domain"}
	environments = []string{"Business", "Residence", "Unknown"}
	serviceTypes = []string{"wireless", "coin", "one-way", "temp", "MLTS-hosted", "MLTS-local", "sensor-unattended",
		"sensor-attended", "POTS", "OTT", "digital", "OPX", "relay"}
	mobilities = []string{"Mobile", "Fixed", "Nomadic", "Unknown"}
)

func (a AdditionalData) validate() error {
	if !a.Enabled {
		return nil
	}
	var errs []error
	bad := func(cond bool, text string) {
		if cond {
			errs = append(errs, errors.New("additional_data."+text))
		}
	}
	_, err := netip.ParseAddrPort(a.Listen)
	bad(err != nil, "listen must be an address and port")
	u, err := url.Parse(a.URL)
	bad(err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/"),
		"url must be https://host[:port] (RFC 7852 6.1: by reference needs HTTPS)")
	bad(a.CertFile == "" || a.KeyFile == "", "cert_file and key_file are required")
	bad(a.Keep <= 0, "keep must be positive")
	bad(a.ProviderName == "", "provider_name is required (RFC 7852 4.1.1)")
	bad(a.ProviderID == "", "provider_id is required (RFC 7852 4.1.2)")
	bad(!slices.Contains(idSeries, a.ProviderIDSeries), "provider_id_series must be NENA, EENA or domain (RFC 7852 4.1.3)")
	bad(a.ProviderIDSeries == "NENA" && !strings.HasPrefix(a.ProviderID, "urn:nena:companyid:"),
		"provider_id must be urn:nena:companyid:<id> with provider_id_series NENA (RFC 7852 4.1.2)")
	c, err := sip.ParseURI(a.ContactURI)
	bad(err != nil || (c.Scheme != "tel" && !c.IsSIP()), "contact_uri must be a tel or sip URI (RFC 7852 4.1.5)")
	bad(len(a.Languages) == 0, "languages needs at least one language tag (RFC 7852 4.1.6)")
	bad(!slices.Contains(serviceTypes, a.ServiceType), "service_type is not in the RFC 7852 4.2.2 registry")
	bad(!slices.Contains(mobilities, a.ServiceMobility), "service_mobility must be Mobile, Fixed, Nomadic or Unknown (RFC 7852 4.2.3)")
	// §4.2.1 — required unless the service type is wireless.
	bad(a.ServiceEnvironment == "" && a.ServiceType != "wireless", "service_environment is required unless service_type is wireless (RFC 7852 4.2.1)")
	bad(a.ServiceEnvironment != "" && !slices.Contains(environments, a.ServiceEnvironment), "service_environment must be Business, Residence or Unknown")
	return errors.Join(errs...)
}

// blocks are one call's additional data.
type blocks struct {
	provider, service []byte
	timer             *time.Timer
}

const (
	typeProvider = "application/EmergencyCallData.ProviderInfo+xml" // RFC 7852 §11.1.9
	typeService  = "application/EmergencyCallData.ServiceInfo+xml"
)

// addData adds our Call-Info entries to an emergency request and keeps the
// blocks they name for AdditionalData.Keep.
func (e *ECSCF) addData(m *sip.Message) {
	a := e.cfg().AdditionalData
	if !a.Enabled {
		return
	}
	id := newICID()
	// RFC 7852 §4 — <DataProviderReference> is a msg-id (RFC 5322) without
	// brackets, the same in all blocks added at once, unique each time.
	ref := id + "@" + e.cfg().Host
	b := &blocks{provider: providerXML(a, ref), service: serviceXML(a, ref)}
	e.mu.Lock()
	e.data[id] = b
	b.timer = time.AfterFunc(a.Keep, func() {
		e.mu.Lock()
		delete(e.data, id)
		e.mu.Unlock()
	})
	e.mu.Unlock()
	// RFC 7852 §6.1 — purpose is "EmergencyCallData." and the media subtype
	// root.
	base := a.URL + "/acd/" + id + "/"
	m.Add("Call-Info", "<"+base+"ProviderInfo>;purpose=EmergencyCallData.ProviderInfo")
	m.Add("Call-Info", "<"+base+"ServiceInfo>;purpose=EmergencyCallData.ServiceInfo")
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// providerXML is the Data Provider block, RFC 7852 §4.1 (example §4.1.10).
func providerXML(a AdditionalData, ref string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<ad:EmergencyCallData.ProviderInfo xmlns:ad="urn:ietf:params:xml:ns:EmergencyCallData:ProviderInfo">` + "\n")
	fmt.Fprintf(&b, "<ad:DataProviderReference>%s</ad:DataProviderReference>\n", esc(ref))
	fmt.Fprintf(&b, "<ad:DataProviderString>%s</ad:DataProviderString>\n", esc(a.ProviderName))
	fmt.Fprintf(&b, "<ad:ProviderID>%s</ad:ProviderID>\n", esc(a.ProviderID))
	fmt.Fprintf(&b, "<ad:ProviderIDSeries>%s</ad:ProviderIDSeries>\n", esc(a.ProviderIDSeries))
	// §4.1.4 figure 2 — a telecom service provider.
	b.WriteString("<ad:TypeOfProvider>Telecom Provider</ad:TypeOfProvider>\n")
	fmt.Fprintf(&b, "<ad:ContactURI>%s</ad:ContactURI>\n", esc(a.ContactURI))
	for _, l := range a.Languages {
		fmt.Fprintf(&b, "<ad:Language>%s</ad:Language>\n", esc(l))
	}
	b.WriteString("</ad:EmergencyCallData.ProviderInfo>\n")
	return []byte(b.String())
}

// serviceXML is the Service Information block, RFC 7852 §4.2 (example §4.2.4).
func serviceXML(a AdditionalData, ref string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<svc:EmergencyCallData.ServiceInfo xmlns:svc="urn:ietf:params:xml:ns:EmergencyCallData:ServiceInfo">` + "\n")
	fmt.Fprintf(&b, "<svc:DataProviderReference>%s</svc:DataProviderReference>\n", esc(ref))
	if a.ServiceEnvironment != "" {
		fmt.Fprintf(&b, "<svc:ServiceEnvironment>%s</svc:ServiceEnvironment>\n", esc(a.ServiceEnvironment))
	}
	fmt.Fprintf(&b, "<svc:ServiceType>%s</svc:ServiceType>\n", esc(a.ServiceType))
	fmt.Fprintf(&b, "<svc:ServiceMobility>%s</svc:ServiceMobility>\n", esc(a.ServiceMobility))
	b.WriteString("</svc:EmergencyCallData.ServiceInfo>\n")
	return []byte(b.String())
}

// DataHandler serves the blocks: GET /acd/<reference>/ProviderInfo or
// /ServiceInfo, to addresses in ims.trusted.
func (e *ECSCF) DataHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		a, err := netip.ParseAddr(host)
		if err != nil || !e.isTrusted(a) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/acd/"), "/")
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/acd/") || len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		e.mu.Lock()
		b := e.data[parts[0]]
		e.mu.Unlock()
		if b == nil {
			http.NotFound(w, r)
			return
		}
		switch parts[1] {
		case "ProviderInfo":
			w.Header().Set("Content-Type", typeProvider)
			_, _ = w.Write(b.provider)
		case "ServiceInfo":
			w.Header().Set("Content-Type", typeService)
			_, _ = w.Write(b.service)
		default:
			http.NotFound(w, r)
		}
	})
}

// ServeData serves the blocks over HTTPS on additional_data.listen, with the
// API's timeouts. It returns nil with additional data off. Stop it with
// Shutdown.
//
// RFC 7852 §6.1 — retrieval by reference uses TLS. RFC 9325 §3.1.1 (BCP
// 195) — TLS 1.2 or later.
func (e *ECSCF) ServeData(l mgmt.Limits) (*http.Server, error) {
	a := e.cfg().AdditionalData
	if !a.Enabled {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(a.CertFile, a.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("additional_data: %w", err)
	}
	ln, err := net.Listen("tcp", a.Listen)
	if err != nil {
		return nil, fmt.Errorf("additional_data.listen: %w", err)
	}
	srv := &http.Server{Handler: e.DataHandler(), ReadTimeout: l.ReadTimeout, IdleTimeout: l.IdleTimeout,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
			e.log.Error("additional data server stopped", "err", err)
		}
	}()
	e.log.Info("additional data served", "listen", ln.Addr().String(), "url", a.URL)
	return srv, nil
}
