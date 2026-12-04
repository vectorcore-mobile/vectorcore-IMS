// Command pcscf runs the P-CSCF.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vectorcore-ims/api"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/internal/xfrm"
	"vectorcore-ims/roles/pcscf"
	"vectorcore-ims/web"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

func main() {
	path := flag.String("c", "", "configuration file")
	openapi := flag.Bool("openapi", false, "print the API description and exit")
	flag.Parse()
	var err error
	if *openapi {
		err = printOpenAPI()
	} else {
		err = run(*path)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pcscf:", err)
		os.Exit(1)
	}
}

type kernel struct{}

func (kernel) Add(l []xfrm.TransportSA) error    { return xfrm.AddTransport(l) }
func (kernel) Remove(l []xfrm.TransportSA) error { return xfrm.RemoveTransport(l) }

func printOpenAPI() error {
	// A fixed version keeps the generated web types the same in every build.
	_, a := mgmt.New(mgmt.Options{Title: "VectorCore P-CSCF", Version: "v1", Register: api.PCSCF{}.Register})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(a.OpenAPI())
}

func run(path string) error {
	var cfg pcscf.Config
	if err := config.Load(path, &cfg); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.Level()}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sipServer, err := transport.Listen(cfg.SIPAddr(), cfg.SIPLimits(), log)
	if err != nil {
		return err
	}
	// Closing covers every failure until the normal shutdown takes over.
	closeSIP := func() {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		_ = sipServer.Close(c)
	}
	set, err := cfg.Settings()
	if err != nil {
		closeSIP()
		return err
	}
	core, err := pcscf.New(set, cfg.Resolver(), log)
	if err != nil {
		closeSIP()
		return err
	}
	diaCtx, diaStop := context.WithCancel(context.Background())
	defer diaStop()
	var rxClient *rx.Client
	var pool *diameter.Pool
	diaDone := make(chan struct{})
	if cfg.RxEnabled() {
		if rxClient, pool, err = cfg.NewDiameter(log); err == nil {
			err = core.UseRx(rxClient)
		}
		if err != nil {
			closeSIP()
			return err
		}
	}
	var relay *rtpengine.Client
	if cfg.RTPEngineEnabled() {
		rc, err := cfg.RTPEngineConfig()
		var udp *rtpengine.UDP
		if err == nil {
			udp, err = rtpengine.NewUDP(rc.Servers, rc.Retransmit)
		}
		if err == nil {
			defer udp.Close()
			relay, err = rtpengine.New(rc, udp, log)
		}
		if err == nil {
			err = core.UseRTPEngine(relay)
		}
		if err != nil {
			closeSIP()
			return err
		}
		relay.Start(ctx)
	}
	var viaPorts map[uint16]uint16
	if cfg.IPsecEnabled() {
		is := cfg.IPsecSettings()
		viaPorts = is.ViaPorts()
		ports := append([]uint16{is.ServerPort}, is.ClientPorts...)
		if err = sipServer.Extra([]uint16{is.ServerPort}, is.ClientPorts); err == nil {
			if err = xfrm.FlushTransport(cfg.SIPAddr().Addr().AsSlice(), ports); err == nil {
				err = core.UseIPsec(is, kernel{})
			}
		}
		if err != nil {
			closeSIP()
			return fmt.Errorf("ipsec: %w", err)
		}
	}
	px, err := proxy.New(cfg.ProxyConfig(), core, log)
	if err != nil {
		closeSIP()
		return err
	}
	wire := &pcscf.SIPLog{Log: log, Trace: *cfg.SIP.Trace, Out: sipServer}
	layer, err := txn.New(txn.Config{SentBy: sipServer.Addr(), MaxTransactions: cfg.Transactions.Max,
		ServerTimers: core.ServerTimers, ViaPorts: viaPorts, ResponseDest: core.ResponseDest}, wire, core, log)
	if err != nil {
		closeSIP()
		return err
	}
	px.Attach(layer, wire)
	core.Attach(layer, px, wire)
	wire.Next = core
	if pool != nil {
		go func() { pool.Start(diaCtx); close(diaDone) }()
	}
	sipServer.Start(wire)
	stopAll := func(s *mgmt.Server) {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		if s != nil {
			_ = s.Stop(c)
		}
		_ = sipServer.Close(c)
		core.Close()
		if relay != nil {
			relay.Wait(c)
		}
		if pool != nil {
			// The PCRF hears about every call that ends with us.
			rxClient.Wait(c)
			diaStop()
			select {
			case <-diaDone:
			case <-c.Done():
			}
		}
	}
	role := api.PCSCF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), SIP: sipServer, Core: core, Rx: rxClient, Relay: relay, Diameter: pool}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore P-CSCF", Version: version, UI: web.Files(),
		Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.APILimits(), log)
	if err != nil {
		stopAll(nil)
		return err
	}
	log.Info("pcscf started", "version", version, "ipsec", cfg.IPsecEnabled(), "sip", sipServer.Addr(), "api", srv.Addr())
	<-ctx.Done()
	log.Info("pcscf stopping")
	stopAll(srv)
	return nil
}
