// Command pcscf runs the P-CSCF.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"vectorcore-ims/api"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/diameter"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/n5"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/rx"
	"vectorcore-ims/internal/sbi"
	"vectorcore-ims/internal/siplog"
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
	debug := flag.Bool("d", false, "log to the console as well")
	showVersion := flag.Bool("v", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("pcscf %s (built %s)\n", version, buildDate)
		return
	}
	var err error
	if *openapi {
		err = printOpenAPI()
	} else {
		err = run(*path, *debug)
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

// openLog opens the log file for appending, and makes its directory if needed.
// Appending lets logrotate's copytruncate rotate it.
func openLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("log.file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return nil, fmt.Errorf("log.file: %w", err)
	}
	return f, nil
}

func run(path string, debug bool) error {
	if !debug {
		fmt.Println("Starting VectorCore P-CSCF")
	}
	settings := config.NewManager(config.ManagerOptions{Path: path, New: func() config.File { return &pcscf.Config{} },
		Locked: []string{"api"}, Restart: pcscf.RestartPaths})
	file, err := settings.Load()
	if err != nil {
		return err
	}
	cfg := *file.(*pcscf.Config)
	level := new(slog.LevelVar)
	level.Set(cfg.Level())
	recent := logs.NewRing(cfg.Log.Recent)
	handlers := []slog.Handler{recent.Handler(level)}
	if debug {
		handlers = append(handlers, slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	}
	if *cfg.Log.File != "" {
		f, err := openLog(*cfg.Log.File)
		if err != nil {
			return err
		}
		defer f.Close()
		handlers = append(handlers, slog.NewJSONHandler(f, &slog.HandlerOptions{Level: level}))
	}
	log := slog.New(slog.NewMultiHandler(handlers...))
	settings.SetLog(log)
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
	var n5Client *n5.Client
	var n5Server *http.Server
	if cfg.N5Enabled() {
		if n5Client, err = cfg.NewN5(version, log); err == nil {
			err = core.UseN5(n5Client)
		}
		if err == nil {
			n5Server, err = sbi.Serve(cfg.N5.Listen, n5Client.Handler(), time.Duration(cfg.N5.AnswerTimeout), log)
		}
		if err != nil {
			closeSIP()
			return fmt.Errorf("n5: %w", err)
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
	wire := &siplog.SIPLog{Log: log, Out: sipServer}
	wire.Trace.Store(*cfg.SIP.Trace)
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
	settings.OnApply(func(f config.File) error {
		c := f.(*pcscf.Config)
		if err := core.ApplyConfig(c); err != nil {
			return err
		}
		level.Set(c.Level())
		wire.Trace.Store(*c.SIP.Trace)
		return nil
	})
	settings.ReloadOnHUP(ctx)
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
		if n5Client != nil {
			// The PCF hears about every call that ends with us.
			n5Client.Wait(c)
			_ = n5Server.Shutdown(c)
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
	role := api.PCSCF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), SIP: sipServer, Core: core, Rx: rxClient, N5: n5Client, N5PCF: cfg.N5.PCF, N5SCP: cfg.N5.SCP, Relay: relay, Diameter: pool, Logs: recent, Settings: settings}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore P-CSCF", Version: version, UI: web.Files(),
		Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.APILimits(), log)
	if err != nil {
		stopAll(nil)
		return err
	}
	log.Info("pcscf started", "version", version, "ipsec", cfg.IPsecEnabled(), "rx", cfg.RxEnabled(), "n5", cfg.N5Enabled(), "sip", sipServer.Addr(), "api", srv.Addr())
	<-ctx.Done()
	log.Info("pcscf stopping")
	stopAll(srv)
	return nil
}
