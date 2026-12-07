// Command icscf runs the I-CSCF.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"vectorcore-ims/api"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/siplog"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/roles/icscf"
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
		fmt.Printf("icscf %s (built %s)\n", version, buildDate)
		return
	}
	var err error
	if *openapi {
		err = printOpenAPI()
	} else {
		err = run(*path, *debug)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "icscf:", err)
		os.Exit(1)
	}
}

func printOpenAPI() error {
	_, a := mgmt.New(mgmt.Options{Title: "VectorCore I-CSCF", Version: "v1", Register: api.ICSCF{}.Register})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(a.OpenAPI())
}

// openLog opens the log file for appending, and makes its directory if needed.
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
		fmt.Println("Starting VectorCore I-CSCF")
	}
	settings := config.NewManager(config.ManagerOptions{Path: path, New: func() config.File { return &icscf.Config{} },
		Locked: []string{"api"}, Restart: icscf.RestartPaths})
	file, err := settings.Load()
	if err != nil {
		return err
	}
	cfg := *file.(*icscf.Config)
	level := new(slog.LevelVar)
	level.Set(cfg.Log.LevelValue())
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

	set, err := cfg.Settings()
	if err != nil {
		return err
	}
	hss, pool, err := cfg.NewDiameter(log)
	if err != nil {
		return err
	}
	core, err := icscf.New(set, hss, cfg.Resolver(), log)
	if err != nil {
		return err
	}
	px, err := proxy.New(cfg.ProxyConfig(), core, log)
	if err != nil {
		return err
	}
	sipServer, err := transport.Listen(cfg.SIP.Addr(), cfg.SIP.Limits(), log)
	if err != nil {
		return err
	}
	wire := &siplog.SIPLog{Log: log, Out: sipServer}
	wire.Trace.Store(*cfg.SIP.Trace)
	timers := cfg.Transactions.Timers()
	layer, err := txn.New(txn.Config{SentBy: sipServer.Addr(), MaxTransactions: cfg.Transactions.Max,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, wire, px, log)
	if err != nil {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		_ = sipServer.Close(c)
		return err
	}
	px.Attach(layer, wire)
	wire.Next = layer

	diaCtx, diaStop := context.WithCancel(context.Background())
	defer diaStop()
	diaDone := make(chan struct{})
	go func() { pool.Start(diaCtx); close(diaDone) }()
	sipServer.Start(wire)
	settings.OnApply(func(f config.File) error {
		c := f.(*icscf.Config)
		if err := core.ApplyConfig(c); err != nil {
			return err
		}
		level.Set(c.Log.LevelValue())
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
		diaStop()
		select {
		case <-diaDone:
		case <-c.Done():
		}
	}
	role := api.ICSCF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), SIP: sipServer, Core: core,
		Cx: hss, Diameter: pool, Logs: recent, Settings: settings}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore I-CSCF", Version: version, UI: web.Files(), Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.API.Limits(), log)
	if err != nil {
		stopAll(nil)
		return err
	}
	log.Info("icscf started", "version", version, "sip", sipServer.Addr(), "api", srv.Addr())
	<-ctx.Done()
	log.Info("icscf stopping")
	stopAll(srv)
	return nil
}
