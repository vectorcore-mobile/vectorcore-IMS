// Command ecscf runs the E-CSCF.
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
	"vectorcore-ims/roles/ecscf"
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
		fmt.Printf("ecscf %s (built %s)\n", version, buildDate)
		return
	}
	var err error
	if *openapi {
		err = printOpenAPI()
	} else {
		err = run(*path, *debug)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ecscf:", err)
		os.Exit(1)
	}
}

func printOpenAPI() error {
	_, a := mgmt.New(mgmt.Options{Title: "VectorCore E-CSCF", Version: "v1", Register: api.ECSCF{}.Register})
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
		fmt.Println("Starting VectorCore E-CSCF")
	}
	var cfg ecscf.Config
	if err := config.Load(path, &cfg); err != nil {
		return err
	}
	level := cfg.Log.LevelValue()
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	set, err := cfg.Settings()
	if err != nil {
		return err
	}
	core, err := ecscf.New(set, cfg.Resolver(), log)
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
	wire := &siplog.SIPLog{Log: log, Trace: *cfg.SIP.Trace, Out: sipServer}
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
	core.Attach(layer)
	wire.Next = layer
	sipServer.Start(wire)
	core.Start(ctx)

	data, err := core.ServeData(cfg.API.Limits())
	stopAll := func(s *mgmt.Server) {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		if s != nil {
			_ = s.Stop(c)
		}
		if data != nil {
			_ = data.Shutdown(c)
		}
		_ = sipServer.Close(c)
	}
	if err != nil {
		stopAll(nil)
		return err
	}
	role := api.ECSCF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), SIP: sipServer, Core: core, Logs: recent}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore E-CSCF", Version: version, UI: web.Files(), Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.API.Limits(), log)
	if err != nil {
		stopAll(nil)
		return err
	}
	log.Info("ecscf started", "version", version, "sip", sipServer.Addr(), "api", srv.Addr())
	<-ctx.Done()
	log.Info("ecscf stopping")
	stopAll(srv)
	return nil
}
