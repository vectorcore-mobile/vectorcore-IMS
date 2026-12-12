// Command lrf runs the LRF (location retrieval function). It has no API or
// web UI: logs only (operator decision 2026-12-12).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/proxy"
	"vectorcore-ims/internal/siplog"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/roles/lrf"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

func main() {
	path := flag.String("c", "", "configuration file")
	debug := flag.Bool("d", false, "log to the console as well")
	showVersion := flag.Bool("v", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("lrf %s (built %s)\n", version, buildDate)
		return
	}
	if err := run(*path, *debug); err != nil {
		fmt.Fprintln(os.Stderr, "lrf:", err)
		os.Exit(1)
	}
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
		fmt.Println("Starting VectorCore LRF")
	}
	settings := config.NewManager(config.ManagerOptions{Path: path, New: func() config.File { return &lrf.Config{} },
		Restart: lrf.RestartPaths})
	file, err := settings.Load()
	if err != nil {
		return err
	}
	cfg := *file.(*lrf.Config)
	level := new(slog.LevelVar)
	level.Set(cfg.Log.LevelValue())
	var handlers []slog.Handler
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
	if len(handlers) == 0 {
		// No API: without a log file or -d, warnings and errors still show.
		handlers = append(handlers, slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}
	log := slog.New(slog.NewMultiHandler(handlers...))
	settings.SetLog(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	set, err := cfg.Settings()
	if err != nil {
		return err
	}
	core, err := lrf.New(set, log)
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
	stopSIP := func() {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		_ = sipServer.Close(c)
	}
	wire := &siplog.SIPLog{Log: log, Out: sipServer}
	wire.Trace.Store(*cfg.SIP.Trace)
	timers := cfg.Transactions.Timers()
	layer, err := txn.New(txn.Config{SentBy: sipServer.Addr(), MaxTransactions: cfg.Transactions.Max,
		ServerTimers: func(transport.Source) txn.Timers { return timers }}, wire, px, log)
	if err != nil {
		stopSIP()
		return err
	}
	px.Attach(layer, wire)
	wire.Next = layer
	sipServer.Start(wire)
	settings.OnApply(func(f config.File) error {
		c := f.(*lrf.Config)
		if err := core.ApplyConfig(c); err != nil {
			return err
		}
		level.Set(c.Log.LevelValue())
		wire.Trace.Store(*c.SIP.Trace)
		return nil
	})
	settings.ReloadOnHUP(ctx)
	log.Info("lrf started", "version", version, "sip", sipServer.Addr())
	<-ctx.Done()
	log.Info("lrf stopping")
	stopSIP()
	return nil
}
