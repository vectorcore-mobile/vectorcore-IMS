// Command ibcf runs the IBCF.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"vectorcore-ims/api"
	"vectorcore-ims/internal/b2bua"
	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/logs"
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/siplog"
	"vectorcore-ims/internal/transport"
	"vectorcore-ims/internal/txn"
	"vectorcore-ims/roles/ibcf"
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
		fmt.Printf("ibcf %s (built %s)\n", version, buildDate)
		return
	}
	var err error
	if *openapi {
		err = printOpenAPI()
	} else {
		err = run(*path, *debug)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ibcf:", err)
		os.Exit(1)
	}
}

func printOpenAPI() error {
	_, a := mgmt.New(mgmt.Options{Title: "VectorCore IBCF", Version: "v1", Register: api.IBCF{}.Register})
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
		fmt.Println("Starting VectorCore IBCF")
	}
	settings := config.NewManager(config.ManagerOptions{Path: path, New: func() config.File { return &ibcf.Config{} },
		Locked: []string{"api"}, Restart: ibcf.RestartPaths})
	file, err := settings.Load()
	if err != nil {
		return err
	}
	cfg := *file.(*ibcf.Config)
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
	var relay *rtpengine.Client
	if set.Media {
		rc, err := cfg.RTPEngineConfig()
		var udp *rtpengine.UDP
		if err == nil {
			udp, err = rtpengine.NewUDP(rc.Servers, rc.Retransmit)
		}
		if err == nil {
			defer udp.Close()
			relay, err = rtpengine.New(rc, udp, log)
		}
		if err != nil {
			return err
		}
		relay.Start(ctx)
	}
	core, err := ibcf.New(set, cfg.Resolver(), relay, log)
	if err != nil {
		return err
	}
	engine := b2bua.New(b2bua.Config{Resolve: core.Resolve}, core, log)
	// Two interfaces, each with its socket, its transaction layer and our
	// Contact there (TS 23.228 §4.14: the IBCF between our network and others).
	timers := cfg.Transactions.Timers()
	var servers []*transport.Server
	closeSIP := func() {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		for _, s := range servers {
			_ = s.Close(c)
		}
	}
	var wires []*siplog.SIPLog
	side := func(name string, addr netip.AddrPort) (*b2bua.Side, error) {
		srv, err := transport.Listen(addr, cfg.SIP.Limits(), log.With("side", name))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		servers = append(servers, srv)
		wire := &siplog.SIPLog{Log: log.With("side", name), Out: srv}
		wire.Trace.Store(*cfg.SIP.Trace)
		wires = append(wires, wire)
		s := &b2bua.Side{Name: name, Wire: wire, Contact: contact(srv.Addr()), Timers: timers}
		layer, err := txn.New(txn.Config{SentBy: srv.Addr(), MaxTransactions: cfg.Transactions.Max,
			ServerTimers: func(transport.Source) txn.Timers { return timers }}, wire, engine.Core(s), log.With("side", name))
		if err != nil {
			return nil, err
		}
		s.Layer = layer
		wire.Next = layer
		return s, nil
	}
	inside, err := side("inside", set.Inside)
	var outside *b2bua.Side
	if err == nil {
		outside, err = side("outside", set.Outside)
	}
	if err != nil {
		closeSIP()
		return err
	}
	core.Attach(engine, inside, outside)
	for i, srv := range servers {
		srv.Start(wires[i])
	}
	settings.OnApply(func(f config.File) error {
		c := f.(*ibcf.Config)
		if err := core.ApplyConfig(c); err != nil {
			return err
		}
		level.Set(c.Log.LevelValue())
		for _, w := range wires {
			w.Trace.Store(*c.SIP.Trace)
		}
		return nil
	})
	settings.ReloadOnHUP(ctx)

	stopAll := func(s *mgmt.Server) {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		if s != nil {
			_ = s.Stop(c)
		}
		// Bindings with peers are removed while the sockets are open.
		core.Close(c)
		closeSIP()
		// Every call runs its end path: its media is deleted at rtpengine.
		engine.Close()
		if relay != nil {
			relay.Wait(c)
		}
	}
	role := api.IBCF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), Inside: servers[0], Outside: servers[1],
		Core: core, Relay: relay, Logs: recent, Settings: settings}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore IBCF", Version: version, UI: web.Files(), Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.API.Limits(), log)
	if err != nil {
		stopAll(nil)
		return err
	}
	log.Info("ibcf started", "version", version, "inside", servers[0].Addr(), "outside", servers[1].Addr(), "api", srv.Addr())
	<-ctx.Done()
	log.Info("ibcf stopping")
	stopAll(srv)
	return nil
}

// contact is our SIP URI on one interface (RFC 3261 §8.1.1.8).
func contact(a netip.AddrPort) string {
	host := a.Addr().String()
	if a.Addr().Is6() {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("sip:%s:%d", host, a.Port())
}
