// Command pcscf runs the P-CSCF. Milestone 0: it receives and logs SIP and
// never sends any.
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
	"vectorcore-ims/internal/mgmt"
	"vectorcore-ims/internal/sip"
	"vectorcore-ims/internal/transport"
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

	// Only fields without subscriber identities are logged.
	sipServer, err := transport.Listen(cfg.SIPAddr(), cfg.SIPLimits(), func(src transport.Source, m *sip.Message) {
		log.Info("sip message", "network", src.Network, "remote", src.Remote, "method", m.Method,
			"status", m.StatusCode, "cseq", m.Get("CSeq"), "headers", len(m.Headers), "body_bytes", len(m.Body))
	}, log)
	if err != nil {
		return err
	}
	stopAll := func(s *mgmt.Server) {
		c, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.ShutdownTimeout))
		defer cancel()
		if s != nil {
			_ = s.Stop(c)
		}
		_ = sipServer.Close(c)
	}
	role := api.PCSCF{Version: version, BuildDate: buildDate, StartedAt: time.Now(), SIP: sipServer}
	h, _ := mgmt.New(mgmt.Options{Title: "VectorCore P-CSCF", Version: version, UI: web.Files(),
		Metrics: role.Metrics, Register: role.Register})
	srv, err := mgmt.Start(cfg.API.Listen, h, cfg.APILimits(), log)
	if err != nil {
		stopAll(nil)
		return err
	}
	log.Info("pcscf started", "version", version, "sip", sipServer.Addr(), "api", srv.Addr())
	<-ctx.Done()
	log.Info("pcscf stopping")
	stopAll(srv)
	return nil
}
