package run

import (
	"context"
	"log"
	"os/signal"
	"syscall"

	"paqet/cmd/diag"
	"paqet/internal/client"
	"paqet/internal/conf"
	"paqet/internal/control"
	"paqet/internal/forward"
	"paqet/internal/metrics"
	"paqet/internal/socks"
)

func startClient(cfg *conf.Conf) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cl, err := client.New(cfg)
	if err != nil {
		log.Fatalf("failed to initialize client: %v", err)
	}
	if cfg.Health.Listen != "" {
		if err := metrics.ServeHealth(context.Background(), cfg.Health.Listen, cl.Ready); err != nil {
			log.Fatalf("failed to start health endpoint: %v", err)
		}
	}
	// Before Start, whose first connection may take long: that is when a user
	// asks for the status.
	if cfg.Control.Socket != "" {
		if err := control.Start(ctx, cl, cfg.Control, stop); err != nil {
			log.Fatalf("control socket: %v", err)
		}
	}
	if err := diag.PacketLibrary(); err != nil {
		log.Fatalf("cannot start: %v", err)
	}
	if err := cl.Start(ctx); err != nil {
		if ctx.Err() != nil {
			log.Printf("client stopped before it was connected")
			return
		}
		log.Fatalf("client encountered an error: %v", err)
	}

	for _, ss := range cfg.SOCKS5 {
		s, err := socks.New(cl)
		if err != nil {
			log.Fatalf("failed to initialize SOCKS5: %v", err)
		}
		if err := s.Start(ctx, ss); err != nil {
			log.Fatalf("SOCKS5 encountered an error: %v", err)
		}
	}

	for _, ff := range cfg.Forward {
		f, err := forward.New(cl, ff.Listen.String(), ff.Target)
		if err != nil {
			log.Fatalf("failed to initialize Forward: %v", err)
		}
		if err := f.Start(ctx, ff.Protocol); err != nil {
			log.Fatalf("forward encountered an error: %v", err)
		}
	}

	<-ctx.Done()
	log.Printf("shutdown signal received, closing sessions...")
	_ = cl.Close()
	log.Printf("client stopped")
}
