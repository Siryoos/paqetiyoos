package run

import (
	"context"
	"log"
	"os/signal"
	"syscall"
	"time"

	"paqet/cmd/version"
	"paqet/internal/conf"
	"paqet/internal/metrics"
	"paqet/internal/server"
)

// drainTimeout is how long open streams may continue after SIGTERM.
const drainTimeout = 10 * time.Second

func startServer(cfg *conf.Conf) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(cfg)
	if err != nil {
		log.Fatalf("failed to initialize server: %v", err)
	}
	srv.Version = version.Version
	if cfg.Health.Listen != "" {
		if err := metrics.ServeHealth(context.Background(), cfg.Health.Listen, srv.Ready); err != nil {
			log.Fatalf("failed to start health endpoint: %v", err)
		}
	}
	if err := srv.Start(ctx); err != nil {
		log.Fatalf("server encountered an error: %v", err)
	}

	<-ctx.Done()
	log.Printf("shutdown signal received, draining...")
	stop() // a second signal terminates immediately
	shutdownCtx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown incomplete: %v", err)
	}
	log.Printf("server stopped")
}
