package run

import (
	"context"
	"log"
	"os"

	"github.com/spf13/cobra"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/metrics"
)

var confPath, logPath string

func init() {
	Cmd.Flags().StringVarP(&confPath, "config", "c", "config.yaml", "Path to the configuration file")
	Cmd.Flags().StringVar(&logPath, "log-file", "", "Append the log to this file instead of the terminal")
}

var Cmd = &cobra.Command{
	Use:   "run",
	Short: "Runs the client or server based on the config file",
	Long:  `The 'run' command reads the specified YAML configuration file.`,
	Run: func(cmd *cobra.Command, args []string) {
		if logPath != "" {
			if err := logTo(logPath); err != nil {
				log.Fatalf("cannot open the log file: %v", err)
			}
		}
		cfg, err := conf.LoadFromFile(confPath)
		if err != nil {
			log.Fatalf("failed to parse configuration: %v", err)
		}
		initialize(cfg)
		if cfg.Metrics.Listen != "" {
			if err := metrics.ServeWithOptions(context.Background(), cfg.Metrics.Listen, cfg.Metrics.Pprof, cfg.Metrics.AllowNonLoopback); err != nil {
				log.Fatalf("failed to start metrics endpoint: %v", err)
			}
		}

		switch cfg.Role {
		case "client":
			startClient(cfg)
			return
		case "server":
			startServer(cfg)
			return
		}

		log.Fatalf("failed to load configuration")
	},
}

// maxLog is the size above which the previous log is dropped at start.
const maxLog = 5 << 20

func logTo(path string) error {
	mode := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLog {
		mode |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, mode, 0o600)
	if err != nil {
		return err
	}
	flog.SetOutput(f)
	log.SetOutput(f)
	return nil
}

func initialize(cfg *conf.Conf) {
	flog.SetLevel(cfg.Log.Level)
}
