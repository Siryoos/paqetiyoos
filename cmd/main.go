package main

import (
	"log"

	"github.com/spf13/cobra"

	"paqet/cmd/diag"
	"paqet/cmd/dump"
	"paqet/cmd/importer"
	"paqet/cmd/ping"
	"paqet/cmd/run"
	"paqet/cmd/secret"
	"paqet/cmd/status"
	"paqet/cmd/version"
)

var rootCmd = &cobra.Command{
	Use:   "paqet",
	Short: "KCP transport over raw TCP packet",
	Long:  `paqet is a bidirectional packet-level proxy using KCP and raw socket transport with encryption.`,
}

func main() {
	rootCmd.AddCommand(run.Cmd)
	rootCmd.AddCommand(dump.Cmd)
	rootCmd.AddCommand(ping.Cmd)
	rootCmd.AddCommand(importer.Cmd)
	rootCmd.AddCommand(importer.ForgetCmd)
	rootCmd.AddCommand(status.Cmd)
	rootCmd.AddCommand(status.StopCmd)
	rootCmd.AddCommand(diag.Cmd)
	rootCmd.AddCommand(secret.Cmd)
	rootCmd.AddCommand(version.Cmd)

	if err := rootCmd.Execute(); err != nil {
		log.Fatalf("%v", err)
	}
}
