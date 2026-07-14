package cmd

import (
	"log"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/turbologo/external-proxy/internal"
)

var certsPath string
var nginxSettingsPath string
var kubeNamespace string
var defaultCertSecret string
var interval string

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the proxy server",
	Run: func(cmd *cobra.Command, args []string) {
		duration, err := time.ParseDuration(interval)
		if err != nil {
			log.Fatalf("Invalid interval: %v", err)
			return
		}

		var namespaces []string
		for _, ns := range strings.Split(kubeNamespace, ",") {
			if ns = strings.TrimSpace(ns); ns != "" {
				namespaces = append(namespaces, ns)
			}
		}
		if len(namespaces) == 0 {
			log.Fatal("No Kubernetes namespaces given")
			return
		}

		internal.RunProxy(duration, certsPath, nginxSettingsPath, namespaces, defaultCertSecret)
	},
}

func init() {
	runCmd.Flags().StringVar(&certsPath, "certsPath", "./certs", "Path to certs directory")
	runCmd.Flags().StringVar(&nginxSettingsPath, "nginxSettingsPath", "/etc/nginx/sites-enabled", "Path to nginx settings directory")
	runCmd.Flags().StringVar(&kubeNamespace, "kubeNamespace", "default", "Comma-separated list of Kubernetes namespaces to watch")
	runCmd.Flags().StringVar(&defaultCertSecret, "defaultCertSecret", "", "TLS secret (namespace/name) served for domains without a certificate, e.g. nginx-ingress/default-server-cert; empty: skip such domains")
	runCmd.Flags().StringVar(&interval, "interval", "5s", "Interval to repeat fetching (e.g. 10s, 1m). Default: 5s.")
}

func Execute() {
	if err := runCmd.Execute(); err != nil {
		log.Fatal(err)
	}
}
