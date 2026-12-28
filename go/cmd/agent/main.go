package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"securden.com/pam/kube-agent/internal/agent"
	"securden.com/pam/kube-agent/internal/discovery"
	"syscall"
)

var version = "0.1.0"

func main() {
	showVersion := flag.Bool("version", false, "Print agent version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("securden-kube-agent %s\n", version)
		return
	}
	kube, e := discovery.InCluster()
	if e != nil {
		log.Fatal(e)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a := &agent.Agent{ID: os.Getenv("AGENT_ID"), Version: version, GatewayURL: os.Getenv("GATEWAY_URL"), StateDir: env("STATE_DIR", "/var/lib/securden-kube-agent"), BootstrapCA: os.Getenv("GATEWAY_CA_FILE"), Kube: kube}
	if e = a.Run(ctx, os.Getenv("ENROLLMENT_TOKEN")); e != nil {
		log.Fatal(e)
	}
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
