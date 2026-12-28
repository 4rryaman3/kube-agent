package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"securden.com/pam/kube-agent/internal/enrollment"
	"securden.com/pam/kube-agent/internal/gateway"
	"securden.com/pam/kube-agent/internal/pki"
	"securden.com/pam/kube-agent/internal/registration"
	"strconv"
	"time"
)

var version = "0.1.0"

func main() {
	showVersion := flag.Bool("version", false, "Print gateway version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("securden-kube-gateway %s\n", version)
		return
	}
	state := env("STATE_DIR", "/var/lib/securden-kube-gateway")
	ca, e := pki.LoadOrCreate(filepath.Join(state, "pki"))
	fatal(e)
	var serverCert tls.Certificate
	var enrollmentCAPEM string
	if certFile, keyFile := os.Getenv("SERVER_CERT_FILE"), os.Getenv("SERVER_KEY_FILE"); certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			log.Fatal("SERVER_CERT_FILE and SERVER_KEY_FILE must be set together")
		}
		serverCert, e = tls.LoadX509KeyPair(certFile, keyFile)
	} else {
		serverCert, e = ca.LoadOrCreateServerCertificate(filepath.Join(state, "pki"), os.Getenv("GATEWAY_PUBLIC_URL"))
		if e == nil {
			leaf, parseErr := x509.ParseCertificate(serverCert.Certificate[0])
			if parseErr == nil && leaf.CheckSignatureFrom(ca.Cert) == nil {
				enrollmentCAPEM = string(ca.CertPEM)
			}
		}
	}
	fatal(e)
	tokens, e := enrollment.Open(filepath.Join(state, "enrollment_tokens.json"))
	fatal(e)
	pamClient := pamHTTPClient()
	pamBaseURL := os.Getenv("PAM_BASE_URL")
	if pamBaseURL == "" {
		log.Fatal("PAM_BASE_URL is required")
	}
	appServerID, e := strconv.ParseInt(os.Getenv("APP_SERVER_ID"), 10, 64)
	if e != nil && os.Getenv("APP_SERVER_ID") != "" {
		log.Fatal("APP_SERVER_ID must be an integer")
	}
	credentials, e := registration.LoadOrRegister(
		pamClient,
		state,
		pamBaseURL,
		os.Getenv("GATEWAY_PUBLIC_URL"),
		appServerID,
		os.Getenv("REGISTRATION_KEY"),
		version,
	)
	fatal(e)
	app := gateway.New(ca, tokens, credentials.AuthToken, credentials.WebhookURL, registration.WebhookSecret(credentials.AuthToken))
	app.AppServerID = credentials.AppServerID
	app.Version = version
	app.EnrollmentCAPEM = enrollmentCAPEM
	app.HTTP = pamClient
	go registration.Heartbeat(context.Background(), pamClient, pamBaseURL, version, enrollmentCAPEM, credentials, 30*time.Second)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)
	srv := &http.Server{Addr: env("LISTEN_ADDR", ":8443"), Handler: app.Routes(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven, MinVersion: tls.VersionTLS12}}
	log.Printf("gateway listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func pamHTTPClient() *http.Client {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if caFile := os.Getenv("PAM_CA_FILE"); caFile != "" {
		pem, readErr := os.ReadFile(caFile)
		fatal(readErr)
		if !pool.AppendCertsFromPEM(pem) {
			log.Fatal("PAM_CA_FILE contains no valid certificates")
		}
	}
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func fatal(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
