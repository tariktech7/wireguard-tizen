package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	dataDir := flag.String("data-dir", "./state", "Ordner für gespeicherte Profile")
	apiAddr := flag.String("listen", ":8787", "Adresse für Status- und QR-Companion-API")
	apiPort := flag.String("api-port", "8787", "Öffentlicher Port für den QR-Code")
	httpProxyAddr := flag.String("http-proxy", "127.0.0.1:8080", "Lokaler HTTP/HTTPS-Proxy")
	socksProxyAddr := flag.String("socks-proxy", "127.0.0.1:1080", "Lokaler SOCKS5-Proxy")
	flag.Parse()

	tunnel := NewTunnelManager()

	httpProxy := NewHTTPProxyServer(*httpProxyAddr, tunnel)
	go func() {
		log.Printf("HTTP/HTTPS-Proxy aktiv auf %s", *httpProxyAddr)
		if err := httpProxy.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP-Proxy Fehler: %v", err)
		}
	}()

	socksLn, err := StartSOCKS5Proxy(*socksProxyAddr, tunnel)
	if err != nil {
		log.Fatalf("SOCKS5-Proxy Fehler: %v", err)
	}
	log.Printf("SOCKS5-Proxy aktiv auf %s", *socksProxyAddr)

	api, err := NewAPIServer(*dataDir, *apiPort, *httpProxyAddr, *socksProxyAddr, tunnel)
	if err != nil {
		log.Fatalf("API-Server Initialisierung fehlgeschlagen: %v", err)
	}
	apiHTTP := &http.Server{
		Addr:    *apiAddr,
		Handler: api.Handler(),
	}
	go func() {
		log.Printf("Setup- & Status-API aktiv auf %s", *apiAddr)
		if err := apiHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("API-Server Fehler: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	log.Println("Beende WireGuard-Tizen-Daemon...")
	tunnel.Disconnect()
	_ = socksLn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpProxy.Shutdown(ctx)
	_ = apiHTTP.Shutdown(ctx)
	os.Exit(0)
}
