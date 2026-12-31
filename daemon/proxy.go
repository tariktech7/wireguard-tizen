package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// NewHTTPProxyServer returns an HTTP/HTTPS CONNECT proxy that forwards traffic through WireGuard.
func NewHTTPProxyServer(addr string, tunnel *TunnelManager) *http.Server {
	transport := &http.Transport{
		DialContext:           tunnel.DialContext,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			handleHTTPConnect(w, r, tunnel)
			return
		}
		handleHTTPForward(w, r, transport)
	})

	return &http.Server{
		Addr:    addr,
		Handler: handler,
	}
}

func handleHTTPConnect(w http.ResponseWriter, r *http.Request, tunnel *TunnelManager) {
	dst, err := tunnel.DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "WireGuard-Tunnel nicht erreichbar: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer dst.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking nicht unterstützt", http.StatusInternalServerError)
		return
	}
	src, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer src.Close()

	_, _ = src.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	relayBidirectional(src, dst)
}

func handleHTTPForward(w http.ResponseWriter, r *http.Request, transport *http.Transport) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "WireGuard-Proxy-Fehler: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// StartSOCKS5Proxy starts a minimal SOCKS5 server (no-auth, CONNECT only) backed by WireGuard.
func StartSOCKS5Proxy(addr string, tunnel *TunnelManager) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(conn, tunnel)
		}
	}()
	return ln, nil
}

func handleSOCKS5Conn(src net.Conn, tunnel *TunnelManager) {
	defer src.Close()
	_ = src.SetDeadline(time.Now().Add(20 * time.Second))

	header := make([]byte, 2)
	if _, err := io.ReadFull(src, header); err != nil || header[0] != 0x05 {
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(src, methods); err != nil {
		return
	}
	// Accept no-auth (0x00)
	if _, err := src.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(src, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = src.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	target, err := readSOCKS5Address(src, req[3])
	if err != nil {
		_, _ = src.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	dst, err := tunnel.DialContext(context.Background(), "tcp", target)
	if err != nil {
		_, _ = src.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()

	// Clear setup deadline for long-lived streams.
	_ = src.SetDeadline(time.Time{})
	_, _ = src.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	relayBidirectional(src, dst)
}

func readSOCKS5Address(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return "", err
		}
		dom := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	default:
		return "", errors.New("unsupported SOCKS5 address type")
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(r, portBuf); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf)
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func relayBidirectional(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
}
