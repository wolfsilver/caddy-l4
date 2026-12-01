package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	_ "github.com/mholt/caddy-l4/layer4"
	_ "github.com/mholt/caddy-l4/modules/l4echo"
	_ "github.com/mholt/caddy-l4/modules/l4quic"
	_ "github.com/mholt/caddy-l4/modules/l4regexp"
)

const (
	testUDPCaddyfile = `
{
	debug
	layer4 {
		udp/:2000 {
			@e regexp ^ECHO\d\d\d\d$ 8
			route {
				echo
			}
		}
	}
}
	` // Caddy configuration to test

	testUDPHostname = "localhost"          // Hostname that clients connect to
	testUDPPortEcho = 2000                 // Port serving echo only
	testUDPDelay    = 0 * time.Millisecond // How much time to wait between sending messages
)

func TestUDP(t *testing.T) {
	// Load Caddy
	loadCaddyWithCaddyfile(t, testUDPCaddyfile[1:][:len(testUDPCaddyfile)-2]) // Workaround to avoid caddyfile warnings

	// Use a wait group to sync goroutines
	var wg sync.WaitGroup

	address := fmt.Sprintf("%s:%d", testUDPHostname, testUDPPortEcho)

	messages := make([][]byte, 1)
	for i := range messages {
		messages[i] = []byte(fmt.Sprintf("ECHO%04d", i))
	}

	wg.Add(1)
	go func() {
		defer wg.Done()

		t.Logf("[UDP-%d] connecting to %s, sending %s, expecting %s", testUDPPortEcho, address, messages[0], messages[0])

		config := udpExchangeConfig{
			ExchangeId: fmt.Sprintf("UDP-%d", testUDPPortEcho),
			Timeout:    waitForUDPExchange,
			Delay:      testUDPDelay,

			Address:  address,
			Messages: messages,
		}
		config.Check = func(t *testing.T, m []byte, r []byte) {
			if !bytes.Equal(m, r) {
				t.Errorf("[%s] expected %s, got %s", config.ExchangeId, string(m), string(r))
			}
		}

		exchangeUDP(t, &config)
	}()

	// Delay for all goroutines to finish
	wg.Wait()

	// Stop Caddy
	stopCaddy(t)
}

// TestUDPQUICMatcherSNI verifies that the quic matcher routes QUIC handshakes by SNI.
// Each ClientHello is split across two Initial datagrams, so the matcher must wait for more data.
func TestUDPQUICMatcherSNI(t *testing.T) {
	testQUICBackend(t, "127.0.0.1:19101", "service.example.com")
	testQUICBackend(t, "127.0.0.1:19102", "fallback.example.com")

	loadCaddyWithCaddyfile(t, `{
	auto_https off
	admin off
	layer4 {
		udp/127.0.0.1:19100 {
			@svc quic sni service.example.com
			route @svc {
				proxy udp/127.0.0.1:19101
			}
			route {
				proxy udp/127.0.0.1:19102
			}
		}
	}
}
`)
	defer stopCaddy(t)

	for range 5 {
		if got := testQUICDial(t, "127.0.0.1:19100", "service.example.com"); len(got) == 0 || got[0] != "service.example.com" {
			t.Errorf("sni service.example.com: expected backend service.example.com, got DNS names %v", got)
		}
		if got := testQUICDial(t, "127.0.0.1:19100", "other.example.com"); len(got) == 0 || got[0] != "fallback.example.com" {
			t.Errorf("sni other.example.com: expected fallback backend, got DNS names %v", got)
		}
	}
}

// testQUICBackend starts a QUIC server presenting a self-signed certificate for name.
func testQUICBackend(t *testing.T, addr, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.ListenAddrEarly(addr, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"test"},
	}, nil)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
}

// testQUICDial performs a QUIC handshake with sni and returns the DNS names of the presented certificate.
func testQUICDial(t *testing.T, addr, sni string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // test only
		NextProtos:         []string{"test"},
	}, nil)
	if err != nil {
		t.Fatalf("dial %s sni=%s: %v", addr, sni, err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	return conn.ConnectionState().TLS.PeerCertificates[0].DNSNames
}
