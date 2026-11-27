package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// genSelfSigned returns a self-signed server certificate for dnsName (like
// generate-cert.sh produces) and its PEM encoding.
func genSelfSigned(t *testing.T, dnsName string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// handshake runs a TLS handshake between a server presenting serverCert and a
// client using clientCfg, returning the client's error.
func handshake(t *testing.T, clientCfg *tls.Config, serverCert tls.Certificate) error {
	t.Helper()
	// Use loopback TCP rather than net.Pipe: net.Pipe is unbuffered, so the
	// client's and server's concurrent final flights deadlock.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sConn, err := ln.Accept()
		if err != nil {
			return
		}
		srv := tls.Server(sConn, &tls.Config{Certificates: []tls.Certificate{serverCert}})
		srv.SetDeadline(time.Now().Add(5 * time.Second))
		srv.Handshake()
		srv.Close()
	}()
	cConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cConn.Close()
	cConn.SetDeadline(time.Now().Add(5 * time.Second))
	err = tls.Client(cConn, clientCfg).Handshake()
	cConn.Close()
	<-done
	return err
}

func TestServerCertVerifierReloadsRotatedCert(t *testing.T) {
	for _, skipHostname := range []bool{false, true} {
		name := "verify-hostname"
		if skipHostname {
			name = "skip-verify-hostname"
		}
		t.Run(name, func(t *testing.T) {
			certFile := filepath.Join(t.TempDir(), "server.crt")
			oldCert, oldPEM := genSelfSigned(t, "server.example")
			newCert, newPEM := genSelfSigned(t, "server.example")
			if err := os.WriteFile(certFile, oldPEM, 0o600); err != nil {
				t.Fatal(err)
			}

			v, err := newServerCertVerifier(certFile, skipHostname, t.Logf)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &tls.Config{
				ServerName:         "server.example",
				InsecureSkipVerify: true,
				VerifyConnection:   v.verifyConnection,
			}

			if err := handshake(t, cfg, oldCert); err != nil {
				t.Fatalf("old cert should be accepted before rotation: %v", err)
			}
			if err := handshake(t, cfg, newCert); err == nil {
				t.Fatal("new cert should be rejected before rotation")
			}

			// Rotate the pinned certificate on disk.
			if err := os.WriteFile(certFile, newPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := handshake(t, cfg, newCert); err != nil {
				t.Fatalf("new cert should be accepted after rotation: %v", err)
			}
			if err := handshake(t, cfg, oldCert); err == nil {
				t.Fatal("old cert should be rejected after rotation")
			}

			// If the file becomes unreadable, keep using the last good one.
			if err := os.Remove(certFile); err != nil {
				t.Fatal(err)
			}
			if err := handshake(t, cfg, newCert); err != nil {
				t.Fatalf("last good cert should still be accepted: %v", err)
			}
		})
	}
}

func TestServerCertVerifierHostname(t *testing.T) {
	certFile := filepath.Join(t.TempDir(), "server.crt")
	cert, certPEM := genSelfSigned(t, "server.example")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		skipHostname bool
		wantErr      bool
	}{
		{skipHostname: false, wantErr: true},
		{skipHostname: true, wantErr: false},
	} {
		v, err := newServerCertVerifier(certFile, tc.skipHostname, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &tls.Config{
			ServerName:         "other.example",
			InsecureSkipVerify: true,
			VerifyConnection:   v.verifyConnection,
		}
		err = handshake(t, cfg, cert)
		if (err != nil) != tc.wantErr {
			t.Errorf("skipHostname=%v: got err=%v, wantErr=%v", tc.skipHostname, err, tc.wantErr)
		}
	}
}

func TestNewServerCertVerifierFailsOnBadFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := newServerCertVerifier(filepath.Join(dir, "missing.crt"), false, t.Logf); err == nil {
		t.Error("expected error for missing file")
	}
	bad := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(bad, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServerCertVerifier(bad, false, t.Logf); err == nil {
		t.Error("expected error for unparsable file")
	}
}
