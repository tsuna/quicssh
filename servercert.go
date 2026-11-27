package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
)

// serverCertVerifier verifies the server's certificate against a pinned
// certificate file (--servercert). The file is re-read on every handshake so
// that a long-lived client (e.g. one kept alive by --session-layer) accepts a
// rotated server certificate as soon as the file is updated, without needing
// to be restarted.
type serverCertVerifier struct {
	certFile       string
	verifyHostname bool
	logf           logFunc

	mu      sync.Mutex
	lastPEM []byte
	pool    *x509.CertPool
}

// newServerCertVerifier loads certFile and returns a verifier for it. It fails
// if the file can't be loaded, so a misconfigured client errors out at startup.
func newServerCertVerifier(certFile string, skipVerifyHostname bool, logf logFunc) (*serverCertVerifier, error) {
	v := &serverCertVerifier{
		certFile:       certFile,
		verifyHostname: !skipVerifyHostname,
		logf:           logf,
	}
	if _, err := v.reload(); err != nil {
		return nil, err
	}
	return v, nil
}

// reload re-reads the certificate file and returns the pool to verify against.
// If the file can't be read or parsed, the last good pool is returned along
// with the error (unless there is no previous pool, in which case it's nil).
func (v *serverCertVerifier) reload() (*x509.CertPool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	certPEM, err := os.ReadFile(v.certFile)
	if err != nil {
		return v.pool, fmt.Errorf("failed to read server certificate: %w", err)
	}
	if v.pool != nil && bytes.Equal(certPEM, v.lastPEM) {
		return v.pool, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		return v.pool, fmt.Errorf("failed to parse server certificate %q", v.certFile)
	}
	if v.pool != nil {
		v.logf("Server certificate %q changed on disk, using the new one", v.certFile)
	}
	v.lastPEM = certPEM
	v.pool = pool
	return pool, nil
}

// verifyConnection is meant to be used as tls.Config.VerifyConnection (with
// InsecureSkipVerify set to disable the built-in verification). Unlike
// VerifyPeerCertificate, it is also called for resumed sessions.
func (v *serverCertVerifier) verifyConnection(cs tls.ConnectionState) error {
	pool, err := v.reload()
	if err != nil {
		log.Printf("WARNING: %v; using previously loaded certificate", err)
	}
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no certificates provided")
	}
	opts := x509.VerifyOptions{
		Roots:         pool,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if v.verifyHostname {
		opts.DNSName = cs.ServerName
	}
	if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
		return fmt.Errorf("certificate verification failed: %w", err)
	}
	return nil
}
