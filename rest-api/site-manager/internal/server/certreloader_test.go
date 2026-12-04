// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reloadEveryHandshake rechecks the files on every handshake for the rest of
// t, so a test does not wait out the interval.
func reloadEveryHandshake(t *testing.T) {
	t.Helper()

	previous := certReloadInterval
	certReloadInterval = 0
	t.Cleanup(func() { certReloadInterval = previous })
}

// writeKeyPair writes a self signed serving certificate for localhost to
// certFile and keyFile. Its common name identifies the generation of the
// pair, which is all these tests need from it.
func writeKeyPair(t *testing.T, certFile, keyFile, commonName string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
}

// servedName returns the common name of the certificate r hands to a
// handshake.
func servedName(t *testing.T, r *certReloader) string {
	t.Helper()

	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	return cert.Leaf.Subject.CommonName
}

func TestNewCertReloaderRejectsAnUnusablePair(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")

	_, err := newCertReloader(certFile, keyFile)
	assert.Error(t, err, "a missing keypair must fail before the port is bound")

	writeKeyPair(t, certFile, keyFile, "first")
	require.NoError(t, os.WriteFile(certFile, []byte("not a certificate"), 0o600))

	_, err = newCertReloader(certFile, keyFile)
	assert.Error(t, err, "an unparseable certificate must fail before the port is bound")
}

func TestCertReloaderPicksUpARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeKeyPair(t, certFile, keyFile, "first")

	r, err := newCertReloader(certFile, keyFile)
	require.NoError(t, err)
	assert.Equal(t, "first", servedName(t, r))

	// The kubelet rewrites the mounted Secret in place when cert-manager
	// renews the certificate.
	writeKeyPair(t, certFile, keyFile, "second")
	assert.Equal(t, "first", servedName(t, r), "the files are not reread on every handshake")

	reloadEveryHandshake(t)
	assert.Equal(t, "second", servedName(t, r))
}

func TestCertReloaderKeepsTheLastGoodCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeKeyPair(t, certFile, keyFile, "first")

	r, err := newCertReloader(certFile, keyFile)
	require.NoError(t, err)
	reloadEveryHandshake(t)

	// A Secret caught mid update, or a certificate whose key has not landed
	// yet, must not take the listener down.
	require.NoError(t, os.WriteFile(certFile, []byte("not a certificate"), 0o600))
	assert.Equal(t, "first", servedName(t, r))

	writeKeyPair(t, certFile, keyFile, "second")
	assert.Equal(t, "second", servedName(t, r), "a failed reload must not stop later ones")
}

// TestServeTLSPicksUpARenewedCertificate exercises the reload over a real
// handshake, which is the only place GetCertificate is called in production.
func TestServeTLSPicksUpARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeKeyPair(t, certFile, keyFile, "first")

	e := echo.New()
	e.HideBanner = true
	e.HidePort = true

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, err := ServeTLS(ctx, e, "127.0.0.1:0", certFile, keyFile)
	require.NoError(t, err)

	assert.Equal(t, "first", handshakeName(t, listener.Addr().String()))

	reloadEveryHandshake(t)
	writeKeyPair(t, certFile, keyFile, "second")
	assert.Equal(t, "second", handshakeName(t, listener.Addr().String()))
}

func TestServeTLSRejectsAnUnusablePair(t *testing.T) {
	dir := t.TempDir()

	_, err := ServeTLS(context.Background(), echo.New(), "127.0.0.1:0",
		filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	assert.Error(t, err, "the command must fail rather than listen without a certificate")
}

// handshakeName dials addr and returns the common name of the certificate the
// server presented.
func handshakeName(t *testing.T, addr string) string {
	t.Helper()

	// The certificate is self signed and only proves which generation of the
	// keypair the server holds.
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, conn.Close())
	}()

	certs := conn.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)
	return certs[0].Subject.CommonName
}
