// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/tls"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// certReloadInterval is the longest a handshake may be served from a keypair
// that was not rechecked against the files. It matches the poll period of the
// shared dynamic TLS config in common/pkg/tls.
var certReloadInterval = 30 * time.Second

// certReloader serves the listener's keypair and picks up replacements on
// disk.
type certReloader struct {
	certFile string
	keyFile  string

	mu sync.Mutex
	// cert is the last keypair that loaded successfully. A failed reload
	// keeps the original
	cert *tls.Certificate
	// checked is when the files were last read
	checked time.Time
}

// newCertReloader returns a reloader for the keypair in certFile and keyFile.
func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}

	// perform the first load now
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert = &cert
	r.checked = time.Now()
	log.Info().Str("cert_path", certFile).Time("expires_at", cert.Leaf.NotAfter).Msg("loaded the serving certificate")

	return r, nil
}

// GetCertificate answers the TLS handshake, rereading the files when the
// cached keypair has not been checked for certReloadInterval.
//
// The last successfully loaded cert is returned, regardless of expiry.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if now.Sub(r.checked) < certReloadInterval {
		return r.cert, nil
	}
	r.checked = now

	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		log.Error().Err(err).Str("cert_path", r.certFile).Str("key_path", r.keyFile).
			Msg("failed to reload the serving certificate, serving the previous one")
		return r.cert, nil
	}
	if bytes.Equal(cert.Certificate[0], r.cert.Certificate[0]) {
		return r.cert, nil
	}

	log.Info().Str("cert_path", r.certFile).Time("expires_at", cert.Leaf.NotAfter).Msg("reloaded the serving certificate")
	r.cert = &cert
	return r.cert, nil
}
