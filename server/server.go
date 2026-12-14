// Package server is the HTTPS server for test-certs-site.
package server

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/letsencrypt/test-certs-site/config"
)

// GetCertificateFunc is the type of the TLSConfig.GetCertificate function.
// The webserver will use it to obtain certificates, including fulfilling
// ACME TLS-ALPN-01 challenges.
type GetCertificateFunc func(info *tls.ClientHelloInfo) (*tls.Certificate, error)

// Run the server, until the context is canceled.
func Run(ctx context.Context, cfg *config.Config, trustAnchors config.TrustAnchors, registry prometheus.Registerer, getCert GetCertificateFunc) error {
	// We want http requests to time out relatively quickly, as this server shouldn't be doing much.
	const timeout = 5 * time.Second

	handler, err := newHandler(cfg, trustAnchors, registry)
	if err != nil {
		return err
	}

	logger := slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)

	srv := http.Server{
		Addr:     cfg.ListenAddr,
		Handler:  handler,
		ErrorLog: logger,

		IdleTimeout:       timeout,
		ReadHeaderTimeout: timeout,
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,

		//nolint:gosec // This is an explicit TLS test site, so allow TLS1.0
		TLSConfig: &tls.Config{
			GetCertificate: getCert,
			MinVersion:     tls.VersionTLS10,
			NextProtos:     []string{"acme-tls/1"},
		},
	}

	// Wait for a signal to shut down the server.
	go func() {
		<-ctx.Done()

		err := srv.Shutdown(context.WithoutCancel(ctx))
		if err != nil {
			slog.Error(err.Error())
		}
	}()

	return srv.ListenAndServeTLS("", "")
}
