package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/lego"

	"github.com/letsencrypt/boulder/trees/mtx509"
	"github.com/letsencrypt/boulder/trees/proof"
	"github.com/letsencrypt/test-certs-site/certs"
	"github.com/letsencrypt/test-certs-site/scheduler"
	"github.com/letsencrypt/test-certs-site/storage"
)

type issuer struct {
	checker

	domain  string
	keyType string
	profile string

	// trustAnchor is the certificate the served chain must terminate at.
	trustAnchor *x509.Certificate

	client   *lego.Client
	logger   *slog.Logger
	manager  *certs.CertManager
	schedule *scheduler.Schedule
	store    *storage.Storage
}

// start is the main entry point for issuing a certificate.
// It runs as a scheduled job, and reschedules itself to run again.
func (i *issuer) start(ctx context.Context) {
	var renewAt time.Time

	i.logger.Info("checking certificate")

	curr, err := i.store.ReadCurrent(i.domain)
	if err != nil {
		i.logger.Error("reading current certificate", slogErr(err))
		// If we failed to read, leave renewAt zero, and we'll issue a new cert
	} else {
		renewAt = i.checkRenew(ctx, curr.Leaf)
	}

	var nextRun time.Time

	if time.Now().After(renewAt) {
		rerunAt, err := i.issue(ctx)
		if err != nil {
			i.logger.Error("issuing new certificate; will retry", slogErr(err))
			nextRun = time.Now().Add(time.Hour)
		} else {
			nextRun = rerunAt
		}
	} else {
		nextRun = renewAt
		i.logger.Info("scheduling renewal", slog.Time("at", renewAt))
	}

	i.schedule.RunAt(nextRun, i.start)
}

// issue the next certificate, then take it.
// Return the time to call i.start next
func (i *issuer) issue(ctx context.Context) (time.Time, error) {
	// Check if there's a next certificate already in progress
	next, err := i.store.ReadNext(i.domain)
	if err != nil {
		i.logger.Info("couldn't read next certificate so issuing", slogErr(err))

		next, err = i.issueNext(ctx)
		if err != nil {
			return time.Time{}, err
		}
	}

	issuerCert, err := i.leafIssuer(next)
	if err != nil {
		return time.Time{}, err
	}

	readyTime, err := i.checkReady(ctx, next.Leaf, issuerCert)
	if err != nil {
		// checkReady can return an error if the current "next" cert is broken (eg, expired)
		// and so we need to issue a new one to start over.
		_, errNext := i.issueNext(ctx)
		if errNext != nil {
			return time.Time{}, errNext
		}

		// Return the original error from checkReady, for logging
		return time.Time{}, err
	}

	if time.Now().After(readyTime) {
		err := i.takeNext()
		if err != nil {
			return time.Time{}, err
		}

		i.logger.Info("certificate issuance completed")

		// Return a zero time and no error, which will restart immediately to schedule renewal
		return time.Time{}, nil
	}

	// Re-check at readyTime
	return readyTime, nil
}

// issueNext is called to actually issue the next certificate
func (i *issuer) issueNext(ctx context.Context) (tls.Certificate, error) {
	i.logger.Info("issuing new next certificate")
	key, err := i.store.StoreNextKey(i.domain, i.keyType)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("could not store next key: %w", err)
	}

	resp, err := i.client.Certificate.Obtain(ctx, certificate.ObtainRequest{
		Profile:        i.profile,
		Domains:        []string{i.domain},
		Bundle:         true,
		PrivateKey:     key,
		PreferredChain: i.trustAnchor.Subject.CommonName,
	})
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("could not obtain certificate: %w", err)
	}

	// Verify that we've received the chain we expect.
	err = verifyTrustAnchor(resp.Certificate, i.trustAnchor, i.domain)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("could not verify issuer chain: %w", err)
	}

	if i.shouldRevoke() {
		// Revoke with reason keyCompromise so browsers actually process this revocation
		reasonKeyCompromise := uint(1)
		err := i.client.Certificate.RevokeWithReason(ctx, resp.Certificate, &reasonKeyCompromise)
		if err != nil {
			// TODO: if we failed to revoke, we should probably retry revoking
			return tls.Certificate{}, fmt.Errorf("could not revoke certificate: %w", err)
		}
	}

	err = i.store.StoreNextCert(i.domain, resp.Certificate)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("could not store next certificate: %w", err)
	}

	i.logger.Info("next certificate issued", slog.String("domain", i.domain))

	return i.store.ReadNext(i.domain)
}

// takeNext checks if the next certificate is ready, and takes it if so
func (i *issuer) takeNext() error {
	i.logger.Info("next certificate is ready")
	_, err := i.store.TakeNext(i.domain)
	if err != nil {
		return err
	}

	return i.manager.LoadCertificate(i.domain)
}

// leafIssuer returns the certificate that issued the leaf of cert: the next
// certificate in the chain, or the trust anchor if the leaf is served alone.
func (i *issuer) leafIssuer(cert tls.Certificate) (*x509.Certificate, error) {
	if len(cert.Certificate) <= 1 {
		return i.trustAnchor, nil
	}

	issuerCert, err := x509.ParseCertificate(cert.Certificate[1])
	if err != nil {
		return nil, fmt.Errorf("parsing issuer certificate: %w", err)
	}

	return issuerCert, nil
}

// verifyTrustAnchor checks that the PEM bundle is a valid chain for domain
// that terminates at anchor.
func verifyTrustAnchor(bundle []byte, anchor *x509.Certificate, domain string) error {
	chain, err := certcrypto.ParsePEMBundle(bundle)
	if err != nil {
		return fmt.Errorf("parsing chain: %w", err)
	}

	if bytes.Equal(chain[0].RawSignatureAlgorithm, proof.SigAlgEncoded()) {
		return verifyMTC(chain, anchor, domain)
	}

	return verifyX509(chain, anchor, domain)
}

// verifyMTC checks that chain is a lone standalone merkle tree certificate for
// domain, issued by anchor.
//
// NOTE: this is temporary until Go grows support for validating MTCs.
func verifyMTC(chain []*x509.Certificate, anchor *x509.Certificate, domain string) error {
	if len(chain) > 1 {
		return fmt.Errorf("merkle tree certificate served with %d issuer certificates", len(chain)-1)
	}

	err := chain[0].VerifyHostname(domain)
	if err != nil {
		return err
	}

	return mtx509.VerifyStandalone(chain[0].Raw, anchor)
}

// verifyX509 checks that chain, followed by anchor, is a valid path for domain.
func verifyX509(chain []*x509.Certificate, anchor *x509.Certificate, domain string) error {
	roots := x509.NewCertPool()
	roots.AddCert(anchor)

	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}

	paths, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       domain,
	})
	if err != nil {
		return err
	}

	want := slices.Concat(chain, []*x509.Certificate{anchor})
	for _, path := range paths {
		if slices.EqualFunc(path, want, (*x509.Certificate).Equal) {
			return nil
		}
	}

	return fmt.Errorf("served chain of %d certificates is not the path to trust anchor %q", len(chain), anchor.Subject)
}
