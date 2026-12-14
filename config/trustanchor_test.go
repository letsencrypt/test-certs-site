package config_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/letsencrypt/boulder/core/reloid"
	"github.com/letsencrypt/test-certs-site/config"
)

func TestLoadTrustAnchors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	webPKI := writeTrustAnchor(t, filepath.Join(dir, "webpki.pem"), pkix.Name{CommonName: "Root YE"})
	mtca := writeTrustAnchor(t, filepath.Join(dir, "mtca.pem"), mtcaSubject(t, "44363.47.1.99"))

	for _, tc := range []struct {
		name    string
		sites   []config.Site
		wantErr string
	}{
		{
			name: "web PKI and MTC sites",
			sites: []config.Site{
				{TrustAnchor: webPKI},
				{TrustAnchor: mtca},
				{TrustAnchor: mtca, MTCDisableRevokedAndExpiredSites: true},
			},
		},
		{
			name: "MTCDisableRevokedAndExpiredSites with non-MTC anchor",
			sites: []config.Site{
				{TrustAnchor: webPKI, MTCDisableRevokedAndExpiredSites: true},
			},
			wantErr: "is not a merkle tree CA",
		},
		{
			// Every site must be checked, not only the first to load a
			// shared trust anchor.
			name: "MTCDisableRevokedAndExpiredSites with shared non-MTC anchor",
			sites: []config.Site{
				{TrustAnchor: webPKI},
				{TrustAnchor: webPKI, MTCDisableRevokedAndExpiredSites: true},
			},
			wantErr: "is not a merkle tree CA",
		},
		{
			name:    "missing anchor",
			sites:   []config.Site{{TrustAnchor: filepath.Join(dir, "missing.pem")}},
			wantErr: "reading trust anchor",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			anchors, err := config.LoadTrustAnchors(tc.sites)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got error %v, want error containing %q", err, tc.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			for _, site := range tc.sites {
				if anchors[site.TrustAnchor] == nil {
					t.Errorf("no trust anchor loaded for %s", site.TrustAnchor)
				}
			}
		})
	}
}

// mtcaSubject returns the subject of a merkle tree CA with the given trust
// anchor ID. A merkle tree CA is named only by a trust anchor ID: a
// RELATIVE-OID (tag 13).
func mtcaSubject(t *testing.T, trustAnchorID string) pkix.Name {
	t.Helper()

	id, err := reloid.FromString(trustAnchorID)
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Name{
		ExtraNames: []pkix.AttributeTypeAndValue{{
			Type:  asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3},
			Value: asn1.RawValue{Tag: 13, Bytes: id.Bytes()},
		}},
	}
}

// writeTrustAnchor writes a self-signed certificate with the given subject to
// path, returning path.
func writeTrustAnchor(t *testing.T, path string, subject pkix.Name) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}
