package config_test

import (
	"crypto/x509/pkix"
	"path/filepath"
	"strings"
	"testing"

	"github.com/letsencrypt/test-certs-site/config"
	"github.com/letsencrypt/test-certs-site/internal/testcerts"
)

func TestLoadTrustAnchors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	webPKI := testcerts.WriteTrustAnchor(t, filepath.Join(dir, "webpki.pem"), pkix.Name{CommonName: "Root YE"})
	mtca := testcerts.WriteTrustAnchor(t, filepath.Join(dir, "mtca.pem"), testcerts.MTCASubject(t, "44363.47.1.99"))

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
