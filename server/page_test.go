package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/letsencrypt/boulder/core/reloid"
	"github.com/letsencrypt/test-certs-site/config"
)

func TestNewHandler(t *testing.T) {
	t.Parallel()

	const (
		expiredDomain = "expired.test"
		revokedDomain = "revoked.test"
		txtURL        = "/?txt"
	)

	tmp := t.TempDir()

	testCfg := config.Config{
		Sites: []config.Site{
			{
				TrustAnchor: writeTrustAnchor(t, tmp, pkix.Name{CommonName: "used car sales"}),
				Domains: config.Domains{
					Valid:   "valid.test",
					Expired: expiredDomain,
					Revoked: revokedDomain,
				},
			},
		},
	}

	defaultHandler, err := newHandler(&testCfg, loadTrustAnchors(t, &testCfg), nil)
	if err != nil {
		t.Fatal(err)
	}

	testTextTmpl := tmp + "/template.txt"
	testHTMLTmpl := tmp + "/template.html"

	customTextTemplate := `
	Text Template
	.Domain: {{ .Domain }}
	.Info.Issuer: {{ .Info.Issuer }}
	.Info.State: {{ .Info.State }}
	`

	err = os.WriteFile(testTextTmpl, []byte(customTextTemplate), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	customHTMLTemplate := `
	<h1>HTML Template</h1>
	<p>.Domain: {{ .Domain }}</p>
	<p>.Info.Issuer: {{ .Info.Issuer }}</p>
	<p>.Info.State: {{ .Info.State }}</p>
	`

	err = os.WriteFile(testHTMLTmpl, []byte(customHTMLTemplate), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	testCfg.TextTemplate = testTextTmpl
	testCfg.HTMLTemplate = testHTMLTmpl
	customHandler, err := newHandler(&testCfg, loadTrustAnchors(t, &testCfg), nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		domain  string
		handler http.HandlerFunc
		url     string
		bodyHas []string
	}{
		{
			domain:  "valid.test",
			handler: defaultHandler,
			url:     txtURL,
			bodyHas: []string{
				"# valid.test",
				"This test website, valid.test, is intended for",
				"The certificate is valid.",
			},
		},
		{
			domain:  expiredDomain,
			handler: defaultHandler,
			url:     "/?html",
			bodyHas: []string{
				"<h1>expired.test</h1>",
				"This test website, expired.test, is intended for",
				"It is using a certificate issued by <code>used car sales</code>",
				"The certificate is expired.",
			},
		},
		{
			domain:  revokedDomain,
			handler: defaultHandler,
			url:     txtURL,
			bodyHas: []string{
				"# revoked.test",
				"The certificate is revoked.",
			},
		},
		{
			domain:  revokedDomain,
			handler: customHandler,
			url:     txtURL,
			bodyHas: []string{
				"Text Template",
				".Domain: revoked.test",
			},
		},
		{
			domain:  expiredDomain,
			handler: customHandler,
			url:     "/?html",
			bodyHas: []string{
				"<h1>HTML Template</h1>",
				"<p>.Domain: expired.test</p>",
				"<p>.Info.Issuer: used car sales</p>",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.domain, func(t *testing.T) {
			t.Parallel()
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.url, nil)
			request.TLS = &tls.ConnectionState{
				ServerName: test.domain,
			}

			record := httptest.NewRecorder()

			test.handler.ServeHTTP(record, request)

			if record.Code != http.StatusOK {
				t.Errorf("got %d from handler instead of 200", record.Code)
			}

			for _, bodyHas := range test.bodyHas {
				if !strings.Contains(record.Body.String(), bodyHas) {
					t.Log(record.Body.String())
					t.Errorf("Body missing expected substring %q", bodyHas)
				}
			}
		})
	}
}

func TestNewHandlerDisabledRevocationAndExpiration(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()

	testCfg := config.Config{
		Sites: []config.Site{
			{
				TrustAnchor: writeTrustAnchor(t, tmp, mtcaSubject(t, "44363.47.1.99")),
				Domains: config.Domains{
					Valid:   "valid-only.test",
					Revoked: "revoked.test",
					Expired: "expired.test",
				},
				MTCDisableRevokedAndExpiredSites: true,
			},
		},
	}

	h, err := newHandler(&testCfg, loadTrustAnchors(t, &testCfg), nil)
	if err != nil {
		t.Fatal(err)
	}

	for domain, wantCode := range map[string]int{
		"valid-only.test": http.StatusOK,
		"revoked.test":    http.StatusNotFound,
		"expired.test":    http.StatusNotFound,
		"":                http.StatusNotFound,
	} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?txt", nil)
		request.TLS = &tls.ConnectionState{ServerName: domain}

		record := httptest.NewRecorder()
		h.ServeHTTP(record, request)

		if record.Code != wantCode {
			t.Errorf("domain %q: got %d, want %d", domain, record.Code, wantCode)
		}
	}
}

func TestIssuerName(t *testing.T) {
	t.Parallel()

	const trustAnchorID = "44363.47.1.99"

	mtcSubject := mtcaSubject(t, trustAnchorID)

	for _, tc := range []struct {
		subject pkix.Name
		want    string
	}{
		{pkix.Name{CommonName: "Root YE"}, "Root YE"},
		{mtcSubject, trustAnchorID},
		{pkix.Name{Organization: []string{"no CN"}}, "O=no CN"},
	} {
		anchor := selfSigned(t, tc.subject)

		got := issuerName(anchor)
		if got != tc.want {
			t.Errorf("issuerName(%q) = %q, want %q", anchor.Subject, got, tc.want)
		}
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

// loadTrustAnchors loads the trust anchors of cfg's sites.
func loadTrustAnchors(t *testing.T, cfg *config.Config) config.TrustAnchors {
	t.Helper()

	anchors, err := config.LoadTrustAnchors(cfg.Sites)
	if err != nil {
		t.Fatal(err)
	}

	return anchors
}

// selfSigned returns a self-signed certificate with the given subject.
func selfSigned(t *testing.T, subject pkix.Name) *x509.Certificate {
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

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return cert
}

// writeTrustAnchor writes a self-signed certificate with the given subject
// into dir, returning its path.
func writeTrustAnchor(t *testing.T, dir string, subject pkix.Name) string {
	t.Helper()

	path := filepath.Join(dir, "trust-anchor.pem")
	block := &pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t, subject).Raw}

	err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}
