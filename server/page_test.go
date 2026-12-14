package server

import (
	"crypto/tls"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/letsencrypt/test-certs-site/config"
	"github.com/letsencrypt/test-certs-site/internal/testcerts"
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
				TrustAnchor: testcerts.WriteTrustAnchor(t, filepath.Join(tmp, "trust-anchor.pem"), pkix.Name{CommonName: "used car sales"}),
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
				TrustAnchor: testcerts.WriteTrustAnchor(t, filepath.Join(tmp, "trust-anchor.pem"), testcerts.MTCASubject(t, "44363.47.1.99")),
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

	mtcSubject := testcerts.MTCASubject(t, trustAnchorID)

	for _, tc := range []struct {
		subject pkix.Name
		want    string
	}{
		{pkix.Name{CommonName: "Root YE"}, "Root YE"},
		{mtcSubject, trustAnchorID},
		{pkix.Name{Organization: []string{"no CN"}}, "O=no CN"},
	} {
		anchor := testcerts.SelfSigned(t, tc.subject)

		got := issuerName(anchor)
		if got != tc.want {
			t.Errorf("issuerName(%q) = %q, want %q", anchor.Subject, got, tc.want)
		}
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
