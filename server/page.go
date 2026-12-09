package server

import (
	"crypto/x509"
	_ "embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/letsencrypt/boulder/trees/mtx509"
	"github.com/letsencrypt/test-certs-site/config"
)

//go:embed page.html
var htmlTemplate string

//go:embed page.txt
var textTemplate string

type handler struct {
	htmlTemplate *template.Template
	textTemplate *template.Template
	domains      map[string]info
}

type info struct {
	// Issuer is a human-readable name for the site's trust anchor.
	Issuer string
	State  string
}

func newHandler(cfg *config.Config, registry prometheus.Registerer) (http.HandlerFunc, error) {
	domains := make(map[string]info)

	for _, site := range cfg.Sites {
		anchor, err := site.LoadTrustAnchor()
		if err != nil {
			return nil, err
		}

		issuer := issuerName(anchor)

		for domain, state := range map[string]string{
			site.Domains.Valid:   "valid",
			site.Domains.Revoked: "revoked",
			site.Domains.Expired: "expired",
		} {
			domains[domain] = info{Issuer: issuer, State: state}
		}
	}

	html, err := loadTemplate(cfg.HTMLTemplate, htmlTemplate)
	if err != nil {
		return nil, err
	}

	text, err := loadTemplate(cfg.TextTemplate, textTemplate)
	if err != nil {
		return nil, err
	}

	counter := promauto.With(registry).NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "HTTP Requests by status",
		},
		[]string{"code"},
	)

	return promhttp.InstrumentHandlerCounter(counter, handler{
		htmlTemplate: html,
		textTemplate: text,
		domains:      domains,
	}), nil
}

// issuerName returns a human-readable name for a trust anchor.
func issuerName(anchor *x509.Certificate) string {
	if anchor.Subject.CommonName != "" {
		return anchor.Subject.CommonName
	}

	// A merkle tree CA's subject has no CN, only a trust anchor ID.
	id, err := mtx509.MTCAID(anchor.Subject)
	if err == nil {
		return id.String()
	}

	return anchor.Subject.String()
}

func loadTemplate(filename string, defaultTemplate string) (*template.Template, error) {
	tmpl := defaultTemplate

	if filename != "" {
		file, err := os.ReadFile(filename) //nolint:gosec // Arbitrary file read is intended here
		if err != nil {
			return nil, fmt.Errorf("error loading template file: %w", err)
		}

		tmpl = string(file)
	} else {
		filename = "< built in >" // just for the error message below, if the built-in template fails to parse
	}

	parsed, err := template.New("homePage").Parse(tmpl)
	if err != nil {
		return nil, fmt.Errorf("error parsing template: '%s': %w", filename, err)
	}

	return parsed, nil
}

type templateData struct {
	Domain string
	Info   info
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, "404 Not Found")

		return
	}

	info, ok := h.domains[r.TLS.ServerName]
	if !ok {
		// This shouldn't happen, but make sure we don't try to render a template if we don't have data for it.
		w.WriteHeader(http.StatusNotFound)
		slog.Warn("No info for domain", slog.String("sni", r.TLS.ServerName))

		return
	}

	tmpl, contentType := h.getTmpl(r.URL.RawQuery, r.Header.Get("Accept"))

	w.Header().Set("Content-Type", contentType+"; charset=utf-8")

	err := tmpl.Execute(w, templateData{
		Domain: r.TLS.ServerName,
		Info:   info,
	})
	if err != nil {
		_, _ = fmt.Fprintf(w, "Failed to render page")
		slog.Warn("Error rendering template",
			slog.String("sni", r.TLS.ServerName),
			slog.String("error", err.Error()))
	}
}

// getTmpl returns the correct template based on the URL query, and HTTP Accept header
func (h handler) getTmpl(query, acceptHeader string) (*template.Template, string) {
	if query == "txt" {
		return h.textTemplate, "text/plain"
	}

	if query == "html" {
		return h.htmlTemplate, "text/html"
	}

	if strings.Contains(acceptHeader, "text/html") {
		return h.htmlTemplate, "text/html"
	}

	return h.textTemplate, "text/plain"
}
