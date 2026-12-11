// Package config handles test-cert-site's configuration file loading.
package config

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/go-acme/lego/v5/certcrypto"
)

// Valid key types in configuration.
const (
	KeyTypeP256    = "p256"
	KeyTypeP384    = "p384"
	KeyTypeRSA2048 = "rsa2048"
	KeyTypeRSA3072 = "rsa3072"
	KeyTypeRSA4096 = "rsa4096"
	KeyTypeMLDSA44 = "mldsa44"
)

// LegoKeyTypes maps every valid key type to lego's name for it.
func LegoKeyTypes() map[string]certcrypto.KeyType {
	return map[string]certcrypto.KeyType{
		KeyTypeP256:    certcrypto.EC256,
		KeyTypeP384:    certcrypto.EC384,
		KeyTypeRSA2048: certcrypto.RSA2048,
		KeyTypeRSA3072: certcrypto.RSA3072,
		KeyTypeRSA4096: certcrypto.RSA4096,
		KeyTypeMLDSA44: certcrypto.MLDSA44,
	}
}

// KeyTypes returns every valid key type, sorted.
func KeyTypes() []string {
	return slices.Sorted(maps.Keys(LegoKeyTypes()))
}

// Load a configuration file from cfgPath.
func Load(cfgPath string) (*Config, error) {
	cfgBytes, err := os.ReadFile(cfgPath) //nolint:gosec // Reading arbitrary config file is expected
	if err != nil {
		return nil, fmt.Errorf("reading file: %w", err)
	}

	var cfg Config

	err = json.Unmarshal(cfgBytes, &cfg)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", cfgPath, err)
	}

	if cfg.ACME.KeyType == "" {
		cfg.ACME.KeyType = KeyTypeMLDSA44
	}

	err = validate(&cfg)
	if err != nil {
		return nil, fmt.Errorf("validating %s: %w", cfgPath, err)
	}

	return &cfg, nil
}

// validate the loaded configuration.
// This checks domains are unique, key types are valid, and that a trust anchor is set.
func validate(cfg *Config) error {
	domains := make(map[string]struct{}, 0)
	var errs []error
	for i, site := range cfg.Sites {
		if !slices.Contains(KeyTypes(), site.KeyType) {
			errs = append(errs, fmt.Errorf("site %d unsupported key type: %s", i, site.KeyType))
		}

		for _, d := range []string{site.Domains.Valid, site.Domains.Revoked, site.Domains.Expired} {
			_, seen := domains[d]
			if seen {
				errs = append(errs, fmt.Errorf("site %d duplicate domain: %s", i, d))
			}
			domains[d] = struct{}{}
		}

		if site.TrustAnchor == "" {
			errs = append(errs, fmt.Errorf("site %d missing trust anchor", i))
		}
	}

	if !slices.Contains(KeyTypes(), cfg.ACME.KeyType) {
		errs = append(errs, fmt.Errorf("acme unsupported key type: %s", cfg.ACME.KeyType))
	}

	if cfg.ACME.Directory == "" {
		errs = append(errs, fmt.Errorf("acme directory required"))
	}

	if !cfg.ACME.TermsOfServiceAgreed {
		errs = append(errs, fmt.Errorf("review and agree to terms of service"))
	}

	return errors.Join(errs...)
}

// Config is the structure of the JSON configuration file.
type Config struct {
	// ListenAddr for the demo site to listen on. Eg, ":443".
	ListenAddr string

	// DebugAddr is the listen address for metrics and pprof
	DebugAddr string

	// Sites is a list of sites to host.
	Sites []Site

	// DataDir where the application will write its local state.
	// This includes keys for certificates and ACME, as well as certificates.
	// It should exist and be writable.
	DataDir string

	// ACME client configuration.
	ACME ACME

	// HTMLTemplate overrides the default HTML webpage
	HTMLTemplate string

	// TextTemplate overrides the default plain text webpage
	TextTemplate string

	// LogDebug enables debug level logs when set to true
	LogDebug bool

	// RevokeDelay wait to use a revoked certificate, from the certificate's NotBefore time.
	RevokeDelay Duration

	// CRLCheckInterval is the re-checking interval for CRLs
	CRLCheckInterval Duration
}

// Site configures a particular site.
type Site struct {
	// TrustAnchor is the path to the PEM certificate that the chain terminates
	// at. For a standard PKI, this is the root certificate. For Merkle Tree
	// PKI, this is the X.509 representation of the MTCA.
	TrustAnchor string

	// KeyType to use for this site. One of KeyTypes(), eg "p256" or "rsa2048".
	KeyType string

	// Profile selects the ACME profile to use for this certificate.
	// Optional.
	Profile string

	// Domain names to use.
	Domains Domains
}

// LoadTrustAnchor reads and parses the certificate at TrustAnchor.
func (s Site) LoadTrustAnchor() (*x509.Certificate, error) {
	contents, err := os.ReadFile(s.TrustAnchor)
	if err != nil {
		return nil, fmt.Errorf("reading trust anchor: %w", err)
	}

	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("trust anchor %s: no PEM certificate found", s.TrustAnchor)
	}

	anchor, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing trust anchor %s: %w", s.TrustAnchor, err)
	}

	return anchor, nil
}

// Domains that this demo site will serve.
type Domains struct {
	Valid   string
	Expired string
	Revoked string
}

// ACME client configuration, shared between all sites.
type ACME struct {
	// Directory URL.
	Directory string

	// TermsOfServicesAgreed should be set after reviewing the CA's TOS.
	TermsOfServiceAgreed bool

	// KeyType for the ACME account key. One of KeyTypes(). Defaults to "mldsa44".
	// Changing it rolls over the account's key on next startup, keeping the account.
	KeyType string
}
