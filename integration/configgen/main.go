// Package main generates the integration test's test-certs-site config by
// fetching Pebble's root CA certificate from its management API and writing
// out a config that uses it as the trust anchor.
//
// Pebble generates a fresh root on every startup, and test-certs-site
// requires the chain it receives to terminate at the configured trust anchor.
// This helper bridges those two facts.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/letsencrypt/test-certs-site/config"
)

const (
	httpTimeout    = 10 * time.Second
	configFileMode = 0o644
)

func main() {
	rootsURL := flag.String("roots-url", "https://localhost:15000/roots/0",
		"Pebble management API URL for the root certificate")
	outputPath := flag.String("output", "integration/test-certs-site-config.json",
		"Path to write the generated config")
	timeout := flag.Duration("timeout", time.Minute,
		"How long to wait for Pebble to start responding")
	flag.Parse()

	err := run(*rootsURL, *outputPath, *timeout)
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func run(rootsURL, outputPath string, timeout time.Duration) error {
	// Don't validate Pebble's cert, so we can avoid hardcoding its test root
	client := &http.Client{
		Timeout: httpTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // Test-only fixture
		},
	}

	root, err := fetchRoot(client, rootsURL, timeout)
	if err != nil {
		return fmt.Errorf("fetching pebble root: %w", err)
	}

	// Written alongside the config, which is where test-certs-site mounts it.
	anchorPath := filepath.Join(filepath.Dir(outputPath), "trust-anchor.pem")

	err = os.WriteFile(anchorPath, root, configFileMode)
	if err != nil {
		return fmt.Errorf("writing trust anchor: %w", err)
	}

	slog.Info("wrote pebble root", slog.String("path", anchorPath))

	cfg := config.Config{
		ListenAddr: ":5001",
		DebugAddr:  ":9001",
		Sites: []config.Site{
			{
				TrustAnchor: anchorPath,
				KeyType:     config.KeyTypeP256,
				Domains: config.Domains{
					Valid:   "valid.localhost",
					Expired: "expired.localhost",
					Revoked: "revoked.localhost",
				},
			},
		},
		ACME: config.ACME{
			Directory:            "https://pebble:14000/dir",
			TermsOfServiceAgreed: true,
		},
		DataDir:          "/data",
		LogDebug:         true,
		RevokeDelay:      config.Duration(time.Second),
		CRLCheckInterval: config.Duration(time.Second),
	}

	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	err = os.WriteFile(outputPath, append(body, '\n'), configFileMode)
	if err != nil {
		return fmt.Errorf("writing config: %w", err)
	}

	slog.Info("wrote config", slog.String("path", outputPath))

	return nil
}

// fetchRoot returns Pebble's root certificate as PEM, retrying until Pebble is up.
func fetchRoot(client *http.Client, url string, timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error

	for time.Now().Before(deadline) {
		root, err := tryFetch(client, url)
		if err == nil {
			return root, nil
		}
		lastErr = err
		slog.Info("pebble not ready, retrying", slog.String("error", err.Error()))
		time.Sleep(time.Second)
	}

	return nil, fmt.Errorf("timed out after %s: %w", timeout, lastErr)
}

func tryFetch(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url) //nolint:noctx // Short-lived helper
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading body: %w", err)
	}

	return body, nil
}
