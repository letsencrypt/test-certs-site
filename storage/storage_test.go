package storage

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"testing"

	"github.com/letsencrypt/test-certs-site/config"
)

// TestStorage goes through the expected storage lifecycle.
func TestStorage(t *testing.T) {
	t.Parallel()

	storage, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	const domain = "interesting.salad"

	// Go through the lifecycle once per key type, reusing the same domain
	for _, keyType := range config.KeyTypes() {
		key, err := storage.StoreNextKey(domain, keyType)
		if err != nil {
			t.Fatal(err)
		}

		// Outside of tests, this would come from a CA:
		certs := testCert(t, domain, key)

		err = storage.StoreNextCert(domain, certs)
		if err != nil {
			t.Fatal(err)
		}

		_, err = storage.ReadNext(domain)
		if err != nil {
			t.Fatal(err)
		}

		// A real user of the storage package would validate the certs here.
		// Eg, checking if they're expired or revoked.

		_, err = storage.TakeNext(domain)
		if err != nil {
			t.Fatal(err)
		}

		current, err := storage.ReadCurrent(domain)
		if err != nil {
			t.Fatal(err)
		}

		if current.Leaf.DNSNames[0] != domain {
			t.Fatalf("Expected %s DNS SAN", domain)
		}
	}
}

// testCert returns a test self-signed cert for the given key.
func testCert(t *testing.T, domain string, key crypto.Signer) []byte {
	t.Helper()

	// Create a certificate template
	template := x509.Certificate{
		DNSNames: []string{domain},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create certificate: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})
}

func TestAccountStorage(t *testing.T) {
	t.Parallel()

	storage, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	dir := "https://acme-v100.api.banana/directory"

	_, _, err = storage.ReadACME(dir)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Expected os.ErrNotExist, got %v", err)
	}

	// Same directory each time, so each store overwrites the last
	for _, keyType := range config.KeyTypes() {
		testAccountRoundTrip(t, storage, dir, keyType)
	}
}

func testAccountRoundTrip(t *testing.T, storage *Storage, dir, keyType string) {
	t.Helper()

	key, err := GenerateKey(keyType)
	if err != nil {
		t.Fatal(err)
	}

	uri := "https://acme-v100.api.banana/account/" + keyType
	err = storage.StoreACME(dir, uri, key)
	if err != nil {
		t.Fatal(err)
	}

	acct, signer, err := storage.ReadACME(dir)
	if err != nil {
		t.Fatal(err)
	}

	if acct != uri {
		t.Fatalf("Expected %s URI, got %s", uri, acct)
	}

	if got := KeyTypeOf(signer.Public()); got != keyType {
		t.Fatalf("KeyTypeOf: got %q, want %q", got, keyType)
	}

	// Every supported key type's public key has an Equal method
	pub, ok := signer.Public().(interface{ Equal(x crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		t.Fatalf("%s: reloaded key does not match", keyType)
	}
}

// TestParseLegacyAccountKey checks account keys stored as SEC 1 EC keys, by older versions, still parse.
func TestParseLegacyAccountKey(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := parseAccountKey(der)
	if err != nil {
		t.Fatal(err)
	}

	if !key.PublicKey.Equal(signer.Public()) {
		t.Fatalf("Parsed key does not match")
	}
}
