// Package testcerts provides certificate helpers for tests.
package testcerts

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
	"testing"

	"github.com/letsencrypt/boulder/core/reloid"
)

const (
	// relativeOIDTag is the ASN.1 universal tag for RELATIVE-OID.
	relativeOIDTag = 13

	// fileMode is the permission for trust anchor files written by tests.
	fileMode = 0o600
)

// MTCASubject returns the subject of a merkle tree CA with the given trust
// anchor ID. A merkle tree CA is named only by a trust anchor ID: a
// RELATIVE-OID (tag 13).
func MTCASubject(t *testing.T, trustAnchorID string) pkix.Name {
	t.Helper()

	id, err := reloid.FromString(trustAnchorID)
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Name{
		ExtraNames: []pkix.AttributeTypeAndValue{{
			Type:  asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3},
			Value: asn1.RawValue{Tag: relativeOIDTag, Bytes: id.Bytes()},
		}},
	}
}

// SelfSigned returns a self-signed certificate with the given subject.
func SelfSigned(t *testing.T, subject pkix.Name) *x509.Certificate {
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

// WriteTrustAnchor writes a self-signed certificate with the given subject to
// path as PEM, returning path.
func WriteTrustAnchor(t *testing.T, path string, subject pkix.Name) string {
	t.Helper()

	block := &pem.Block{Type: "CERTIFICATE", Bytes: SelfSigned(t, subject).Raw}

	err := os.WriteFile(path, pem.EncodeToMemory(block), fileMode)
	if err != nil {
		t.Fatal(err)
	}

	return path
}
