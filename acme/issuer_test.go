package acme

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

const leafDomain = "leaf.example"

// signCert generates a key, signs a cert with the parent (or self-signs if
// parent is nil), and returns the parsed cert plus its private key.
func signCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer := parentKey
	signedBy := parent
	if signer == nil {
		signer = key
		signedBy = tmpl
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signedBy, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return cert, key
}

func encodeChain(t *testing.T, chain ...*x509.Certificate) []byte {
	t.Helper()

	var buf bytes.Buffer
	for _, cert := range chain {
		err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		if err != nil {
			t.Fatal(err)
		}
	}

	return buf.Bytes()
}

// caTemplate returns a template for a CA certificate.
func caTemplate(serial int64, commonName string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

func TestVerifyTrustAnchor(t *testing.T) {
	t.Parallel()

	const rootCN = "Root YE"

	root, rootKey := signCert(t, caTemplate(1, rootCN), nil, nil)
	intermediate, intermediateKey := signCert(t, caTemplate(2, "Test Intermediate"), root, rootKey)
	leaf, _ := signCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: leafDomain},
		NotBefore:    intermediate.NotBefore,
		NotAfter:     intermediate.NotAfter,
		DNSNames:     []string{leafDomain},
	}, intermediate, intermediateKey)

	// A different root with an identical name must not be accepted.
	impostor, _ := signCert(t, caTemplate(1, rootCN), nil, nil)

	// The chain must end directly at the anchor, not merely contain a path
	// to it: this is what tells a cross-signed chain from the default one.
	otherRoot, otherKey := signCert(t, caTemplate(10, "Root X2"), nil, nil)

	// The default root's name and key, signed by the other root.
	crossDER, err := x509.CreateCertificate(rand.Reader, caTemplate(11, rootCN), otherRoot, root.PublicKey, otherKey)
	if err != nil {
		t.Fatal(err)
	}

	cross, err := x509.ParseCertificate(crossDER)
	if err != nil {
		t.Fatal(err)
	}

	defaultChain := encodeChain(t, leaf, intermediate)
	crossChain := encodeChain(t, leaf, intermediate, cross)

	for _, tc := range []struct {
		name   string
		bundle []byte
		anchor *x509.Certificate
		domain string
		ok     bool
	}{
		{"default chain, default root", defaultChain, root, leafDomain, true},
		{"cross-signed chain, cross-signing root", crossChain, otherRoot, leafDomain, true},
		{"cross-signed chain, default root", crossChain, root, leafDomain, false},
		{"default chain, cross-signing root", defaultChain, otherRoot, leafDomain, false},
		{"anchor with matching name but different key", defaultChain, impostor, leafDomain, false},
		{"anchor in the middle of the chain", defaultChain, intermediate, leafDomain, false},
		{"root included in the served chain", encodeChain(t, leaf, intermediate, root), root, leafDomain, false},
		{"leaf not issued by the anchor", encodeChain(t, leaf), root, leafDomain, false},
		{"misordered chain", encodeChain(t, intermediate, leaf), root, leafDomain, false},
		{"wrong domain", defaultChain, root, "other.example", false},
		{"empty bundle", nil, root, leafDomain, false},
	} {
		err := verifyTrustAnchor(tc.bundle, tc.anchor, tc.domain)
		if tc.ok && err != nil {
			t.Errorf("%s: should verify, got: %v", tc.name, err)
		}

		if !tc.ok && err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}
