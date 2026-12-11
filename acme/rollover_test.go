package acme

import (
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	legoAcme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/lego"

	"github.com/letsencrypt/test-certs-site/config"
	"github.com/letsencrypt/test-certs-site/storage"
)

// fakeKeyChangeCA is a minimal ACME server: a directory, nonces, and a keyChange endpoint
// that accepts or refuses every request.
func fakeKeyChangeCA(t *testing.T, accept bool) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	mux.HandleFunc("GET /dir", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   server.URL + "/nonce",
			"newAccount": server.URL + "/account",
			"newOrder":   server.URL + "/order",
			"revokeCert": server.URL + "/revoke",
			"keyChange":  server.URL + "/key-change",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /key-change", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
		if accept {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))

			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"no rollover for you"}`))
	})

	return server
}

// rolloverSetup returns a config wanting an ML-DSA-44 account key, empty storage, a registered
// user with a P-256 key, and a lego client for it, all against a fake CA.
func rolloverSetup(t *testing.T, accept bool) (*config.Config, *storage.Storage, *legoUser, *lego.Client) {
	t.Helper()

	server := fakeKeyChangeCA(t, accept)

	cfg := &config.Config{ACME: config.ACME{Directory: server.URL + "/dir", KeyType: config.KeyTypeMLDSA44}}

	store, err := storage.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	oldKey, err := storage.GenerateKey(config.KeyTypeP256)
	if err != nil {
		t.Fatal(err)
	}

	user := &legoUser{
		reg: &legoAcme.ExtendedAccount{Location: server.URL + "/account/1"},
		key: oldKey,
	}

	client, err := newClient(user, cfg.ACME.Directory, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	return cfg, store, user, client
}

func TestRollover(t *testing.T) {
	t.Parallel()

	cfg, store, user, client := rolloverSetup(t, true)

	err := rollover(t.Context(), user, client, cfg, store, config.KeyTypeP256)
	if err != nil {
		t.Fatal(err)
	}

	if got := storage.KeyTypeOf(user.key.Public()); got != config.KeyTypeMLDSA44 {
		t.Fatalf("in-use key is %q after rollover, want mldsa44", got)
	}

	uri, storedKey, err := store.ReadACME(cfg.ACME.Directory)
	if err != nil {
		t.Fatal(err)
	}

	if uri != user.reg.Location {
		t.Fatalf("stored account URI %q, want %q", uri, user.reg.Location)
	}

	pub, ok := storedKey.Public().(interface{ Equal(x crypto.PublicKey) bool })
	if !ok || !pub.Equal(user.key.Public()) {
		t.Fatal("stored key is not the rolled over key")
	}
}

// TestRolloverRefused checks a CA refusing rollover isn't fatal, and leaves the old key in use.
func TestRolloverRefused(t *testing.T) {
	t.Parallel()

	cfg, store, user, client := rolloverSetup(t, false)
	oldKey := user.key

	err := rollover(t.Context(), user, client, cfg, store, config.KeyTypeP256)
	if err != nil {
		t.Fatalf("refused rollover should not be fatal, got %v", err)
	}

	if user.key != oldKey {
		t.Fatal("refused rollover replaced the in-use key")
	}

	_, _, err = store.ReadACME(cfg.ACME.Directory)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused rollover stored an account: %v", err)
	}
}
