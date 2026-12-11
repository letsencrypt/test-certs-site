// Package acme handles issuing certificates via ACME
package acme

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net/http"
	"time"

	legoAcme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/registration"

	"github.com/letsencrypt/test-certs-site/certs"
	"github.com/letsencrypt/test-certs-site/config"
	"github.com/letsencrypt/test-certs-site/scheduler"
	"github.com/letsencrypt/test-certs-site/storage"
)

// legoUser implements lego's registration.User interface.
type legoUser struct {
	reg *legoAcme.ExtendedAccount
	key crypto.Signer
}

func (u *legoUser) GetEmail() string {
	return ""
}

func (u *legoUser) GetRegistration() *legoAcme.ExtendedAccount {
	return u.reg
}

func (u *legoUser) GetPrivateKey() crypto.Signer {
	return u.key
}

func setupLego(ctx context.Context, cfg *config.Config, store *storage.Storage) (*lego.Client, error) {
	// Lego logs through its own slog default, so point it at ours.
	log.SetDefault(slog.Default())

	if user := loadAccount(cfg, store); user != nil {
		client, err := useAccount(ctx, user, cfg, store)
		if !errors.Is(err, errAccountUnknown) {
			return client, err
		}
		// The CA doesn't know about this account, so register a new one.
	}

	return registerNew(ctx, cfg, store)
}

// errAccountUnknown is returned by useAccount when the CA doesn't know the stored account.
var errAccountUnknown = errors.New("ACME account unknown to CA")

// useAccount returns a client for a stored account, rolling its key over if it isn't the configured
// type. It returns errAccountUnknown if the CA doesn't know the account.
func useAccount(ctx context.Context, user *legoUser, cfg *config.Config, store *storage.Storage) (*lego.Client, error) {
	client, err := newClient(user, cfg.ACME.Directory, nil)
	if err != nil {
		return nil, err
	}

	if !checkRegistration(ctx, user, client, cfg) {
		return nil, errAccountUnknown
	}

	storedType := storage.KeyTypeOf(user.key.Public())
	if storedType != cfg.ACME.KeyType {
		err = rollover(ctx, user, client, cfg, store, storedType)
		if err != nil {
			return nil, err
		}
	}

	return client, nil
}

// loadAccount returns the stored ACME account, or nil if there isn't one.
func loadAccount(cfg *config.Config, store *storage.Storage) *legoUser {
	accountURI, key, err := store.ReadACME(cfg.ACME.Directory)
	if err != nil {
		return nil
	}

	slog.Info("Loaded ACME account", slog.String("directory", cfg.ACME.Directory), slog.String("User", accountURI))

	return &legoUser{
		reg: &legoAcme.ExtendedAccount{
			Location: accountURI,
		},
		key: key,
	}
}

// registerNew registers and stores a new ACME account, with a key of the configured type.
func registerNew(ctx context.Context, cfg *config.Config, store *storage.Storage) (*lego.Client, error) {
	key, err := storage.GenerateKey(cfg.ACME.KeyType)
	if err != nil {
		return nil, err
	}

	user := &legoUser{key: key}

	client, err := newClient(user, cfg.ACME.Directory, nil)
	if err != nil {
		return nil, err
	}

	err = register(ctx, user, client, cfg, store)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// rollover changes a registered account's key from oldType to a new one of the configured type
// (RFC 8555 section 7.3.5), keeping the account itself. If the CA refuses, the old key stays in use
// and rollover is retried on next start.
func rollover(ctx context.Context, user *legoUser, client *lego.Client, cfg *config.Config, store *storage.Storage, oldType string) error {
	newKey, err := storage.GenerateKey(cfg.ACME.KeyType)
	if err != nil {
		return err
	}

	err = client.Registration.KeyRollover(ctx, newKey)
	if err != nil {
		slog.Error("ACME account key rollover failed, continuing with existing key",
			slog.String("directory", cfg.ACME.Directory),
			slog.String("accountURI", user.reg.Location),
			slog.String("from", oldType),
			slog.String("to", cfg.ACME.KeyType),
			slogErr(err))

		return nil
	}

	// The CA now only accepts the new key, so it must be persisted.
	user.key = newKey
	err = store.StoreACME(cfg.ACME.Directory, user.reg.Location, newKey)
	if err != nil {
		return fmt.Errorf("storing rolled over ACME account key: %w", err)
	}

	slog.Info("Rolled over ACME account key",
		slog.String("directory", cfg.ACME.Directory),
		slog.String("accountURI", user.reg.Location),
		slog.String("from", oldType),
		slog.String("to", cfg.ACME.KeyType))

	return nil
}

// newClient makes a lego client for user. httpClient may be nil, to use lego's default.
func newClient(user *legoUser, directory string, httpClient *http.Client) (*lego.Client, error) {
	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = directory
	legoCfg.UserAgent = "test-certs-site/1.0"
	if httpClient != nil {
		legoCfg.HTTPClient = httpClient
	}

	return lego.NewClient(legoCfg)
}

func register(ctx context.Context, user *legoUser, client *lego.Client, cfg *config.Config, store *storage.Storage) error {
	reg, err := client.Registration.Register(ctx, registration.RegisterOptions{
		TermsOfServiceAgreed: cfg.ACME.TermsOfServiceAgreed,
	})
	if err != nil {
		return err
	}
	user.reg = reg

	err = store.StoreACME(cfg.ACME.Directory, reg.Location, user.key)
	if err != nil {
		return err
	}

	slog.Info("Created new ACME account", slog.String("directory", cfg.ACME.Directory), slog.String("User", user.reg.Location))

	return nil
}

// checkRegistration calls the ACME server to see if this account exists.
func checkRegistration(ctx context.Context, user *legoUser, client *lego.Client, cfg *config.Config) bool {
	_, queryErr := client.Registration.QueryRegistration(ctx)
	if queryErr != nil {
		var prob *legoAcme.ProblemDetails
		if errors.As(queryErr, &prob) && prob.Type == "urn:ietf:params:acme:error:accountDoesNotExist" {
			// Account is missing from the server.
			slog.Warn("ACME account missing from server, registering new account",
				slog.String("directory", cfg.ACME.Directory),
				slog.String("accountURI", user.reg.Location))
		} else {
			slog.Warn("Got unexpected error while querying ACME account",
				slog.String("directory", cfg.ACME.Directory),
				slogErr(queryErr))
		}

		return false
	}

	slog.Info("Existing ACME account found", slog.String("accountURI", user.reg.Location))

	return true
}

// New sets up the ACME client, registering it with the ACME server if one isn't present.
func New(ctx context.Context, cfg *config.Config, store *storage.Storage, schedule *scheduler.Schedule, manager *certs.CertManager) error {
	// Load trust anchors so that we validate before performing CA operations.
	trustAnchors, err := loadTrustAnchors(cfg.Sites)
	if err != nil {
		return err
	}

	client, err := setupLego(ctx, cfg, store)
	if err != nil {
		return err
	}

	crlClient := &http.Client{
		Timeout: time.Minute,
	}

	crlCheckInterval := time.Duration(cfg.CRLCheckInterval)
	if crlCheckInterval == 0 {
		// An hour is a reasonable approximation of how long it might take for a new CRL to be issued.
		crlCheckInterval = time.Hour
	}

	revokeDelay := time.Duration(cfg.RevokeDelay)
	if revokeDelay == 0 {
		// 25 hours is long enough for CRLite and Windows CRL caches, including 1h backdating.
		revokeDelay = 25 * time.Hour //nolint:mnd
	}

	for _, site := range cfg.Sites {
		for domain, c := range map[string]checker{
			site.Domains.Valid: &valid{
				ari:    client.Certificate,
				logger: slog.With(slog.String("domain", site.Domains.Valid)),
			},
			site.Domains.Revoked: &revoked{
				http:          crlClient,
				logger:        slog.With(slog.String("domain", site.Domains.Revoked)),
				checkInterval: crlCheckInterval,
				delay:         revokeDelay,
			},
			site.Domains.Expired: expired{},
		} {
			i := issuer{
				checker: c,

				domain:      domain,
				keyType:     site.KeyType,
				profile:     site.Profile,
				trustAnchor: trustAnchors[site.TrustAnchor],

				client:   client,
				logger:   slog.With(slog.String("domain", domain)),
				manager:  manager,
				schedule: schedule,
				store:    store,
			}

			// Start each issuer within the next minute, spread out so they don't all run together
			delay := time.Duration(mathrand.Int64N(int64(time.Minute))) //nolint:gosec // Not security-sensitive use
			schedule.RunIn(delay, i.start)
		}
	}

	return client.Challenge.SetTLSALPN01Provider(manager)
}

// loadTrustAnchors loads the trust anchor of each site, keyed by its path.
func loadTrustAnchors(sites []config.Site) (map[string]*x509.Certificate, error) {
	anchors := make(map[string]*x509.Certificate, len(sites))

	var errs []error
	for _, site := range sites {
		if _, ok := anchors[site.TrustAnchor]; ok {
			continue
		}

		anchor, err := site.LoadTrustAnchor()
		if err != nil {
			errs = append(errs, err)

			continue
		}

		anchors[site.TrustAnchor] = anchor
	}

	return anchors, errors.Join(errs...)
}
