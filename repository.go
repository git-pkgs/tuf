package tuf

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

// Repository serializes updates to one repository's trusted metadata.
type Repository struct {
	mu  sync.Mutex
	cfg *config.UpdaterConfig
}

// New requires an independently trusted root and a private, persistent directory.
// Use one Repository per directory and upstream at a time, unless [WithIdentity]
// lets several upstreams share one history, in which case they must not refresh
// at the same time.
func New(baseURL string, root []byte, dir string, client *http.Client, opts ...Option) (*Repository, error) {
	if dir == "" {
		return nil, errors.New("trusted root and state directory required")
	}
	cfg, id, err := newConfig(baseURL, root, client, opts)
	if err != nil {
		return nil, err
	}
	state := filepath.Join(dir, id)
	cfg.LocalMetadataDir = filepath.Join(state, "metadata")
	cfg.LocalTargetsDir = filepath.Join(state, "targets")
	return &Repository{cfg: cfg}, nil
}

// Option changes how [New] and [NewWithStore] name a repository's state.
type Option func(*options) error

type options struct{ identity string }

// WithIdentity names the trusted repository separately from the URL it is
// downloaded from, so a client that moves between endpoints serving the same
// signed repository, such as a mirror and the original registry, keeps one
// rollback history instead of starting a new one at each URL.
//
// The state is keyed by the identity and the initial root together, so the
// identity only matters alongside the root the caller trusts. A different
// initial root under the same identity gets its own, separate state: that
// keeps unrelated repositories apart, and it also means that passing a newer
// root after a verified rotation starts a new history anchored at that root,
// with no memory of the metadata versions seen before. Callers that rotate
// should keep passing the original root, which [Repository] follows forward
// from the stored chain.
//
// The default identity is the metadata URL, which keeps the key of a caller
// that sets no identity unchanged. An empty identity selects the default. An
// identity with a control character is rejected. Repositories that share an
// identity and root share state, so they must not refresh concurrently.
func WithIdentity(identity string) Option {
	return func(o *options) error {
		for _, r := range identity {
			if r < 0x20 || r == 0x7f {
				return errors.New("repository identity must not contain control characters")
			}
		}
		if identity != "" {
			o.identity = identity
		}
		return nil
	}
}

// The returned id names the repository's state: it changes with the identity,
// which is the metadata URL unless set with [WithIdentity], or the initial root.
func newConfig(baseURL string, root []byte, client *http.Client, opts []Option) (*config.UpdaterConfig, string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", errors.New("invalid TUF metadata URL")
	}
	if len(root) == 0 {
		return nil, "", errors.New("trusted root required")
	}
	settings := options{identity: baseURL}
	for _, opt := range opts {
		if err := opt(&settings); err != nil {
			return nil, "", err
		}
	}
	cfg, err := config.New(baseURL, append([]byte(nil), root...))
	if err != nil {
		return nil, "", err
	}
	if client != nil {
		if err := cfg.SetDefaultFetcherHTTPClient(client); err != nil {
			return nil, "", err
		}
	}
	return cfg, fmt.Sprintf("%x", sha256.Sum256(append([]byte(settings.identity+"\x00"), root...))), nil
}

func (r *Repository) refresh(ctx context.Context) (*updater.Updater, error) {
	cfg := *r.cfg
	if cfg.MetadataStore == nil {
		// Resume root rotation at the most recent verified root.
		root, err := os.ReadFile(filepath.Join(cfg.LocalMetadataDir, "root.json"))
		if err == nil {
			cfg.LocalTrustedRoot = root
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	u, err := updater.NewContext(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	if err := u.RefreshContext(ctx); err != nil {
		return nil, err
	}
	return u, nil
}

// Download refreshes metadata and verifies a file under the repository's targets/ URL.
func (r *Repository) Download(ctx context.Context, name string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var file string
	if r.cfg.MetadataStore != nil {
		// go-tuf writes a downloaded target to a file; keep it out of the caller's way.
		dir, err := os.MkdirTemp("", "tuf-targets-")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		file = filepath.Join(dir, "target")
	}
	u, err := r.refresh(ctx)
	if err != nil {
		return nil, err
	}
	target, err := u.GetTargetInfoContext(ctx, name)
	if err != nil {
		return nil, err
	}
	_, data, err := u.DownloadTargetContext(ctx, target, file, "")
	if err != nil {
		return nil, err
	}
	return data, nil
}

// Verify checks bytes obtained separately against a current target.
func (r *Repository) Verify(ctx context.Context, name string, data []byte) error {
	target, err := r.targetInfo(ctx, name)
	if err != nil {
		return err
	}
	return target.VerifyLengthHashes(data)
}

// Target refreshes metadata and returns the authenticated description of a
// file under the repository's targets/ URL, to verify a download against with
// [Target.Verify]. The description is a copy, so a later refresh cannot change it.
func (r *Repository) Target(ctx context.Context, name string) (*Target, error) {
	target, err := r.targetInfo(ctx, name)
	if err != nil {
		return nil, err
	}
	return newTarget(name, target)
}

func (r *Repository) targetInfo(ctx context.Context, name string) (*metadata.TargetFiles, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, err := r.refresh(ctx)
	if err != nil {
		return nil, err
	}
	return u.GetTargetInfoContext(ctx, name)
}
