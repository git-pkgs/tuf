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
// Use one Repository per directory and upstream at a time.
func New(baseURL string, root []byte, dir string, client *http.Client) (*Repository, error) {
	if dir == "" {
		return nil, errors.New("trusted root and state directory required")
	}
	cfg, id, err := newConfig(baseURL, root, client)
	if err != nil {
		return nil, err
	}
	state := filepath.Join(dir, id)
	cfg.LocalMetadataDir = filepath.Join(state, "metadata")
	cfg.LocalTargetsDir = filepath.Join(state, "targets")
	return &Repository{cfg: cfg}, nil
}

// The returned id names the repository's state: it changes with the metadata
// URL or the initial root.
func newConfig(baseURL string, root []byte, client *http.Client) (*config.UpdaterConfig, string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", errors.New("invalid TUF metadata URL")
	}
	if len(root) == 0 {
		return nil, "", errors.New("trusted root required")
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
	return cfg, fmt.Sprintf("%x", sha256.Sum256(append([]byte(baseURL+"\x00"), root...))), nil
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
