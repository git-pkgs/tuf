package tuf

import (
	"context"
	"errors"
	"net/http"
)

// Store keeps the trusted metadata a [Repository] accepts, so a service whose
// state lives in a database or object storage needs no local directory for it.
//
// repository identifies one trusted repository: it is derived from the
// metadata URL, or the identity given to [WithIdentity], and the initial root,
// so a Store can serve several repositories without their records mixing. role
// is a TUF role name used as an opaque key; a delegated role's name can contain
// "/" or "..", so a Store backed by file paths or hierarchical keys must encode
// it.
//
// Load returns an error matching [io/fs.ErrNotExist] for a record that was never
// stored. Any other error is a storage failure and aborts the call that needed
// it: treating it as an empty store could discard rollback protection.
// Persist must make the record durable, and must not leave a partial record
// behind if it fails. A Repository serializes its own calls only. Repository
// values that share records, whether in one process or several, must serialize
// refreshes themselves: a slower refresh can Persist an older timestamp or root
// over a newer one, which lowers the version that rollback checks compare against.
type Store interface {
	Load(ctx context.Context, repository, role string) ([]byte, error)
	Persist(ctx context.Context, repository, role string, data []byte) error
}

// NewWithStore is like [New] but keeps trusted metadata in store instead of a
// directory, including the root as it rotates. [Repository.Verify] needs no
// files. [Repository.Download] still has go-tuf write the target to disk, so it
// uses a temporary directory that is removed before it returns.
func NewWithStore(baseURL string, root []byte, store Store, client *http.Client, opts ...Option) (*Repository, error) {
	if store == nil {
		return nil, errors.New("metadata store required")
	}
	cfg, id, err := newConfig(baseURL, root, client, opts)
	if err != nil {
		return nil, err
	}
	cfg.MetadataStore = scopedStore{store: store, repository: id}
	return &Repository{cfg: cfg}, nil
}

// scopedStore binds a Store to one repository for go-tuf's two-argument interface.
type scopedStore struct {
	store      Store
	repository string
}

func (s scopedStore) Load(ctx context.Context, role string) ([]byte, error) {
	return s.store.Load(ctx, s.repository, role)
}

func (s scopedStore) Persist(ctx context.Context, role string, data []byte) error {
	return s.store.Persist(ctx, s.repository, role, data)
}
