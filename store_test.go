package tuf_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/git-pkgs/tuf"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type record struct{ repository, role string }

// memStore is a Store in memory with injectable failures.
type memStore struct {
	mu         sync.Mutex
	records    map[record][]byte
	loadErr    map[string]error
	persistErr map[string]error
	persists   []record
}

func newMemStore() *memStore {
	return &memStore{records: map[record][]byte{}, loadErr: map[string]error{}, persistErr: map[string]error{}}
}

func (s *memStore) Load(_ context.Context, repository, role string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadErr[role]; err != nil {
		return nil, err
	}
	data, ok := s.records[record{repository, role}]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (s *memStore) Persist(_ context.Context, repository, role string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.persistErr[role]; err != nil {
		return err
	}
	s.records[record{repository, role}] = append([]byte(nil), data...)
	s.persists = append(s.persists, record{repository, role})
	return nil
}

func (s *memStore) repositories() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := map[string]bool{}
	for r := range s.records {
		ids[r.repository] = true
	}
	return ids
}

func (f fixture) openWith(t *testing.T, store tuf.Store) *tuf.Repository {
	t.Helper()
	repo, err := tuf.NewWithStore(f.server.URL, f.root, store, f.server.Client())
	check(t, err)
	return repo
}

func TestStoreVerifiesAndResumesAcrossRepositories(t *testing.T) {
	data := []byte("signed")
	f := newFixture(t, data)
	store := newMemStore()
	ctx := t.Context()

	check(t, f.openWith(t, store).Verify(ctx, targetName, data))
	if len(store.repositories()) != 1 {
		t.Fatalf("records for %d repositories, want 1", len(store.repositories()))
	}
	for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
		found := false
		for r := range store.records {
			found = found || r.role == role
		}
		if !found {
			t.Errorf("no record stored for %s", role)
		}
	}
	check(t, f.openWith(t, store).Verify(ctx, targetName, data))

	f.write(t, "timestamp.json", sign(t, f.signer, metadata.Timestamp(time.Now().Add(time.Hour))))
	if err := f.openWith(t, store).Verify(ctx, targetName, data); err == nil {
		t.Fatal("accepted a timestamp rollback after reopening on the same store")
	}
	if err := f.openWith(t, newMemStore()).Verify(ctx, targetName, data); err != nil {
		t.Fatalf("a fresh store has no history to roll back from, got %v", err)
	}
}

func TestStoreResumesARotatedRoot(t *testing.T) {
	data := []byte("signed")
	f := newFixture(t, data)
	expiry := time.Now().Add(time.Hour)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	newKey, err := metadata.KeyFromPublicKey(pub)
	check(t, err)
	newSigner, err := signature.LoadSigner(priv, crypto.Hash(0))
	check(t, err)
	oldPub, err := f.signer.PublicKey()
	check(t, err)
	oldKey, err := metadata.KeyFromPublicKey(oldPub)
	check(t, err)

	// Root 2 moves the timestamp role to a new key; only it can sign a valid timestamp now.
	root2 := metadata.Root(expiry)
	root2.Signed.Version = 2
	root2.Signed.ConsistentSnapshot = false
	for _, role := range []string{"root", "snapshot", "targets"} {
		check(t, root2.Signed.AddKey(oldKey, role))
	}
	check(t, root2.Signed.AddKey(newKey, "timestamp"))
	f.write(t, "2.root.json", sign(t, f.signer, root2))
	ts := metadata.Timestamp(expiry)
	ts.Signed.Version = 2
	f.write(t, "timestamp.json", sign(t, newSigner, ts))

	store := newMemStore()
	ctx := t.Context()
	check(t, f.openWith(t, store).Verify(ctx, targetName, data))

	// The rotation is no longer served, so only the stored root 2 can verify this timestamp.
	check(t, os.Remove(filepath.Join(f.files, "2.root.json")))
	check(t, f.openWith(t, store).Verify(ctx, targetName, data))
	if err := f.openWith(t, newMemStore()).Verify(ctx, targetName, data); err == nil {
		t.Fatal("verified without the rotated root, so the test does not exercise the store")
	}
}

func TestStoreKeepsRepositoriesApart(t *testing.T) {
	store := newMemStore()
	a, b := newFixture(t, []byte("a")), newFixture(t, []byte("b"))
	ctx := t.Context()
	check(t, a.openWith(t, store).Verify(ctx, targetName, []byte("a")))
	check(t, b.openWith(t, store).Verify(ctx, targetName, []byte("b")))
	if len(store.repositories()) != 2 {
		t.Fatalf("records for %d repositories, want 2", len(store.repositories()))
	}
	if err := a.openWith(t, store).Verify(ctx, targetName, []byte("b")); err == nil {
		t.Fatal("a repository accepted another repository's target")
	}
}

func TestStoreFailuresAreNotTreatedAsEmpty(t *testing.T) {
	data := []byte("signed")
	f := newFixture(t, data)
	store := newMemStore()
	ctx := t.Context()
	check(t, f.openWith(t, store).Verify(ctx, targetName, data))

	boom := errors.New("storage unavailable")
	for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
		store.loadErr[role] = boom
		if err := f.openWith(t, store).Verify(ctx, targetName, data); !errors.Is(err, boom) {
			t.Errorf("a failed read of %s returned %v, want the storage error", role, err)
		}
		delete(store.loadErr, role)
	}
	check(t, f.openWith(t, store).Verify(ctx, targetName, data))

	store.loadErr["timestamp"] = fs.ErrNotExist
	check(t, f.openWith(t, store).Verify(ctx, targetName, data))
}

func TestStoreInterruptedWritesFailTheCall(t *testing.T) {
	data := []byte("signed")
	f := newFixture(t, data)
	ctx := t.Context()
	boom := errors.New("write interrupted")
	roles := []string{"root", "timestamp", "snapshot", "targets"}

	for i, role := range roles {
		t.Run(role, func(t *testing.T) {
			store := newMemStore()
			store.persistErr[role] = boom
			if err := f.openWith(t, store).Verify(ctx, targetName, data); !errors.Is(err, boom) {
				t.Fatalf("a failed write of %s returned %v, want the storage error", role, err)
			}
			// Roles persisted before the failure stay; the failed one and later ones are absent.
			for j, other := range roles {
				found := false
				for r := range store.records {
					found = found || r.role == other
				}
				if found != (j < i) {
					t.Errorf("after a failed write of %s, %s stored = %v, want %v", role, other, found, j < i)
				}
			}
			// Retrying against the same, partly written store succeeds once the failure clears.
			delete(store.persistErr, role)
			check(t, f.openWith(t, store).Verify(ctx, targetName, data))
		})
	}
}

func TestStoreDownloadLeavesNoFilesBehind(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	t.Setenv("TMPDIR", tmp)
	data := []byte("signed")
	f := newFixture(t, data)

	got, err := f.openWith(t, newMemStore()).Download(t.Context(), targetName)
	check(t, err)
	if string(got) != string(data) {
		t.Fatalf("downloaded %q", got)
	}
	entries, err := os.ReadDir(tmp)
	check(t, err)
	if len(entries) != 0 {
		t.Fatalf("left %d entries in the temporary directory", len(entries))
	}
}

func TestNewWithStoreValidatesArguments(t *testing.T) {
	root := []byte("{}")
	if _, err := tuf.NewWithStore("https://example.com/metadata", root, nil, nil); err == nil {
		t.Error("accepted a nil store")
	}
	if _, err := tuf.NewWithStore("ftp://example.com", root, newMemStore(), nil); err == nil {
		t.Error("accepted a non-HTTP URL")
	}
	if _, err := tuf.NewWithStore("https://example.com/metadata", nil, newMemStore(), nil); err == nil {
		t.Error("accepted an empty root")
	}
}
