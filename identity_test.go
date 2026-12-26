package tuf_test

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/git-pkgs/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// mirror serves a copy of f's repository from another URL, with its own timestamp.
func (f fixture) mirror(t *testing.T, timestampVersion int64) fixture {
	t.Helper()
	m := fixture{files: t.TempDir(), state: f.state, root: f.root, signer: f.signer}
	check(t, os.CopyFS(m.files, os.DirFS(f.files)))
	m.writeTimestamp(t, timestampVersion)
	m.server = httptest.NewServer(http.FileServer(http.Dir(m.files)))
	t.Cleanup(m.server.Close)
	return m
}

func (f fixture) writeTimestamp(t *testing.T, version int64) {
	t.Helper()
	ts := metadata.Timestamp(time.Now().Add(time.Hour))
	ts.Signed.Version = version
	f.write(t, "timestamp.json", sign(t, f.signer, ts))
}

// A client of a repository: a directory or a Store, opened against any fixture.
type opener struct {
	name string
	open func(t *testing.T, f fixture, opts ...tuf.Option) *tuf.Repository
}

func openers(t *testing.T) []opener {
	dir, store := t.TempDir(), newMemStore()
	return []opener{
		{"directory", func(t *testing.T, f fixture, opts ...tuf.Option) *tuf.Repository {
			repo, err := tuf.New(f.server.URL, f.root, dir, f.server.Client(), opts...)
			check(t, err)
			return repo
		}},
		{"store", func(t *testing.T, f fixture, opts ...tuf.Option) *tuf.Repository {
			repo, err := tuf.NewWithStore(f.server.URL, f.root, store, f.server.Client(), opts...)
			check(t, err)
			return repo
		}},
	}
}

func TestIdentityKeepsRollbackProtectionAcrossURLs(t *testing.T) {
	data := []byte("signed")
	for _, o := range openers(t) {
		t.Run(o.name, func(t *testing.T) {
			a := newFixture(t, data)
			b := a.mirror(t, 1) // the same repository, but an older, still unexpired timestamp
			ctx := t.Context()
			id := tuf.WithIdentity("registry")

			check(t, o.open(t, a, id).Verify(ctx, targetName, data))
			if err := o.open(t, b, id).Verify(ctx, targetName, data); err == nil {
				t.Fatal("accepted an older timestamp from another URL under the same identity")
			}
			b.writeTimestamp(t, 3)
			check(t, o.open(t, b, id).Verify(ctx, targetName, data))
			// The history now includes version 3, so the original URL's version 2 is old.
			if err := o.open(t, a, id).Verify(ctx, targetName, data); err == nil {
				t.Fatal("accepted version 2 after version 3 was seen through another URL")
			}
		})
	}
}

func TestWithoutIdentityEachURLHasItsOwnHistory(t *testing.T) {
	data := []byte("signed")
	for _, o := range openers(t) {
		t.Run(o.name, func(t *testing.T) {
			a := newFixture(t, data)
			b := a.mirror(t, 1)
			check(t, o.open(t, a).Verify(t.Context(), targetName, data))
			check(t, o.open(t, b).Verify(t.Context(), targetName, data))
		})
	}
}

func TestIdentityDoesNotJoinUnrelatedRoots(t *testing.T) {
	data := []byte("signed")
	for _, o := range openers(t) {
		t.Run(o.name, func(t *testing.T) {
			a := newFixture(t, data)
			other := newFixture(t, data) // its own keys, hence an unrelated root
			other.writeTimestamp(t, 1)
			ctx := t.Context()
			id := tuf.WithIdentity("registry")

			check(t, o.open(t, a, id).Verify(ctx, targetName, data))
			// If the histories were joined, the version 2 seen above would reject this one.
			check(t, o.open(t, other, id).Verify(ctx, targetName, data))
			check(t, o.open(t, a, id).Verify(ctx, targetName, data))
		})
	}
}

func TestDefaultStateKeyIsUnchanged(t *testing.T) {
	data := []byte("signed")
	f := newFixture(t, data)
	want := fmt.Sprintf("%x", sha256.Sum256(append([]byte(f.server.URL+"\x00"), f.root...)))

	for name, opts := range map[string][]tuf.Option{
		"no option":   nil,
		"empty":       {tuf.WithIdentity("")},
		"same as URL": {tuf.WithIdentity(f.server.URL)},
	} {
		t.Run(name, func(t *testing.T) {
			dir, store := t.TempDir(), newMemStore()
			repo, err := tuf.New(f.server.URL, f.root, dir, f.server.Client(), opts...)
			check(t, err)
			check(t, repo.Verify(t.Context(), targetName, data))
			if _, err := os.Stat(filepath.Join(dir, want, "metadata", "timestamp.json")); err != nil {
				t.Errorf("state is not under the previous directory name: %v", err)
			}

			repo, err = tuf.NewWithStore(f.server.URL, f.root, store, f.server.Client(), opts...)
			check(t, err)
			check(t, repo.Verify(t.Context(), targetName, data))
			if !store.repositories()[want] || len(store.repositories()) != 1 {
				t.Errorf("store keys = %v, want only %s", store.repositories(), want)
			}
		})
	}
}

func TestIdentityRejectsControlCharacters(t *testing.T) {
	f := newFixture(t, []byte("signed"))
	for _, id := range []string{"a\x00b", "a\nb", "a\x7fb"} {
		if _, err := tuf.New(f.server.URL, f.root, t.TempDir(), nil, tuf.WithIdentity(id)); err == nil {
			t.Errorf("accepted identity %q", id)
		}
		if _, err := tuf.NewWithStore(f.server.URL, f.root, newMemStore(), nil, tuf.WithIdentity(id)); err == nil {
			t.Errorf("NewWithStore accepted identity %q", id)
		}
	}
}
