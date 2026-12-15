package tuf_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/git-pkgs/tuf"
	"github.com/git-pkgs/tuf/npm"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const targetName = "registry.npmjs.org/keys.json"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type signedFile interface {
	Sign(signature.Signer) (*metadata.Signature, error)
	ToBytes(bool) ([]byte, error)
}

func sign(t *testing.T, s signature.Signer, m signedFile) []byte {
	t.Helper()
	_, err := m.Sign(s)
	check(t, err)
	data, err := m.ToBytes(false)
	check(t, err)
	return data
}

type fixture struct {
	server       *httptest.Server
	root         []byte
	signer       signature.Signer
	files, state string
}

func (f fixture) write(t *testing.T, name string, data []byte) {
	t.Helper()
	file := filepath.Join(f.files, name)
	check(t, os.MkdirAll(filepath.Dir(file), 0700))
	check(t, os.WriteFile(file, data, 0600))
}

func (f fixture) open(t *testing.T) *tuf.Repository {
	t.Helper()
	repo, err := tuf.New(f.server.URL, f.root, f.state, f.server.Client())
	check(t, err)
	return repo
}

func newFixture(t *testing.T, data []byte) fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	key, err := metadata.KeyFromPublicKey(pub)
	check(t, err)
	signer, err := signature.LoadSigner(priv, crypto.Hash(0))
	check(t, err)
	expiry := time.Now().Add(time.Hour)
	root := metadata.Root(expiry)
	root.Signed.ConsistentSnapshot = false
	for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
		check(t, root.Signed.AddKey(key, role))
	}
	f := fixture{files: t.TempDir(), state: t.TempDir(), root: sign(t, signer, root), signer: signer}
	targets := metadata.Targets(expiry)
	target, err := metadata.TargetFile().FromBytes(targetName, data, "sha256")
	check(t, err)
	targets.Signed.Targets[targetName] = target
	f.write(t, "targets/"+targetName, data)
	f.write(t, "targets.json", sign(t, signer, targets))
	f.write(t, "snapshot.json", sign(t, signer, metadata.Snapshot(expiry)))
	ts := metadata.Timestamp(expiry)
	ts.Signed.Version = 2
	f.write(t, "timestamp.json", sign(t, signer, ts))
	f.server = httptest.NewServer(http.FileServer(http.Dir(f.files)))
	t.Cleanup(f.server.Close)
	return f
}

func TestVerification(t *testing.T) {
	data := []byte("signed")
	f := newFixture(t, data)
	repo := f.open(t)
	ctx := t.Context()
	check(t, repo.Verify(ctx, targetName, data))
	if err := repo.Verify(ctx, targetName, []byte("forged")); err == nil {
		t.Fatal("accepted altered bytes")
	}
	f.write(t, "targets/"+targetName, []byte("forged"))
	if _, err := repo.Download(ctx, targetName); err == nil {
		t.Fatal("accepted altered target")
	}
	f.write(t, "timestamp.json", sign(t, f.signer, metadata.Timestamp(time.Now().Add(time.Hour))))
	if err := f.open(t).Verify(ctx, targetName, data); err == nil {
		t.Fatal("accepted rollback after restart")
	}
}

func TestExpired(t *testing.T) {
	f := newFixture(t, []byte("signed"))
	f.write(t, "timestamp.json", sign(t, f.signer, metadata.Timestamp(time.Now().Add(-time.Hour))))
	if _, err := f.open(t).Download(t.Context(), targetName); err == nil {
		t.Fatal("accepted expired timestamp")
	}
}

func TestNPM(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	check(t, err)
	keys, err := json.Marshal(map[string]any{"keys": []any{map[string]any{
		"keyUsage": "npm:signatures", "keyId": "test-key",
		"publicKey": map[string]any{"rawBytes": der, "keyDetails": "PKIX_ECDSA_P256_SHA_256", "validFor": map[string]time.Time{"start": time.Now().Add(-time.Hour)}},
	}}})
	check(t, err)
	repo := newFixture(t, keys).open(t)
	body := []byte("package archive")
	digest := sha512.Sum512(body)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(digest[:])
	hash := sha256.Sum256([]byte("@demo/pkg@1.0.0:" + integrity))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, hash[:])
	check(t, err)
	release := npm.Release{Name: "@demo/pkg", Version: "1.0.0", Integrity: integrity, Signatures: []npm.Signature{{KeyID: "test-key", Sig: sig}}}
	ctx := t.Context()
	check(t, npm.Verify(ctx, repo, release, bytes.NewReader(body)))
	if err := npm.Verify(ctx, repo, release, bytes.NewReader(nil)); err == nil {
		t.Fatal("accepted a truncated tarball")
	}
	release.Version = "1.0.1"
	if err := npm.Verify(ctx, repo, release, bytes.NewReader(body)); err == nil {
		t.Fatal("accepted a different version")
	}
}
