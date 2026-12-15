package tuf_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	drupalPackage = "drupal/admin_theme"
	drupalVersion = "1.0.0.0"
	drupalPath    = drupalPackage + "/" + drupalVersion
	binRole       = "bin_000-003"
)

func drupalFixture(t *testing.T, pattern, prefix string) fixture {
	t.Helper()
	f := newFixture(t, nil)
	pub, err := f.signer.PublicKey()
	check(t, err)
	key, err := metadata.KeyFromPublicKey(pub)
	check(t, err)
	expiry := time.Now().Add(time.Hour)
	delegate := func(file string, role metadata.DelegatedRole) {
		t.Helper()
		targets := metadata.Targets(expiry)
		targets.Signed.Delegations = &metadata.Delegations{Keys: map[string]*metadata.Key{}, Roles: []metadata.DelegatedRole{role}}
		check(t, targets.Signed.AddKey(key, role.Name))
		f.write(t, file, sign(t, f.signer, targets))
	}
	delegate("targets.json", metadata.DelegatedRole{Name: "bins", Threshold: 1, Paths: []string{pattern}})
	delegate("bins.json", metadata.DelegatedRole{Name: binRole, Threshold: 1, Terminating: true, PathHashPrefixes: []string{prefix}})
	leaf := metadata.Targets(expiry)
	target, err := metadata.TargetFile().FromBytes(drupalPath, []byte("archive"), "sha256")
	check(t, err)
	leaf.Signed.Targets[drupalPath] = target
	f.write(t, binRole+".json", sign(t, f.signer, leaf))
	snap := metadata.Snapshot(expiry)
	snap.Signed.Meta["bins.json"] = &metadata.MetaFiles{Version: 1}
	snap.Signed.Meta[binRole+".json"] = &metadata.MetaFiles{Version: 1}
	f.write(t, "snapshot.json", sign(t, f.signer, snap))
	return f
}

func TestDrupal(t *testing.T) {
	ctx := t.Context()
	f := drupalFixture(t, "*", "003")
	repo := f.open(t)
	data := []byte("archive")
	check(t, repo.VerifyDrupal(ctx, drupalPackage, drupalVersion, data))
	if err := repo.Verify(ctx, drupalPath, data); err == nil {
		t.Fatal("Drupal wildcard applied to generic lookup")
	}
	if err := repo.VerifyDrupal(ctx, drupalPackage, drupalVersion, []byte("altered")); err == nil {
		t.Fatal("accepted modified archive")
	}
	file := filepath.Join(f.files, binRole+".json")
	raw, err := os.ReadFile(file)
	check(t, err)
	leaf, err := metadata.Targets().FromBytes(raw)
	check(t, err)
	leaf.Signatures[0].Signature[0] ^= 1
	changed, err := leaf.ToBytes(false)
	check(t, err)
	f.write(t, binRole+".json", changed)
	if err := repo.VerifyDrupal(ctx, drupalPackage, drupalVersion, data); err == nil {
		t.Fatal("accepted unsigned target")
	}
}

func TestDrupalDelegationScope(t *testing.T) {
	for _, tc := range []struct{ pattern, prefix string }{{"other/*", "003"}, {"*", "fff"}} {
		repo := drupalFixture(t, tc.pattern, tc.prefix).open(t)
		if err := repo.VerifyDrupal(t.Context(), drupalPackage, drupalVersion, []byte("archive")); err == nil {
			t.Fatalf("accepted target outside %s %s", tc.pattern, tc.prefix)
		}
	}
}
