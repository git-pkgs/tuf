// Package npm verifies npm registry signatures and tarball integrity.
package npm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/git-pkgs/tuf"
)

const SigstoreURL = "https://tuf-repo-cdn.sigstore.dev"

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

type Release struct {
	Name, Version, Integrity string
	Signatures               []Signature
}

type key struct {
	KeyID     string
	KeyUsage  string
	PublicKey struct {
		RawBytes   []byte
		KeyDetails string
		ValidFor   struct{ Start, End time.Time }
	}
}

func (k key) valid(now time.Time) bool {
	v := k.PublicKey.ValidFor
	return k.KeyUsage == "npm:signatures" && k.PublicKey.KeyDetails == "PKIX_ECDSA_P256_SHA_256" &&
		!v.Start.IsZero() && !now.Before(v.Start) && (v.End.IsZero() || now.Before(v.End))
}

func (r Release) signedBy(k key) bool {
	raw, err := x509.ParsePKIXPublicKey(k.PublicKey.RawBytes)
	if err != nil {
		return false
	}
	pub, ok := raw.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return false
	}
	h := sha256.Sum256([]byte(r.Name + "@" + r.Version + ":" + r.Integrity))
	for _, sig := range r.Signatures {
		if sig.KeyID == k.KeyID && ecdsa.VerifyASN1(pub, h[:], sig.Sig) {
			return true
		}
	}
	return false
}

// Verify checks a requested name and version against current Sigstore keys,
// then reads the tarball and checks its SHA-512 integrity.
func Verify(ctx context.Context, repo *tuf.Repository, r Release, tarball io.Reader) error {
	if r.Name == "" || strings.Contains(strings.TrimPrefix(r.Name, "@"), "@") || r.Version == "" || strings.ContainsAny(r.Version, "@:") || len(r.Signatures) == 0 {
		return errors.New("invalid or unsigned npm release")
	}
	data, err := repo.Download(ctx, "registry.npmjs.org/keys.json")
	if err != nil {
		return fmt.Errorf("npm signing keys: %w", err)
	}
	var keys struct{ Keys []key }
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	now := time.Now()
	for _, k := range keys.Keys {
		if k.valid(now) && r.signedBy(k) {
			return checkTarball(tarball, r.Integrity)
		}
	}
	return errors.New("no valid npm registry signature")
}

func checkTarball(src io.Reader, integrity string) error {
	h := sha512.New()
	if _, err := io.Copy(h, src); err != nil {
		return err
	}
	if "sha512-"+base64.StdEncoding.EncodeToString(h.Sum(nil)) != integrity {
		return errors.New("npm tarball integrity mismatch")
	}
	return nil
}
