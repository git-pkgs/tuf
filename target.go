package tuf

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"slices"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Target is the authenticated description of one target file: the length and
// hashes that signed metadata states for its path. Only a [Repository] can
// build one, so the values cannot be edited by hand. It is a copy, so a metadata
// refresh while a download is in progress cannot change what it checks.
type Target struct {
	path   string
	length int64
	hashes map[string][]byte
}

// newTarget returns an error for a description that [Target.Verify] could not
// check: a negative length, no hashes, or an algorithm other than sha256 and
// sha512. A mirror then learns this before it fetches the archive.
func newTarget(path string, target *metadata.TargetFiles) (*Target, error) {
	if len(target.Hashes) == 0 {
		return nil, &metadata.ErrLengthOrHashMismatch{Msg: "hashes must not be empty for target files"}
	}
	if target.Length < 0 {
		return nil, &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("length verification failed - negative length %d", target.Length)}
	}
	hashes := make(map[string][]byte, len(target.Hashes))
	for algorithm, digest := range target.Hashes {
		if newHasher(algorithm) == nil {
			return nil, &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("hash verification failed - unknown hashing algorithm - %s", algorithm)}
		}
		hashes[algorithm] = slices.Clone(digest)
	}
	return &Target{path: path, length: target.Length, hashes: hashes}, nil
}

func newHasher(algorithm string) hash.Hash {
	switch algorithm {
	case "sha256":
		return sha256.New()
	case "sha512":
		return sha512.New()
	}
	return nil
}

// Path is the target's name in the repository.
func (t *Target) Path() string { return t.path }

// Length is the exact size in bytes.
func (t *Target) Length() int64 { return t.length }

// Hashes returns a copy of the expected digests, keyed by algorithm (sha256 or sha512).
func (t *Target) Hashes() map[string][]byte {
	hashes := make(map[string][]byte, len(t.hashes))
	for algorithm, digest := range t.hashes {
		hashes[algorithm] = slices.Clone(digest)
	}
	return hashes
}

// Verify reads src to its end and reports success only when it holds exactly
// the target's length and every hash matches. It reads at most one byte past
// that length, so a longer stream fails without being read to the end. A stream that
// is shorter, longer, or fails a digest returns [*metadata.ErrLengthOrHashMismatch],
// as the byte-slice calls do; a failure of src itself is returned as it is.
// Memory use does not depend on the size of src. Callers staging a download
// must wait for a nil result before publishing the bytes.
func (t *Target) Verify(src io.Reader) error {
	if len(t.hashes) == 0 {
		// Only the zero value has no hashes; it describes no signed file.
		return errors.New("target was not obtained from a repository")
	}
	limit := t.length
	if limit < math.MaxInt64 {
		limit++
	}
	algorithms := slices.Sorted(maps.Keys(t.hashes))
	hashers := make([]hash.Hash, len(algorithms))
	writers := make([]io.Writer, len(algorithms))
	for i, algorithm := range algorithms {
		hashers[i] = newHasher(algorithm)
		writers[i] = hashers[i]
	}
	n, err := io.Copy(io.MultiWriter(writers...), io.LimitReader(src, limit))
	if err != nil {
		return err
	}
	for i, algorithm := range algorithms {
		if !hmac.Equal(t.hashes[algorithm], hashers[i].Sum(nil)) {
			return &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("hash verification failed - mismatch for algorithm %s", algorithm)}
		}
	}
	if n != t.length {
		return &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("length verification failed - expected %d, got %d", t.length, n)}
	}
	return nil
}
