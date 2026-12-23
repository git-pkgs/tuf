package tuf

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"slices"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Target is the authenticated description of one target file: the length and
// hashes that signed metadata states for Path. It is a copy, so a metadata
// refresh while a download is in progress cannot change what it checks.
type Target struct {
	// Path is the target's name in the repository.
	Path string
	// Length is the exact size in bytes.
	Length int64
	// Hashes maps a hash algorithm to the expected digest. Verify supports
	// sha256 and sha512, as the byte-slice calls do.
	Hashes map[string][]byte
}

func newTarget(path string, target *metadata.TargetFiles) *Target {
	hashes := make(map[string][]byte, len(target.Hashes))
	for algorithm, digest := range target.Hashes {
		hashes[algorithm] = slices.Clone(digest)
	}
	return &Target{Path: path, Length: target.Length, Hashes: hashes}
}

// Verify reads src to its end and reports success only when it holds exactly
// Length bytes and every hash in Hashes matches. A stream that is shorter, has
// even one extra byte, or fails a digest returns [*metadata.ErrLengthOrHashMismatch],
// as the byte-slice calls do; a failure of src itself is returned as it is.
// Memory use does not depend on the size of src. Callers staging a download
// must wait for a nil result before publishing the bytes.
func (t *Target) Verify(src io.Reader) error {
	if len(t.Hashes) == 0 {
		return &metadata.ErrLengthOrHashMismatch{Msg: "hashes must not be empty for target files"}
	}
	if t.Length < 0 {
		return &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("length verification failed - negative length %d", t.Length)}
	}
	limit := t.Length
	if limit < math.MaxInt64 {
		limit++
	}
	algorithms := slices.Sorted(maps.Keys(t.Hashes))
	hashers := make([]hash.Hash, len(algorithms))
	writers := make([]io.Writer, len(algorithms))
	for i, algorithm := range algorithms {
		switch algorithm {
		case "sha256":
			hashers[i] = sha256.New()
		case "sha512":
			hashers[i] = sha512.New()
		default:
			return &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("hash verification failed - unknown hashing algorithm - %s", algorithm)}
		}
		writers[i] = hashers[i]
	}
	n, err := io.Copy(io.MultiWriter(writers...), io.LimitReader(src, limit))
	if err != nil {
		return err
	}
	for i, algorithm := range algorithms {
		if !hmac.Equal(t.Hashes[algorithm], hashers[i].Sum(nil)) {
			return &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("hash verification failed - mismatch for algorithm %s", algorithm)}
		}
	}
	if n != t.Length {
		return &metadata.ErrLengthOrHashMismatch{Msg: fmt.Sprintf("length verification failed - expected %d, got %d", t.Length, n)}
	}
	return nil
}
