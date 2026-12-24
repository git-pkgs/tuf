package tuf_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/git-pkgs/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestTargetDescribesTheSignedFile(t *testing.T) {
	data := []byte("signed")
	repo := newFixture(t, data).open(t)
	ctx := t.Context()

	target, err := repo.Target(ctx, targetName)
	check(t, err)
	digest := sha256.Sum256(data)
	if target.Path() != targetName || target.Length() != int64(len(data)) || !bytes.Equal(target.Hashes()["sha256"], digest[:]) {
		t.Fatalf("target = %q, %d, %x", target.Path(), target.Length(), target.Hashes())
	}
	check(t, target.Verify(bytes.NewReader(data)))
	if err := target.Verify(bytes.NewReader([]byte("forged"))); err == nil {
		t.Fatal("accepted altered bytes")
	}

	// Hashes returns a copy: editing it must not change what the target checks.
	hashes := target.Hashes()
	hashes["sha256"][0] ^= 1
	delete(hashes, "sha256")
	check(t, target.Verify(bytes.NewReader(data)))
	if err := target.Verify(bytes.NewReader([]byte("forged"))); err == nil {
		t.Fatal("accepted altered bytes after the returned hashes were edited")
	}
	again, err := repo.Target(ctx, targetName)
	check(t, err)
	check(t, again.Verify(bytes.NewReader(data)))

	if _, err := repo.Target(ctx, "missing/file"); err == nil {
		t.Fatal("returned a target that is not signed")
	}
}

func TestDrupalTarget(t *testing.T) {
	ctx := t.Context()
	repo := drupalFixture(t, "*", "003").open(t)
	data := []byte("archive")

	target, err := repo.DrupalTarget(ctx, drupalPackage, drupalVersion)
	check(t, err)
	if target.Path() != drupalPath || target.Length() != int64(len(data)) {
		t.Fatalf("target = %q, %d", target.Path(), target.Length())
	}
	check(t, target.Verify(bytes.NewReader(data)))
	if err := target.Verify(bytes.NewReader([]byte("altered"))); err == nil {
		t.Fatal("accepted modified archive")
	}
	if _, err := repo.DrupalTarget(ctx, "not a package", drupalVersion); err == nil {
		t.Fatal("accepted an invalid package name")
	}
	if _, err := drupalFixture(t, "other/*", "003").open(t).DrupalTarget(ctx, drupalPackage, drupalVersion); err == nil {
		t.Fatal("returned a target outside the delegation")
	}
}

type failingReader struct {
	data []byte
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// signedTarget returns the Target a repository serving files in its signed
// targets metadata gives for it, the same way a mirror would obtain one.
func signedTarget(t *testing.T, files *metadata.TargetFiles) (*tuf.Target, error) {
	t.Helper()
	f := newFixture(t, nil)
	targets := metadata.Targets(time.Now().Add(time.Hour))
	targets.Signed.Targets[targetName] = files
	f.write(t, "targets.json", sign(t, f.signer, targets))
	return f.open(t).Target(t.Context(), targetName)
}

func describe(data []byte, algorithms ...string) *metadata.TargetFiles {
	files := &metadata.TargetFiles{Length: int64(len(data)), Hashes: metadata.Hashes{}}
	for _, algorithm := range algorithms {
		switch algorithm {
		case "sha256":
			sum := sha256.Sum256(data)
			files.Hashes[algorithm] = sum[:]
		case "sha512":
			sum := sha512.Sum512(data)
			files.Hashes[algorithm] = sum[:]
		}
	}
	return files
}

func TestTargetVerifyMatchesTheByteSliceCheck(t *testing.T) {
	signed := []byte("0123456789")
	for name, tc := range map[string]struct {
		algorithms []string
		signed     []byte
		given      []byte
		wantOK     bool
	}{
		"exact":                  {[]string{"sha256"}, signed, signed, true},
		"exact with both hashes": {[]string{"sha256", "sha512"}, signed, signed, true},
		"truncated":              {[]string{"sha256"}, signed, signed[:9], false},
		"one extra byte":         {[]string{"sha256"}, signed, append(bytes.Clone(signed), 'x'), false},
		"same length, different": {[]string{"sha256"}, signed, []byte("9876543210"), false},
		"empty stream":           {[]string{"sha256"}, signed, nil, false},
		"zero length target":     {[]string{"sha256", "sha512"}, nil, []byte{}, true},
		"zero length, got bytes": {[]string{"sha256"}, nil, []byte("x"), false},
	} {
		t.Run(name, func(t *testing.T) {
			files := describe(tc.signed, tc.algorithms...)
			target, err := signedTarget(t, files)
			check(t, err)
			streamErr := target.Verify(bytes.NewReader(tc.given))
			sliceErr := files.VerifyLengthHashes(tc.given)
			if (streamErr == nil) != tc.wantOK || (sliceErr == nil) != tc.wantOK {
				t.Fatalf("stream = %v, slice = %v, want ok = %v", streamErr, sliceErr, tc.wantOK)
			}
			if !tc.wantOK {
				var streamMismatch, sliceMismatch *metadata.ErrLengthOrHashMismatch
				if !errors.As(streamErr, &streamMismatch) || !errors.As(sliceErr, &sliceMismatch) {
					t.Fatalf("stream = %v, slice = %v, want ErrLengthOrHashMismatch from both", streamErr, sliceErr)
				}
			}
		})
	}
}

func TestTargetVerifyReturnsReaderFailuresUnchanged(t *testing.T) {
	data := []byte("0123456789")
	target, err := signedTarget(t, describe(data, "sha256"))
	check(t, err)
	boom := errors.New("connection reset")
	err = target.Verify(&failingReader{data: data[:4], err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the reader's error", err)
	}
	var mismatch *metadata.ErrLengthOrHashMismatch
	if errors.As(err, &mismatch) {
		t.Fatalf("a reader failure must not look like a digest mismatch: %v", err)
	}
	// The complete, correct bytes followed by a failure are not a success.
	if err := target.Verify(&failingReader{data: data, err: boom}); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the reader's error", err)
	}
}

func TestZeroTargetVerifiesNothing(t *testing.T) {
	var target tuf.Target
	if err := target.Verify(bytes.NewReader(nil)); err == nil {
		t.Fatal("a Target that no repository built accepted an empty stream")
	}
}

type patternReader struct{ remaining int64 }

func (r *patternReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > r.remaining {
		n = r.remaining
	}
	for i := int64(0); i < n; i++ {
		p[i] = byte(i)
	}
	r.remaining -= n
	return int(n), nil
}

func TestTargetVerifyStreamsALargeArchiveInBoundedMemory(t *testing.T) {
	const size = 256 << 20
	sum := sha256.New()
	_, err := io.Copy(sum, &patternReader{remaining: size})
	check(t, err)
	target, err := signedTarget(t, &metadata.TargetFiles{Length: size, Hashes: metadata.Hashes{"sha256": sum.Sum(nil)}})
	check(t, err)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	check(t, target.Verify(&patternReader{remaining: size}))
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4<<20 {
		t.Errorf("verifying %d bytes allocated %d bytes; it must not buffer the stream", size, allocated)
	}

	if err := target.Verify(&patternReader{remaining: size + 1}); err == nil {
		t.Fatal("accepted a stream with one extra byte")
	}
	if err := target.Verify(&patternReader{remaining: size - 1}); err == nil {
		t.Fatal("accepted a truncated stream")
	}
}
