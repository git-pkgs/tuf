package tuf_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"io"
	"runtime"
	"testing"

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
	if target.Path != targetName || target.Length != int64(len(data)) || !bytes.Equal(target.Hashes["sha256"], digest[:]) {
		t.Fatalf("target = %+v", target)
	}
	check(t, target.Verify(bytes.NewReader(data)))
	if err := target.Verify(bytes.NewReader([]byte("forged"))); err == nil {
		t.Fatal("accepted altered bytes")
	}

	target.Hashes["sha256"][0] ^= 1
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
	if target.Path != drupalPath || target.Length != int64(len(data)) {
		t.Fatalf("target = %+v", target)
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

func describe(data []byte, algorithms ...string) (*tuf.Target, *metadata.TargetFiles) {
	target := &tuf.Target{Path: "x", Length: int64(len(data)), Hashes: map[string][]byte{}}
	files := &metadata.TargetFiles{Length: int64(len(data)), Hashes: metadata.Hashes{}}
	for _, algorithm := range algorithms {
		var digest []byte
		switch algorithm {
		case "sha256":
			sum := sha256.Sum256(data)
			digest = sum[:]
		case "sha512":
			sum := sha512.Sum512(data)
			digest = sum[:]
		}
		target.Hashes[algorithm] = digest
		files.Hashes[algorithm] = digest
	}
	return target, files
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
		"unknown algorithm":      {[]string{"md5"}, signed, signed, false},
		"no hashes":              {nil, signed, signed, false},
		"zero length target":     {[]string{"sha256", "sha512"}, nil, []byte{}, true},
		"zero length, got bytes": {[]string{"sha256"}, nil, []byte("x"), false},
	} {
		t.Run(name, func(t *testing.T) {
			target, files := describe(tc.signed, tc.algorithms...)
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
	target, _ := describe(data, "sha256")
	boom := errors.New("connection reset")
	err := target.Verify(&failingReader{data: data[:4], err: boom})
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

func TestTargetVerifyWithLengthLimits(t *testing.T) {
	if err := (&tuf.Target{Length: -1, Hashes: map[string][]byte{"sha256": nil}}).Verify(bytes.NewReader(nil)); err == nil {
		t.Fatal("accepted a negative length")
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
	target := &tuf.Target{Path: "big", Length: size, Hashes: map[string][]byte{"sha256": sum.Sum(nil)}}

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
