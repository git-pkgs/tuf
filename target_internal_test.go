package tuf

import (
	"errors"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestNewTargetRejectsDescriptionsVerifyCouldNotCheck(t *testing.T) {
	sum := make([]byte, 32)
	for name, files := range map[string]*metadata.TargetFiles{
		"negative length":            {Length: -1, Hashes: metadata.Hashes{"sha256": sum}},
		"no hashes":                  {Length: 1, Hashes: metadata.Hashes{}},
		"nil hashes":                 {Length: 1},
		"unknown algorithm":          {Length: 1, Hashes: metadata.Hashes{"md5": make([]byte, 16)}},
		"unknown beside a known one": {Length: 1, Hashes: metadata.Hashes{"sha256": sum, "md5": make([]byte, 16)}},
	} {
		t.Run(name, func(t *testing.T) {
			target, err := newTarget("x", files)
			var mismatch *metadata.ErrLengthOrHashMismatch
			if target != nil || !errors.As(err, &mismatch) {
				t.Fatalf("newTarget = %v, %v, want ErrLengthOrHashMismatch", target, err)
			}
		})
	}
}
