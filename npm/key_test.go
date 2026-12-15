package npm

import (
	"testing"
	"time"
)

func TestKeyValidity(t *testing.T) {
	now := time.Now()
	k := key{KeyUsage: "npm:signatures"}
	k.PublicKey.KeyDetails = "PKIX_ECDSA_P256_SHA_256"
	v := &k.PublicKey.ValidFor
	v.Start = now
	v.End = now.Add(time.Hour)
	if !k.valid(now) || k.valid(now.Add(-time.Second)) || k.valid(v.End) {
		t.Fatal("incorrect signing key validity interval")
	}
	k.KeyUsage = "npm:attestations"
	if k.valid(now) {
		t.Fatal("accepted attestation key for a registry signature")
	}
}
