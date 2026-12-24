// Package tuf verifies downloads against signed repository metadata using go-tuf.
//
// Create a [Repository] with an independently trusted root and a persistent
// state directory, or use [NewWithStore] to keep that state in a [Store].
// [Repository.Download] fetches a target and verifies its length and hashes.
// Use [Repository.Verify] for files obtained elsewhere, or [Repository.Target]
// and [Target.Verify] to check a stream of any size.
//
// [Repository.VerifyDrupal] handles Drupal's Composer archives. The npm
// subpackage checks registry signatures with keys distributed by Sigstore.
package tuf
