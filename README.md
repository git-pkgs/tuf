# tuf

Verify downloads against signed TUF metadata in Go. The module uses [go-tuf](https://theupdateframework.io/docs/getting-started/) for repository updates and includes checks for npm tarballs and Drupal Composer archives.

## Install

```bash
go get github.com/git-pkgs/tuf
```

For local development alongside another git-pkgs module, run `go work init . ../tuf` in the consuming module if you don't already have a workspace. In an existing workspace, use `go work use ../tuf`.

## Verify a download

Start with a copy of the repository's root metadata obtained independently of the mirror. Keep the state directory private and reuse it across runs so rollback checks have the previous metadata versions.

```go
import (
	"context"
	"net/http"
	"os"

	"github.com/git-pkgs/tuf"
	"github.com/git-pkgs/tuf/npm"
)

func signingKeys(ctx context.Context) ([]byte, error) {
	root, err := os.ReadFile("sigstore-root.json")
	if err != nil {
		return nil, err
	}
	repo, err := tuf.New(npm.SigstoreURL, root, "tuf-state", http.DefaultClient)
	if err != nil {
		return nil, err
	}
	return repo.Download(ctx, "registry.npmjs.org/keys.json")
}
```

`Download` fetches the target under `targets/` and checks its length and hashes before returning the bytes. For a file you already have, call `repo.Verify(ctx, path, data)` with the target path and file contents. Both methods refresh metadata online on each call.

To keep trusted metadata in a database or object storage instead of a directory, implement `tuf.Store` and use `tuf.NewWithStore(url, root, store, client)`. The store receives each record by a repository id (derived from the URL and initial root, so one store can serve several repositories) and a role name, which is an opaque key that can contain `/` or `..`. `Load` must return an error matching `fs.ErrNotExist` for a record that was never stored; any other error aborts the call instead of being treated as an empty store, so a storage failure cannot discard rollback protection. `Persist` must be durable and leave no partial record when it fails. A `Repository` serializes its own calls only. `Repository` values that share records, in one process or several, must serialize refreshes themselves: a slower refresh can persist an older timestamp or root over a newer one, which lowers the version that rollback checks compare against. `Verify` needs no local files with a store. `Download` still has go-tuf write the target to disk, so it uses a temporary directory that is removed before it returns.

Share a single `Repository` across goroutines and give each process its own state directory. Changing the repository URL or the initial root bytes starts a separate rollback history.

## npm

Use the requested package name and version with the registry's `dist.integrity` and `dist.signatures` fields. Decode the signatures into `[]npm.Signature` with `encoding/json`.

```go
release := npm.Release{
	Name:       name,
	Version:    version,
	Integrity:  dist.Integrity,
	Signatures: dist.Signatures,
}
if err := npm.Verify(ctx, repo, release, tarball); err != nil {
	return err
}
```

Pass a Sigstore repository and an `io.Reader` for the compressed tarball. Wait for verification to succeed before serving the bytes or adding them to a cache. Verification requires a currently valid registry signing key and a SHA-512 digest, so releases signed only by expired keys fail. The signature covers the specified version and leaves the `latest` tag unauthenticated.

## Drupal

Use `tuf.DrupalURL` for contributed packages or `tuf.DrupalPackagistURL` for Drupal's partial Packagist mirror. Each repository has its own trusted root.

```go
repo, err := tuf.New(tuf.DrupalURL, root, dir, http.DefaultClient)
if err != nil {
	return err
}
return repo.VerifyDrupal(ctx, "drupal/admin_theme", "1.0.0.0", archive)
```

Pass Composer's `version_normalized` and the original ZIP bytes. Only `VerifyDrupal` applies PHP-TUF wildcard matching to Drupal's `bins` delegation.

## Development

```bash
make test
make lint
```

The tests use local signed repositories by default. To include live downloads, set one or more of these variables and run `go test -count=1 -v ./...`.

| Variable | Value |
| --- | --- |
| `SIGSTORE_ROOT_FILE` | Path to the pinned Sigstore root file |
| `DRUPAL_ROOT_JSON` | Root JSON for Drupal contributed packages |
| `DRUPAL_PACKAGIST_ROOT_JSON` | Root JSON for Drupal's Packagist mirror |

## License

[MIT](LICENSE).
