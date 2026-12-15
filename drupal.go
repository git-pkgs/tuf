package tuf

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

const (
	DrupalURL          = "https://packages.drupal.org/8/metadata"
	DrupalPackagistURL = "https://packagist-signed.drupalcode.org/metadata"
)

var packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$`)
var version = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)

// VerifyDrupal checks the archive for the requested vendor/package and Composer's
// version_normalized field. The archive URL is independent of the target name.
func (r *Repository) VerifyDrupal(ctx context.Context, name, normalizedVersion string, archive []byte) error {
	if !packageName.MatchString(name) || !version.MatchString(normalizedVersion) {
		return errors.New("invalid Composer package name or normalized version")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u, err := r.refresh(ctx)
	if err != nil {
		return err
	}
	trusted := u.GetTrustedMetadataSet()
	path := name + "/" + normalizedVersion
	top := trusted.Targets[metadata.TARGETS].Signed
	if target := top.Targets[path]; target != nil {
		return target.VerifyLengthHashes(archive)
	}
	if !drupalLayout(top.Delegations) || trusted.Root.Signed.ConsistentSnapshot {
		return errors.New("unsupported Drupal delegation layout")
	}
	bins, err := r.drupalRole(ctx, &trusted, "bins", metadata.TARGETS)
	if err != nil {
		return err
	}
	if target := bins.Targets[path]; target != nil {
		return target.VerifyLengthHashes(archive)
	}
	role, err := drupalBin(bins.Delegations, path)
	if err != nil {
		return err
	}
	leaf, err := r.drupalRole(ctx, &trusted, role, "bins")
	if err != nil {
		return err
	}
	target := leaf.Targets[path]
	if target == nil {
		return fmt.Errorf("missing Drupal target %s", path)
	}
	return target.VerifyLengthHashes(archive)
}

// PHP-TUF's fnmatch("*", path) includes slashes. Accept only Drupal's sole bins delegation.
func drupalLayout(d *metadata.Delegations) bool {
	if d == nil || len(d.Roles) != 1 || d.SuccinctRoles != nil {
		return false
	}
	role := d.Roles[0]
	return role.Name == "bins" && len(role.Paths) == 1 && role.Paths[0] == "*" && len(role.PathHashPrefixes) == 0
}

var binName = regexp.MustCompile(`^bin_[0-9a-f]{3}-[0-9a-f]{3}$`)

func drupalBin(d *metadata.Delegations, path string) (string, error) {
	if d != nil {
		for _, role := range d.Roles {
			if len(role.Paths) > 0 || len(role.PathHashPrefixes) == 0 {
				return "", errors.New("expected Drupal hash bins")
			}
			match, err := role.IsDelegatedPath(path)
			if err != nil {
				return "", err
			}
			if match && role.Terminating && binName.MatchString(role.Name) {
				return role.Name, nil
			}
			if match {
				break
			}
		}
	}
	return "", fmt.Errorf("no supported Drupal bin for %s", path)
}

func (r *Repository) drupalRole(ctx context.Context, t *trustedmetadata.TrustedMetadata, name, parent string) (*metadata.TargetsType, error) {
	url := strings.TrimRight(r.cfg.RemoteMetadataURL, "/") + "/" + name + ".json"
	f, ok := r.cfg.Fetcher.(fetcher.ContextFetcher)
	if !ok {
		return nil, errors.New("context fetcher required")
	}
	data, err := f.DownloadFileContext(ctx, url, r.cfg.TargetsMaxLength)
	if err != nil {
		return nil, err
	}
	role, err := t.UpdateDelegatedTargets(data, name, parent)
	if err != nil {
		return nil, fmt.Errorf("verify %s: %w", name, err)
	}
	return &role.Signed, nil
}
