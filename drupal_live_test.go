package tuf_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/git-pkgs/tuf"
)

func TestLiveDrupal(t *testing.T) {
	for _, tc := range []struct{ rootEnv, metadataURL, name, version, archiveURL string }{
		{"DRUPAL_ROOT_JSON", tuf.DrupalURL, "drupal/admin_theme", "1.0.0.0", "https://ftp.drupal.org/files/projects/admin_theme-8.x-1.0.zip"},
		{"DRUPAL_PACKAGIST_ROOT_JSON", tuf.DrupalPackagistURL, "drupal/core-annotation", "10.5.0.0", "https://packagist-signed.drupalcode.org/dist/drupal/core-annotation/drupal-core-annotation-0eae112688227aaf95dcc33c9d64156bd0ae3f58-zip-8f53be.zip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, ok := os.LookupEnv(tc.rootEnv)
			if !ok {
				t.Skip("set " + tc.rootEnv + " for live verification")
			}
			repo, err := tuf.New(tc.metadataURL, []byte(root), t.TempDir(), http.DefaultClient)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.archiveURL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatal(resp.Status)
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.VerifyDrupal(ctx, tc.name, tc.version, data); err != nil {
				t.Fatal(err)
			}
		})
	}
}
