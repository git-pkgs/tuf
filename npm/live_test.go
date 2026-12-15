package npm_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/git-pkgs/tuf"
	"github.com/git-pkgs/tuf/npm"
)

func get(t *testing.T, ctx context.Context, url string) io.ReadCloser {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	return resp.Body
}

func TestLiveNPM(t *testing.T) {
	path := os.Getenv("SIGSTORE_ROOT_FILE")
	if path == "" {
		t.Skip("set SIGSTORE_ROOT_FILE for live verification")
	}
	root, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := tuf.New(npm.SigstoreURL, root, t.TempDir(), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var item struct{ Dist npm.Release }
	if err := json.NewDecoder(get(t, ctx, "https://registry.npmjs.org/lodash/4.18.1")).Decode(&item); err != nil {
		t.Fatal(err)
	}
	item.Dist.Name = "lodash"
	item.Dist.Version = "4.18.1"
	body := get(t, ctx, "https://registry.npmjs.org/lodash/-/lodash-4.18.1.tgz")
	if err := npm.Verify(ctx, repo, item.Dist, body); err != nil {
		t.Fatal(err)
	}
}
