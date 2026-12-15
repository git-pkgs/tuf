package tuf_test

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/git-pkgs/tuf"
	"github.com/git-pkgs/tuf/npm"
)

func ExampleRepository_Download() {
	root, err := os.ReadFile("sigstore-root.json")
	if err != nil {
		log.Fatal(err)
	}
	repo, err := tuf.New(npm.SigstoreURL, root, "tuf-state", http.DefaultClient)
	if err != nil {
		log.Fatal(err)
	}
	keys, err := repo.Download(context.Background(), "registry.npmjs.org/keys.json")
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Verified %d bytes of npm signing keys", len(keys))
}
