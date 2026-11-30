//go:build ignore

// Copies the template files (*.toml) from a source directory into
// config/templates/, where go:embed can reach them. Run `go generate ./...`
// after changing a template. The copies are checked in, so a plain
// `go build` never needs this.
//
// The source is $WISPPROXY_TEMPLATES, or ../templates (the repository's
// templates/ folder, where the templates are maintained). Without either, the
// checked-in copies stay as they are.
package main

import (
	"log"
	"os"
	"path/filepath"
)

func main() {
	src := os.Getenv("WISPPROXY_TEMPLATES")
	if src == "" {
		src = filepath.Join("..", "templates")
	}
	files, err := filepath.Glob(filepath.Join(src, "*.toml"))
	if err != nil {
		log.Fatal(err)
	}
	if len(files) == 0 {
		log.Printf("no templates in %s; keeping the checked-in copies in config/templates", src)
		return
	}
	if err := os.MkdirAll("templates", 0o755); err != nil {
		log.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		dst := filepath.Join("templates", filepath.Base(f))
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			log.Fatal(err)
		}
		log.Printf("copied %s -> config/%s", f, dst)
	}
}
