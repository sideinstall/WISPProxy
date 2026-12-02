package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The copies go:embed uses must match templates/ at the repository root;
// run `go generate ./...` after changing a template.
func TestEmbeddedTemplatesAreCurrent(t *testing.T) {
	sources, err := filepath.Glob(filepath.Join("..", "templates", "*.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) == 0 {
		t.Skip("../templates not present")
	}
	for _, src := range sources {
		name := filepath.Base(src)
		want, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join("templates", name))
		if err != nil || string(got) != string(want) {
			t.Errorf("config/templates/%s differs from templates/%s; run `go generate ./...`", name, name)
		}
		if tmpl, ok := Lookup(strings.TrimSuffix(name, ".toml")); ok && tmpl.Source != string(want) {
			t.Errorf("built-in %s differs from templates/%s", tmpl.Name, name)
		}
	}
}
