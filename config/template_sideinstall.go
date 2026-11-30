//go:build !no_sideinstall_template

package config

// The `sideinstall` template: allow rules for Sideinstall Web. Leave it out
// with `go build -tags no_sideinstall_template`.

import _ "embed"

//go:embed templates/sideinstall.toml
var sideinstallTemplate string

func init() {
	register(Template{Name: "sideinstall", Source: sideinstallTemplate})
}
