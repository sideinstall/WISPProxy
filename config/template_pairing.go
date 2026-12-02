//go:build !no_pairing_template

package config

// The `pairing` template: the rules of a relay that only lets a page pair
// (wispproxy --out pair). Leave it out with `go build -tags
// no_pairing_template`; --out pair then fails.

import _ "embed"

//go:embed templates/pairing.toml
var pairingTemplate string

func init() {
	register(Template{Name: "pairing", Source: pairingTemplate})
}
