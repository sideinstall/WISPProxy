//go:build !no_pairing_template

package config

// The `pairing` template: pairing mode's rules (wispproxy --pairing). Leave
// it out with `go build -tags no_pairing_template`; --pairing then fails.

import _ "embed"

//go:embed templates/pairing.toml
var pairingTemplate string

func init() {
	register(Template{Name: "pairing", Source: pairingTemplate})
}
