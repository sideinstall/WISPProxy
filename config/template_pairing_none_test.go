//go:build no_pairing_template

package config

import (
	"errors"
	"testing"
)

func TestPairingTemplateLeftOut(t *testing.T) {
	if _, ok := Lookup("pairing"); ok {
		t.Fatal("pairing template is built in despite no_pairing_template")
	}
	_, err := Parse(`templates = ["pairing"]`)
	var cerr *Error
	if !errors.As(err, &cerr) || cerr.Kind != ErrUnknownTemplate {
		t.Fatalf("want ErrUnknownTemplate, got %v", err)
	}
}
