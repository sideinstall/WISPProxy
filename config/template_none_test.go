//go:build no_sideinstall_template

package config

import (
	"errors"
	"strings"
	"testing"
)

func TestSideinstallTemplateLeftOut(t *testing.T) {
	if _, ok := Lookup("sideinstall"); ok {
		t.Fatal("sideinstall template is built in despite no_sideinstall_template")
	}
	_, err := Parse(`templates = ["sideinstall"]`)
	var cerr *Error
	if !errors.As(err, &cerr) || cerr.Kind != ErrUnknownTemplate {
		t.Fatalf("want ErrUnknownTemplate, got %v", err)
	}
	if !strings.Contains(err.Error(), "isn't built into this relay") {
		t.Errorf("message: %v", err)
	}
}
