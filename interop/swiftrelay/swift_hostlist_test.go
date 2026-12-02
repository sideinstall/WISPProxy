package swiftrelay_test

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

const (
	swiftSource  = "../../swift/wisp-relay.swift"
	templateFile = "../../templates/sideinstall.toml"
)

type internetRule struct {
	Hosts []string `toml:"hosts"`
	Ports []string `toml:"ports"`
}

// swiftInternetRules reads the rules between the "// BEGIN allow.internet"
// and "// END allow.internet" lines of the Swift relay, one per line:
//
//	(hosts: ["a.example", "b.example"], ports: ["443"]),
func swiftInternetRules(t *testing.T) []internetRule {
	t.Helper()
	src, err := os.ReadFile(swiftSource)
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout may have CRLF line ends.
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	_, rest, ok := strings.Cut(text, "// BEGIN allow.internet\n")
	if !ok {
		t.Fatal("no // BEGIN allow.internet line in the Swift relay")
	}
	block, _, ok := strings.Cut(rest, "// END allow.internet\n")
	if !ok {
		t.Fatal("no // END allow.internet line in the Swift relay")
	}
	rule := regexp.MustCompile(`^\s*\(hosts: \[(.*)\], ports: \[(.*)\]\),\s*$`)
	quoted := regexp.MustCompile(`"([^"]*)"`)
	strs := func(list string) []string {
		var out []string
		for _, m := range quoted.FindAllStringSubmatch(list, -1) {
			out = append(out, m[1])
		}
		return out
	}
	var out []internetRule
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "let internetRules") || trimmed == "]" {
			continue
		}
		m := rule.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("can't read this line of the Swift relay's allow.internet block: %q", line)
		}
		out = append(out, internetRule{Hosts: strs(m[1]), Ports: strs(m[2])})
	}
	return out
}

// TestSwiftHostListMatchesTemplate keeps the Swift relay's hosts the same
// as the sideinstall template's allow.internet rules.
func TestSwiftHostListMatchesTemplate(t *testing.T) {
	var tmpl struct {
		Allow struct {
			Internet []internetRule `toml:"internet"`
		} `toml:"allow"`
	}
	if _, err := toml.DecodeFile(templateFile, &tmpl); err != nil {
		t.Fatal(err)
	}
	want := tmpl.Allow.Internet
	if len(want) == 0 {
		t.Fatal("the template has no allow.internet rules")
	}
	got := swiftInternetRules(t)
	if !reflect.DeepEqual(got, want) {
		var b strings.Builder
		for _, r := range want {
			b.WriteString("    (hosts: [\"" + strings.Join(r.Hosts, "\", \"") + "\"], ports: [\"" + strings.Join(r.Ports, "\", \"") + "\"]),\n")
		}
		t.Fatalf("swift/wisp-relay.swift's allow.internet rules differ from templates/sideinstall.toml's.\n got %v\nwant %v\nPut these lines between its BEGIN and END markers:\n%s", got, want, b.String())
	}
}
