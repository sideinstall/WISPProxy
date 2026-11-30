package config

// Built-in templates. Each one is a TOML file in config/templates/, compiled
// in by its own file behind a build tag, so a build can leave out rules it
// must not carry. The originals live in templates/ at the repository root
// and `go generate` copies them here (go:embed can't reach parent
// directories); see gen_templates.go.

//go:generate go run gen_templates.go

// Template is a built-in template.
type Template struct {
	Name string
	// Source is the template's TOML text, for showing or copying into a config file.
	Source string
}

var builtIn []Template

// register adds a built-in template; called from each template's init.
func register(t Template) {
	builtIn = append(builtIn, t)
}

// Templates returns the templates this build carries.
func Templates() []Template {
	return builtIn
}

// Lookup finds a built-in template by name.
func Lookup(name string) (Template, bool) {
	for _, t := range builtIn {
		if t.Name == name {
			return t, true
		}
	}
	return Template{}, false
}

// Description is one line saying what the template is for.
func (t Template) Description() string {
	tmpl, err := t.parse()
	if err != nil {
		return ""
	}
	return tmpl.Description
}

func (t Template) parse() (*rawTemplate, error) {
	doc, err := decodeTable(t.Source)
	if err != nil {
		return nil, err
	}
	return readTemplate(doc)
}
