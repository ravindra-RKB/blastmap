// Package ignore reads .blastmap.yml, where people accept findings for a
// limited time.
package ignore

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"blastmap/internal/finding"
)

// File is the name of the configuration file at the root of a repository.
const File = ".blastmap.yml"

const maxAge = 366 * 24 * time.Hour

// Rule accepts matching findings until it expires.
type Rule struct {
	ID      string `yaml:"id" json:"id,omitempty"`       // exact finding id
	Rule    string `yaml:"rule" json:"rule,omitempty"`   // rule id
	File    string `yaml:"file" json:"file,omitempty"`   // glob on the first evidence file
	Entry   string `yaml:"entry" json:"entry,omitempty"` // glob on the entry name, such as "codecov/*"
	Reason  string `yaml:"reason" json:"reason"`
	Expires string `yaml:"expires" json:"expires"` // YYYY-MM-DD, last valid day

	until time.Time
}

// Parse reads the file. An invalid entry is an error, because an ignore that
// silently does nothing, or silently matches too much, is dangerous.
func Parse(data []byte) ([]Rule, error) {
	if len(data) > 1<<20 {
		return nil, errors.New(File + " is larger than 1 MiB")
	}
	if isBlank(data) {
		return nil, nil
	}
	var raw struct {
		Ignore []Rule `yaml:"ignore"`
	}
	if err := yaml.Load(data, &raw, yaml.WithKnownFields()); err != nil {
		return nil, fmt.Errorf("%s: %w", File, err)
	}
	for i := range raw.Ignore {
		if err := raw.Ignore[i].Validate(time.Now()); err != nil {
			return nil, fmt.Errorf("%s: ignore entry %d: %w", File, i+1, err)
		}
	}
	return raw.Ignore, nil
}

// isBlank reports whether a file holds nothing but comments.
func isBlank(data []byte) bool {
	for line := range bytes.Lines(data) {
		if line = bytes.TrimSpace(line); len(line) > 0 && line[0] != '#' {
			return false
		}
	}
	return true
}

// Validate checks an entry and prepares it for matching.
func (r *Rule) Validate(now time.Time) error {
	if r.ID == "" && r.Rule == "" {
		return errors.New("needs an id or a rule")
	}
	if len(strings.TrimSpace(r.Reason)) < 5 {
		return errors.New("needs a reason")
	}
	t, err := time.Parse(time.DateOnly, r.Expires)
	if err != nil {
		return errors.New("needs expires: YYYY-MM-DD")
	}
	r.until = t.AddDate(0, 0, 1)
	if r.until.Sub(now) > maxAge {
		return errors.New("cannot expire more than a year from now")
	}
	for _, g := range []string{r.File, r.Entry} {
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("bad pattern %q", g)
		}
	}
	return nil
}

// Matches reports whether the entry covers a finding, without regard to expiry.
func (r *Rule) Matches(f *finding.Finding) bool {
	if r.ID != "" && r.ID != f.ID {
		return false
	}
	if r.Rule != "" && r.Rule != f.Rule {
		return false
	}
	if r.File != "" {
		if len(f.Evidence) == 0 {
			return false
		}
		if ok, _ := path.Match(r.File, f.Evidence[0].File); !ok {
			return false
		}
	}
	if r.Entry != "" {
		// path.Match stops at "/", so "codecov/*" does not cover "codecov/x/y".
		if ok, _ := path.Match(r.Entry, f.Entry.Name); !ok {
			return false
		}
	}
	return true
}

// Apply marks ignored findings. It returns warnings about entries that expired
// or that match nothing.
func Apply(findings []finding.Finding, list []Rule, now time.Time) []string {
	refs := make([]*finding.Finding, len(findings))
	for i := range findings {
		refs[i] = &findings[i]
	}
	return ApplyTo(refs, list, now)
}

// ApplyTo is Apply for findings that are part of a longer list.
func ApplyTo(findings []*finding.Finding, list []Rule, now time.Time) []string {
	var warnings []string
	for i := range list {
		r := &list[i]
		expired := !now.Before(r.until)
		used := false
		for _, f := range findings {
			if !r.Matches(f) {
				continue
			}
			used = true
			if !expired && f.Ignored == nil {
				f.Ignored = &finding.Ignored{Reason: r.Reason, Expires: r.Expires}
			}
		}
		switch {
		case expired && used:
			warnings = append(warnings, fmt.Sprintf("ignore entry %d (%s) expired on %s and no longer applies", i+1, r.label(), r.Expires))
		case !used:
			warnings = append(warnings, fmt.Sprintf("ignore entry %d (%s) matches nothing and can be removed", i+1, r.label()))
		}
	}
	return warnings
}

func (r *Rule) label() string {
	if r.ID != "" {
		return r.ID
	}
	return r.Rule
}
