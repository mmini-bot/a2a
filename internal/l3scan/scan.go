package l3scan

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
)

// patternsJSON is the one pattern file. It is embedded so the pattern file that
// ships with this build is exactly the file the Python scanner reads from the
// tree; there is no second copy to drift.
//
//go:embed patterns.json
var patternsJSON []byte

// spec is one named pattern in patterns.json.
type spec struct {
	Name  string `json:"name"`
	Regex string `json:"regex"`
}

type patternFile struct {
	Version  int    `json:"version"`
	Patterns []spec `json:"patterns"`
}

// Scanner is a compiled pattern set. Match returns the first pattern (in file
// order) that matches; the order is part of the contract, so a fixture can name
// the shape it expects.
type Scanner struct {
	patterns []compiled
}

type compiled struct {
	name string
	re   *regexp.Regexp
}

// NewScanner compiles a pattern set. A bad regex, a duplicate name or an empty
// set is an error: the caller must not run with a scanner that quietly matches
// nothing.
func NewScanner(specs []spec) (*Scanner, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("l3scan: pattern set is empty")
	}
	s := &Scanner{patterns: make([]compiled, 0, len(specs))}
	seen := map[string]bool{}
	for _, sp := range specs {
		if sp.Name == "" || sp.Regex == "" {
			return nil, fmt.Errorf("l3scan: pattern with an empty name or regex")
		}
		if seen[sp.Name] {
			return nil, fmt.Errorf("l3scan: duplicate pattern name %q", sp.Name)
		}
		seen[sp.Name] = true
		re, err := regexp.Compile(sp.Regex)
		if err != nil {
			return nil, fmt.Errorf("l3scan: pattern %q: %w", sp.Name, err)
		}
		s.patterns = append(s.patterns, compiled{name: sp.Name, re: re})
	}
	return s, nil
}

// ScannerFromJSON parses a patterns.json image.
func ScannerFromJSON(raw []byte) (*Scanner, error) {
	var pf patternFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("l3scan: %w", err)
	}
	return NewScanner(pf.Patterns)
}

// Names returns the pattern names in file order.
func (s *Scanner) Names() []string {
	out := make([]string, 0, len(s.patterns))
	for _, p := range s.patterns {
		out = append(out, p.name)
	}
	return out
}

// Match reports whether text looks like a known secret shape, naming the
// pattern that matched.
func (s *Scanner) Match(text string) (string, bool) {
	for _, p := range s.patterns {
		if p.re.MatchString(text) {
			return p.name, true
		}
	}
	return "", false
}

var (
	defaultOnce sync.Once
	defaultSc   *Scanner
	defaultErr  error
)

// Default returns the scanner built from the embedded patterns.json. A build
// with an unusable pattern file returns the error on every call; callers refuse
// rather than run unscanned.
func Default() (*Scanner, error) {
	defaultOnce.Do(func() {
		defaultSc, defaultErr = ScannerFromJSON(patternsJSON)
	})
	return defaultSc, defaultErr
}
