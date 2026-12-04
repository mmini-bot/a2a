package service

// Reading a unit file back: what it starts, and with which data directory.
//
// The duplicate-install check used to look for the data directory immediately
// after its flag, which is a shape this package's own writer does not produce
// for a path with a space (it quotes it) or one containing `%` (it doubles it).
// A check that only recognises the shape it assumes misses the units it wrote
// itself (batch twenty-two, item 8). These parsers read the two formats the
// package writes, so the check and the writer cannot disagree.

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// unitSpec is what a unit file says it starts.
type unitSpec struct {
	// Args is the full argument vector the supervisor will run.
	Args []string
	// Binary is Args[0] as written.
	Binary string
	// DataDir is the value of --data-dir, "" when the unit names none.
	DataDir string
}

// parseUnitText parses the unit file one platform writes. It understands only
// what this package produces; anything else is an error, and a caller must
// treat an unparsable unit as one it cannot vouch for.
func parseUnitText(osName, text string) (unitSpec, error) {
	switch osName {
	case "linux":
		return parseSystemdUnit(text)
	case "darwin":
		return parseLaunchdUnit(text)
	}
	return unitSpec{}, ErrUnsupported
}

func parseSystemdUnit(text string) (unitSpec, error) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		args := tokenizeArgv(strings.TrimSpace(strings.TrimPrefix(line, "ExecStart=")))
		if len(args) == 0 {
			return unitSpec{}, fmt.Errorf("ExecStart names no program")
		}
		// The writer doubles `%` because systemd reads it as a specifier
		// prefix; what systemd runs is the single one.
		for i, a := range args {
			args[i] = strings.ReplaceAll(a, "%%", "%")
		}
		return specFromArgs(args), nil
	}
	return unitSpec{}, fmt.Errorf("the unit has no ExecStart")
}

func specFromArgs(args []string) unitSpec {
	spec := unitSpec{Args: args, Binary: args[0]}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--data-dir" && i+1 < len(args) {
			spec.DataDir = args[i+1]
			break
		}
		if v, ok := strings.CutPrefix(a, "--data-dir="); ok {
			spec.DataDir = v
			break
		}
	}
	return spec
}

// tokenizeArgv splits one command line the way systemd's parser does for the
// subset this package writes: whitespace separates, double quotes group, a
// backslash escapes the next character, and single quotes group literally.
func tokenizeArgv(s string) []string {
	var out []string
	var cur strings.Builder
	inWord, inDouble, inSingle := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inDouble:
			switch c {
			case '"':
				inDouble = false
			case '\\':
				if i+1 < len(s) {
					i++
					cur.WriteByte(s[i])
				}
			default:
				cur.WriteByte(c)
			}
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case c == '"':
			inDouble, inWord = true, true
		case c == '\'':
			inSingle, inWord = true, true
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out
}

// parseLaunchdUnit reads ProgramArguments out of the property list.
func parseLaunchdUnit(text string) (unitSpec, error) {
	args, err := plistProgramArguments(text)
	if err != nil {
		return unitSpec{}, err
	}
	if len(args) == 0 {
		return unitSpec{}, fmt.Errorf("the property list has no ProgramArguments")
	}
	return specFromArgs(args), nil
}

// plistProgramArguments walks the XML and returns the strings inside the
// ProgramArguments array. The walk is deliberately minimal: this package
// writes one array of strings, and a unit that is not that shape is refused
// rather than half-read.
func plistProgramArguments(text string) ([]string, error) {
	d := xml.NewDecoder(strings.NewReader(text))
	var args []string
	wantArray, inArray := false, false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var k string
				if err := d.DecodeElement(&k, &t); err != nil {
					return nil, err
				}
				wantArray = k == "ProgramArguments"
			case "array":
				inArray = wantArray
			case "string":
				if inArray {
					var s string
					if err := d.DecodeElement(&s, &t); err != nil {
						return nil, err
					}
					args = append(args, s)
				}
			}
		case xml.EndElement:
			if t.Name.Local == "array" {
				inArray, wantArray = false, false
			}
		}
	}
	return args, nil
}

// systemdExecStart is the value of `systemctl show -p ExecStart`: a struct-like
// line whose argv[] field is the vector the unit actually runs with.
func systemdExecStart(v string) []string {
	i := strings.Index(v, "argv[]=")
	if i < 0 {
		return nil
	}
	rest := v[i+len("argv[]="):]
	if j := strings.Index(rest, " ;"); j >= 0 {
		rest = rest[:j]
	}
	return tokenizeArgv(strings.TrimSpace(rest))
}

// flagValue returns the value of a long flag in an argument vector, in either
// the space-separated or the = form.
func flagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, flag+"="); ok {
			return v
		}
	}
	return ""
}
