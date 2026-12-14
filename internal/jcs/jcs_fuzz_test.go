package jcs

import (
	"bytes"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzCanonicalize: Transform never panics; whatever it accepts, its output is
// valid UTF-8 JSON that Transform accepts again and returns unchanged.
func FuzzCanonicalize(f *testing.F) {
	for _, s := range []string{
		`{"b":1,"a":[1,2,{"c":null,"b":true}]}`,
		`{"\u00e9":"\u00e9","\u65e5\u672c":"\u8a9e","k":"\u20ac"}`, // BMP: escapes decode to real UTF-8 bytes
		`{"😀":"\ud83d\ude00","\ud83d\ude00x":1}`,                   // astral, raw and escaped
		`{"\uffff":1,"\ud83d\ude00":2,"a":3}`,                      // UTF-16 key order
		`{"a":1,"\u0061":2}`,                                       // duplicate once unescaped
		`"\u0000\b\f\n\r\t\"\\\/\u001f\u007f"`,                     // escapes
		`[0,-0,1e2,100.0,9007199254740991,-9007199254740991,1.5e1,0.5,9007199254740992]`,
		`[[[[[[[[[[]]]]]]]]]]`,
		` {"a" : [ 1 , 2 ] } `,
		`{"a":1} {"b":2}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<14 {
			return
		}
		out, err := Transform(data)
		if err != nil {
			if out != nil {
				t.Fatalf("error with non-nil output")
			}
			return
		}
		if !utf8.Valid(out) || !json.Valid(out) {
			t.Fatalf("canonical output is not valid UTF-8 JSON: %q", out)
		}
		again, err := Transform(out)
		if err != nil {
			t.Fatalf("canonical output refused on re-read: %v (%q)", err, out)
		}
		if !bytes.Equal(out, again) {
			t.Fatalf("not idempotent:\n first %q\nsecond %q", out, again)
		}
	})
}

// wantInteger applies the documented number rule independently of the package:
// a number is accepted only if its value is an integer within +-(2^53-1) and
// its exponent is within +-400. It returns the integer's decimal form.
func wantInteger(s string) (string, bool) {
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		if e, err := strconv.Atoi(s[i+1:]); err != nil || e > 400 || e < -400 {
			return "", false
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok || !r.IsInt() {
		return "", false
	}
	if new(big.Rat).Abs(r).Cmp(new(big.Rat).SetInt64(1<<53-1)) > 0 {
		return "", false
	}
	return r.Num().String(), true
}

// sameValueLiterals writes the integer d (decimal, optional '-') in other ways.
func sameValueLiterals(d string) []string {
	sign := ""
	if strings.HasPrefix(d, "-") {
		sign = "-"
	}
	abs := strings.TrimPrefix(d, "-")
	vs := []string{d + ".0", d + "e0", d + "E+0", sign + abs + ".000"}
	if abs == "0" {
		return append(vs, "-0", "0e5", "-0.0e-3")
	}
	if tr := strings.TrimRight(abs, "0"); tr != abs {
		vs = append(vs, sign+tr+"e"+strconv.Itoa(len(abs)-len(tr)))
	}
	if len(abs) > 1 {
		vs = append(vs, sign+abs[:1]+"."+abs[1:]+"e"+strconv.Itoa(len(abs)-1))
	}
	return vs
}

// FuzzCanonicalizeNumbers: for a string made only of number characters, the
// number is refused if it is not valid JSON or outside the integer rule;
// otherwise the output is exactly the value's decimal integer (so its meaning
// is unchanged) and every other literal of that value yields the same bytes.
func FuzzCanonicalizeNumbers(f *testing.F) {
	for _, s := range []string{
		"0", "-0", "007", "-01", "1e2", "1.5e2", "100.0", "1E+2", "0.000e-5",
		"9007199254740991", "-9007199254740991", "9007199254740992",
		"0.5", "1e400", "123456789012345678901234567890e-20",
		"1" + strings.Repeat("0", 100) + "e-90",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) == 0 || len(s) > 256 || strings.Trim(s, "0123456789+-.eE") != "" {
			return
		}
		out, err := Transform([]byte("[" + s + "]"))
		if !json.Valid([]byte(s)) {
			if err == nil {
				t.Fatalf("accepted a malformed number %q", s)
			}
			return
		}
		want, ok := wantInteger(s)
		if !ok {
			if err == nil {
				t.Fatalf("accepted %q, outside the integer rule: %q", s, out)
			}
			return
		}
		if err != nil {
			t.Fatalf("refused %q, an integer in range: %v", s, err)
		}
		if string(out) != "["+want+"]" {
			t.Fatalf("%q canonicalised to %q, value is %s", s, out, want)
		}
		for _, v := range sameValueLiterals(want) {
			o2, err := Transform([]byte("[" + v + "]"))
			if err != nil || !bytes.Equal(out, o2) {
				t.Fatalf("%q and %q denote %s but give %q and %q (err %v)", s, v, want, out, o2, err)
			}
		}
	})
}
