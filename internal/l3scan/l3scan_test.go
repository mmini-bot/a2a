package l3scan

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// goodRef is the design's example document (section 4.2), with a digest that is
// 64 lowercase hex characters.
const goodRef = `{
  "schema": "a2a.l3-ref/1",
  "request_id": "ARCH-342",
  "operation": "read",
  "purpose": "retention_check",
  "ref": "vault://keeper/items/01J8Z3K4T9",
  "sha256": "9f2c000000000000000000000000000000000000000000000000000000000000",
  "approval": {"id": "APR-77", "status": "pending"}
}`

// minimalRef omits sha256, which is the only optional key.
const minimalRef = `{"schema":"a2a.l3-ref/1","request_id":"ARCH-342","operation":"read",` +
	`"purpose":"retention_check","ref":"vault://keeper/items/01J8Z3K4T9",` +
	`"approval":{"id":"APR-77","status":"pending"}}`

func allowAll() map[string]bool { return map[string]bool{"retention_check": true} }

func TestValidateReferenceAccepts(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"full", goodRef},
		{"sha256 omitted", minimalRef},
		{"another key order", `{"approval":{"status":"pending","id":"APR-77"},"ref":"vault://keeper/items/01J8Z3K4T9",` +
			`"purpose":"retention_check","operation":"read","request_id":"ARCH-342","schema":"a2a.l3-ref/1"}`},
	} {
		r, canon, err := ValidateReference([]byte(tc.body), allowAll())
		if err != nil {
			t.Fatalf("%s: refused: %v", tc.name, err)
		}
		if r.RequestID != "ARCH-342" || r.Ref != "vault://keeper/items/01J8Z3K4T9" {
			t.Fatalf("%s: decoded wrong document: %+v", tc.name, r)
		}
		// The bytes returned are canonical (RFC 8785), not the caller's
		// spelling: every key sorted, no spaces.
		if strings.Contains(string(canon), " ") || strings.Contains(string(canon), "\n") {
			t.Fatalf("%s: canonical bytes are not compact: %s", tc.name, canon)
		}
		if !strings.HasPrefix(string(canon), `{"approval":`) {
			t.Fatalf("%s: canonical bytes are not sorted by key: %s", tc.name, canon)
		}
	}
}

func TestValidateReferenceRefuses(t *testing.T) {
	cases := []struct{ name, body, reason string }{
		{"inline prose", "please read the vault item for me", ReasonNotADocument},
		{"json array", `["a2a.l3-ref/1"]`, ReasonNotADocument},
		{"wrong schema", strings.Replace(goodRef, `"a2a.l3-ref/1"`, `"a2a.l3-ref/2"`, 1), ReasonBadSchema},
		{"missing request_id", `{"schema":"a2a.l3-ref/1","operation":"read","purpose":"retention_check","ref":"vault://keeper/items/01J8Z3K4T9","approval":{"id":"APR-77","status":"pending"}}`, ReasonMissingKey},
		{"unknown key", strings.Replace(goodRef, `"operation"`, `"note":"x","operation"`, 1), ReasonUnknownKey},
		{"unknown key in approval", strings.Replace(goodRef, `"status": "pending"`, `"status": "pending", "by": "mark"`, 1), ReasonUnknownKey},
		{"missing key in approval", strings.Replace(goodRef, `, "status": "pending"`, ``, 1), ReasonMissingKey},
		{"approval not an object", strings.Replace(goodRef, `{"id": "APR-77", "status": "pending"}`, `"APR-77"`, 1), ReasonBadApproval},
		{"bad operation", strings.Replace(goodRef, `"read"`, `"peek"`, 1), ReasonBadField},
		{"bad request_id", strings.Replace(goodRef, `"ARCH-342"`, `"-ARCH-342"`, 1), ReasonBadField},
		{"bad ref scheme", strings.Replace(goodRef, `vault://keeper/items/01J8Z3K4T9`, `file:///etc/shadow`, 1), ReasonBadField},
		{"bad ref shape", strings.Replace(goodRef, `vault://keeper/items/01J8Z3K4T9`, `vault://keeper/items/`, 1), ReasonBadField},
		{"sha256 uppercase", strings.Replace(goodRef, `9f2c0000`, `9F2C0000`, 1), ReasonBadField},
		{"sha256 empty", strings.Replace(goodRef, `"sha256": "9f2c000000000000000000000000000000000000000000000000000000000000"`, `"sha256": ""`, 1), ReasonBadField},
		{"sha256 null", strings.Replace(goodRef, `"sha256": "9f2c000000000000000000000000000000000000000000000000000000000000"`, `"sha256": null`, 1), ReasonBadField},
		{"sha256 number", strings.Replace(goodRef, `"sha256": "9f2c000000000000000000000000000000000000000000000000000000000000"`, `"sha256": 42`, 1), ReasonBadField},
		{"bad approval status", strings.Replace(goodRef, `"pending"`, `"maybe"`, 1), ReasonBadApproval},
		{"bad approval id", strings.Replace(goodRef, `"APR-77"`, `"APR 77"`, 1), ReasonBadApproval},
		{"duplicate key", strings.Replace(goodRef, `"operation": "read",`, `"operation": "read", "operation": "read",`, 1), ReasonNotADocument},
		{"duplicate key inside approval", strings.Replace(goodRef, `"status": "pending"`, `"status": "pending", "status": "pending"`, 1), ReasonNotADocument},
		{"bytes after the document", goodRef + " x", ReasonNotADocument},
		{"purpose not allowed", strings.Replace(goodRef, `"retention_check"`, `"other_purpose"`, 1), ReasonPurposeNotAllowed},
	}
	for _, tc := range cases {
		_, _, err := ValidateReference([]byte(tc.body), allowAll())
		if err == nil {
			t.Fatalf("%s: accepted, want refusal %q", tc.name, tc.reason)
		}
		var rf *Refusal
		if !asRefusal(err, &rf) {
			t.Fatalf("%s: error is not a refusal: %v", tc.name, err)
		}
		if rf.Reason != tc.reason {
			t.Fatalf("%s: reason %q, want %q (%v)", tc.name, rf.Reason, tc.reason, err)
		}
	}
}

// The member name of an unknown key is the sender's text. It is kept for
// diagnosis and is absent from every string this package returns.
func TestRefusalStringOmitsUnknownMember(t *testing.T) {
	body := `{"schema":"a2a.l3-ref/1","zzcanary":"x","request_id":"ARCH-342","operation":"read",` +
		`"purpose":"retention_check","ref":"vault://keeper/items/01J8Z3K4T9",` +
		`"approval":{"id":"APR-77","status":"pending"}}`
	_, _, err := ValidateReference([]byte(body), allowAll())
	if err == nil {
		t.Fatal("an unknown member was accepted")
	}
	var rf *Refusal
	if !asRefusal(err, &rf) {
		t.Fatalf("not a refusal: %v", err)
	}
	if rf.Reason != ReasonUnknownKey || rf.Member != "zzcanary" {
		t.Fatalf("reason %q member %q, want %q/zzcanary", rf.Reason, rf.Member, ReasonUnknownKey)
	}
	if strings.Contains(err.Error(), "zzcanary") {
		t.Fatalf("the error prints the member name: %v", err)
	}
	if rf.Field != "" {
		t.Fatalf("Field %q holds the member name; it must hold only a schema constant", rf.Field)
	}
}

func TestValidateOutcome(t *testing.T) {
	good := `{"schema":"a2a.l3-outcome/1","request_id":"ARCH-342","outcome":"done"}`
	o, canon, err := ValidateOutcome([]byte(good))
	if err != nil {
		t.Fatalf("good outcome refused: %v", err)
	}
	if o.Outcome != "done" || len(canon) == 0 {
		t.Fatalf("decoded wrong outcome: %+v", o)
	}
	for _, tc := range []struct{ name, body, reason string }{
		{"prose", "it is done", ReasonNotADocument},
		{"wrong schema", `{"schema":"a2a.l3-ref/1","request_id":"A","outcome":"done"}`, ReasonBadSchema},
		{"missing outcome", `{"schema":"a2a.l3-outcome/1","request_id":"A"}`, ReasonMissingKey},
		{"unknown key", `{"schema":"a2a.l3-outcome/1","request_id":"A","outcome":"done","ref":"vault://k/items/x"}`, ReasonUnknownKey},
		{"bad outcome", `{"schema":"a2a.l3-outcome/1","request_id":"A","outcome":"finished"}`, ReasonBadField},
	} {
		_, _, err := ValidateOutcome([]byte(tc.body))
		if err == nil {
			t.Fatalf("%s: accepted", tc.name)
		}
		var rf *Refusal
		if !asRefusal(err, &rf) || rf.Reason != tc.reason {
			t.Fatalf("%s: error %v, want reason %q", tc.name, err, tc.reason)
		}
	}
}

func asRefusal(err error, out **Refusal) bool {
	for err != nil {
		if r, ok := err.(*Refusal); ok {
			*out = r
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestMarkerOf(t *testing.T) {
	for _, tc := range []struct {
		ct   string
		want Marker
		ok   bool
	}{
		{"", MarkerNone, true},
		{MediaRef, MarkerRef, true},
		{MediaOutcome, MarkerOutcome, true},
		{"text/plain; charset=utf-8", MarkerNone, true},
		{MediaRef + "; charset=utf-8", MarkerNone, false},
		{"Application/VND.A2A.L3-REF+JSON", MarkerNone, false},
		{"application/vnd.a2a.l3-ref+json ", MarkerNone, false},
		{" application/vnd.a2a.l3-ref+json", MarkerNone, false},
		{"	application/vnd.a2a.l3-outcome+json", MarkerNone, false},
		{"application/vnd.a2a.l3-something+json", MarkerNone, false},
	} {
		got, err := MarkerOf(tc.ct)
		if tc.ok {
			if err != nil || got != tc.want {
				t.Fatalf("%q: got (%d, %v), want (%d, nil)", tc.ct, got, err, tc.want)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%q: accepted, want a variant refusal", tc.ct)
		}
	}
}

// The corpus is the shared fixture file: the Go scanner must agree with it now,
// and the Python scanner must be run against the same file so the two cannot
// drift (design section 4.2).
type corpus struct {
	Cases []struct {
		Name    string `json:"name"`
		Input   string `json:"input"`
		Expect  string `json:"expect"`
		Pattern string `json:"pattern"`
	} `json:"cases"`
}

func TestScannerCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/scanner-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Cases) == 0 {
		t.Fatal("corpus is empty")
	}
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tc := range c.Cases {
		name, hit := s.Match(tc.Input)
		switch tc.Expect {
		case "secret":
			if !hit {
				t.Fatalf("%s: not detected", tc.Name)
			}
			if tc.Pattern != "" && name != tc.Pattern {
				t.Fatalf("%s: matched %q, want %q", tc.Name, name, tc.Pattern)
			}
			seen[name] = true
		case "clean":
			if hit {
				t.Fatalf("%s: false positive (%q)", tc.Name, name)
			}
		default:
			t.Fatalf("%s: unknown expect %q", tc.Name, tc.Expect)
		}
	}
	// Every pattern in the file has at least one fixture, so a pattern that
	// stops firing is caught here rather than by a later side noticing.
	for _, name := range s.Names() {
		if !seen[name] {
			t.Fatalf("pattern %q has no case in the corpus", name)
		}
	}
}

func TestScannerRefusesAnEmptyOrBrokenSet(t *testing.T) {
	if _, err := NewScanner(nil); err == nil {
		t.Fatal("an empty pattern set was accepted")
	}
	if _, err := NewScanner([]spec{{Name: "x", Regex: "("}}); err == nil {
		t.Fatal("a broken regex was accepted")
	}
	if _, err := NewScanner([]spec{{Name: "x", Regex: "a"}, {Name: "x", Regex: "b"}}); err == nil {
		t.Fatal("a duplicate name was accepted")
	}
}

func TestCheckReferenceFieldsCatchesKnownShapes(t *testing.T) {
	// A grammar-valid request id that is an AWS key shape: the shape rule
	// passes, the scanner must not.
	body := strings.Replace(goodRef, `"request_id": "ARCH-342"`, `"request_id": "AKIAIOSFODNN7EXAMPLE"`, 1)
	r, _, err := ValidateReference([]byte(body), allowAll())
	if err != nil {
		t.Fatalf("the shape rule should accept it (that is the point): %v", err)
	}
	if err := CheckReferenceFields(r); err == nil {
		t.Fatal("the scanner accepted an AWS key shape in request_id")
	}
	if err := CheckReferenceFields(&Reference{Schema: SchemaRef, RequestID: "ARCH-342", Operation: "read",
		Purpose: "retention_check", Ref: "vault://keeper/items/01J8Z3K4T9",
		Approval: &Approval{ID: "APR-77", Status: "pending"}}); err != nil {
		t.Fatalf("a clean document was refused: %v", err)
	}
}
