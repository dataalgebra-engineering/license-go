package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed vectors pass the CI check.
func TestRun_CommittedVectors(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"../../testdata/vectors/vectors.json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
}

// Negative run (TP-12): a vector file whose kid lacks the test- prefix makes
// the CI check exit non-zero.
func TestRun_NonTestKidFails(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.ReplaceAll(string(raw), `"kid": "test-prod-1"`, `"kid": "prod-1"`)
	if bad == string(raw) {
		t.Fatal("fixture: no test-prod-1 kid to replace")
	}
	path := filepath.Join(t.TempDir(), "bad-kid.json")
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{path}, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), `kid "prod-1" lacks the "test-" prefix`) {
		t.Errorf("stderr does not name the bad kid: %s", errOut.String())
	}
}

// Negative run (SPEC-013 TICKET-091): an ent_expect that the Go accessor does
// not produce makes the check exit non-zero.
func TestRun_WrongEntExpectFails(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	flipped := ""
	for _, c := range f["cases"].([]any) {
		c := c.(map[string]any)
		if c["name"] == "ent/pg-cdc/limit-negative" {
			c["ent_expect"] = map[string]any{"ok": true, "limits": map[string]int64{"max_slots": 1}}
			flipped = c["name"].(string)
		}
	}
	if flipped == "" {
		t.Fatal("fixture: no ent/pg-cdc/limit-negative case")
	}
	bad, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bad-ent.json")
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{path}, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), `case "ent/pg-cdc/limit-negative": ent: want no accessor error`) {
		t.Errorf("stderr does not name the bad case: %s", errOut.String())
	}
}

func TestRun_Usage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
