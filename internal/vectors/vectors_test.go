package vectors

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// fixture builds a minimal vector file. Tokens are unsigned placeholders:
// Check inspects only the header kid and payload sub.
func fixture(t *testing.T, mutate func(f map[string]any, key map[string]any, c map[string]any)) []byte {
	t.Helper()
	b64 := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	key := map[string]any{"kty": "EC", "crv": "P-256", "kid": "test-prod-1", "x": "AA", "y": "AA", "alg": "ES256", "use": "sig"}
	c := map[string]any{"name": "c1", "sub": "cust_test_a", "options": map[string]string{}, "expect": Accept, "reason": "",
		"token": b64(map[string]string{"alg": "ES256", "kid": "test-prod-1"}) + "." + b64(map[string]string{"sub": "cust_test_a"}) + ".sig"}
	f := map[string]any{"warning": Warning, "verify_at": 1796000000}
	if mutate != nil {
		mutate(f, key, c)
	}
	f["jwks"] = map[string]any{"keys": []any{key}}
	f["cases"] = []any{c}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCheck_Clean(t *testing.T) {
	if err := Check(fixture(t, nil)); err != nil {
		t.Fatalf("clean fixture: %v", err)
	}
}

func TestCheck_Rejects(t *testing.T) {
	tokenWith := func(kid, sub string) string {
		h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid})
		p, _ := json.Marshal(map[string]string{"sub": sub})
		return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + ".sig"
	}
	cases := map[string]struct {
		mutate func(f, key, c map[string]any)
		want   string
	}{
		"jwks kid prod-1": {func(_, k, c map[string]any) {
			k["kid"] = "prod-1"
			c["token"] = tokenWith("prod-1", "cust_test_a")
		}, `kid "prod-1" lacks the "test-" prefix`},
		"thumbprint-shaped kid": {func(_, k, _ map[string]any) {
			k["kid"] = "test-" + strings.Repeat("A", 38)
		}, "RFC 7638 thumbprint"},
		"private member d":   {func(_, k, _ map[string]any) { k["d"] = "AA" }, `member "d"`},
		"private member p":   {func(_, k, _ map[string]any) { k["p"] = "AA" }, `member "p"`},
		"private member q":   {func(_, k, _ map[string]any) { k["q"] = "AA" }, `member "q"`},
		"missing warning":    {func(f, _, _ map[string]any) { delete(f, "warning") }, "warning"},
		"missing verify_at":  {func(f, _, _ map[string]any) { delete(f, "verify_at") }, "verify_at"},
		"case sub":           {func(_, _, c map[string]any) { c["sub"] = "cust_real" }, `sub "cust_real"`},
		"token sub":          {func(_, _, c map[string]any) { c["token"] = tokenWith("test-prod-1", "cust_real") }, `token sub "cust_real"`},
		"token kid":          {func(_, _, c map[string]any) { c["token"] = tokenWith("prod-1", "cust_test_a") }, `kid "prod-1"`},
		"token kid not jwks": {func(_, _, c map[string]any) { c["token"] = tokenWith("test-other", "cust_test_a") }, "not in jwks"},
		"bad expect":         {func(_, _, c map[string]any) { c["expect"] = "maybe" }, "expect"},
		"ent_expect on reject": {func(_, _, c map[string]any) {
			c["expect"], c["reason"], c["ent_expect"] = Reject, "x", map[string]any{"ok": true}
		}, "ent is never an access decision"},
		"ent_expect ok and error": {func(_, _, c map[string]any) {
			c["ent_expect"] = map[string]any{"ok": true, "error": true}
		}, "error and ok are both true"},
		"ent_expect members without ok": {func(_, _, c map[string]any) {
			c["ent_expect"] = map[string]any{"ok": false, "features": []string{"a"}}
		}, "limits or features without ok"},
		"ent_expect limit 2^53": {func(_, _, c map[string]any) {
			c["ent_expect"] = map[string]any{"ok": true, "limits": map[string]int64{"n": 1 << 53}}
		}, "outside 0..2^53-1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := Check(fixture(t, tc.mutate))
			if err == nil {
				t.Fatal("expected Check to fail")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestCheckKid(t *testing.T) {
	for _, kid := range []string{"test-prod-1", "test-staging-1"} {
		if err := CheckKid(kid); err != nil {
			t.Errorf("%s: %v", kid, err)
		}
	}
	for _, kid := range []string{"", "prod-1", "Test-prod-1", "spec001-prod-1", "test-" + strings.Repeat("x", 38)} {
		if err := CheckKid(kid); err == nil {
			t.Errorf("%q: expected error", kid)
		}
	}
}

// A case without ent_expect decodes with a nil EntExpect, and one with it
// round-trips; older files are unchanged (SPEC-013 TICKET-091).
func TestCheck_EntExpectOptional(t *testing.T) {
	for name, mutate := range map[string]func(_, _, c map[string]any){
		"absent": nil,
		"ok": func(_, _, c map[string]any) {
			c["ent_expect"] = map[string]any{"ok": true, "limits": map[string]int64{"n": MaxEntLimit}, "features": []string{"a"}}
		},
		"not present": func(_, _, c map[string]any) { c["ent_expect"] = map[string]any{"ok": false} },
		"error":       func(_, _, c map[string]any) { c["ent_expect"] = map[string]any{"ok": false, "error": true} },
	} {
		t.Run(name, func(t *testing.T) {
			raw := fixture(t, mutate)
			if err := Check(raw); err != nil {
				t.Fatal(err)
			}
			var f File
			if err := json.Unmarshal(raw, &f); err != nil {
				t.Fatal(err)
			}
			if (f.Cases[0].EntExpect == nil) != (mutate == nil) {
				t.Errorf("EntExpect = %+v", f.Cases[0].EntExpect)
			}
		})
	}
}

func TestEntExpect_Match(t *testing.T) {
	errMalformed := errors.New("malformed")
	lim := map[string]int64{"a": 1, "b": 2}
	cases := []struct {
		name     string
		e        EntExpect
		limits   map[string]int64
		features []string
		ok       bool
		err      error
		want     string // "" = match
	}{
		{"ok equal", EntExpect{OK: true, Limits: lim, Features: []string{"x", "y"}}, lim, []string{"x", "y"}, true, nil, ""},
		{"ok nil equals empty", EntExpect{OK: true}, map[string]int64{}, []string{}, true, nil, ""},
		{"absent", EntExpect{}, nil, nil, false, nil, ""},
		{"error", EntExpect{Error: true}, nil, nil, false, errMalformed, ""},
		{"want error got ok", EntExpect{Error: true}, nil, nil, true, nil, "want an accessor error"},
		{"want ok got error", EntExpect{OK: true}, nil, nil, false, errMalformed, "want no accessor error"},
		{"want absent got ok", EntExpect{}, nil, nil, true, nil, "ok = true, want false"},
		{"limit value", EntExpect{OK: true, Limits: lim}, map[string]int64{"a": 1, "b": 3}, nil, true, nil, "limits ="},
		{"limit name", EntExpect{OK: true, Limits: lim}, map[string]int64{"a": 1, "c": 2}, nil, true, nil, "limits ="},
		{"limit count", EntExpect{OK: true, Limits: lim}, map[string]int64{"a": 1}, nil, true, nil, "limits ="},
		{"feature order", EntExpect{OK: true, Features: []string{"x", "y"}}, nil, []string{"y", "x"}, true, nil, "features ="},
		{"feature count", EntExpect{OK: true, Features: []string{"x"}}, nil, nil, true, nil, "features ="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.e.Match(tc.limits, tc.features, tc.ok, tc.err)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected mismatch: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestEntClaim(t *testing.T) {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for payload, want := range map[string]string{
		`{"sub":"cust_test_a"}`:                 "",
		`{"sub":"cust_test_a","ent":null}`:      "null",
		`{"sub":"cust_test_a","ent":{"x":1.5}}`: `{"x":1.5}`,
		`{"sub":"cust_test_a","ent":"limits"}`:  `"limits"`,
	} {
		got, err := EntClaim(b64(`{"alg":"ES256"}`) + "." + b64(payload) + ".sig")
		if err != nil {
			t.Fatalf("%s: %v", payload, err)
		}
		if string(got) != want {
			t.Errorf("%s: ent = %q, want %q", payload, got, want)
		}
	}
	if _, err := EntClaim("a.b"); err == nil {
		t.Error("two-part token: expected error")
	}
}
