package vectors

import (
	"encoding/base64"
	"encoding/json"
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
