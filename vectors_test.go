package license

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/dataalgebra-engineering/license-go/internal/vectors"
)

// SPEC-012 TICKET-067: committed test vectors for non-Go clients
// (TP-10..TP-12, SR-5). SPEC-013 TICKET-091 adds the ent cases and their
// ent_expect (TP-10, SR-10). Regenerate with `go run ./internal/vectorgen`.

const vectorFile = "testdata/vectors/vectors.json"

func loadVectors(t *testing.T) (vectors.File, []byte) {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f vectors.File
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return f, raw
}

// vectorKeys serves the vector JWKS over HTTP so the cases run through the
// same JWKSClient path a deployment uses.
func vectorKeys(t *testing.T, f vectors.File) *JWKSClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(f.JWKS)
	}))
	t.Cleanup(srv.Close)
	return NewJWKSClient(srv.URL)
}

// caseOptions returns the Verifier option lists for a case: one list, or both
// orders when issuer and product are both set (option order must not matter).
func caseOptions(o vectors.Options, extra ...VerifierOption) [][]VerifierOption {
	var iss, prod []VerifierOption
	if o.Issuer != "" {
		iss = append(iss, WithIssuer(o.Issuer))
	}
	if o.Product != "" {
		prod = append(prod, WithProduct(o.Product))
	}
	lists := [][]VerifierOption{append(append(append([]VerifierOption{}, extra...), iss...), prod...)}
	if len(iss) > 0 && len(prod) > 0 {
		lists = append(lists, append(append(append([]VerifierOption{}, extra...), prod...), iss...))
	}
	return lists
}

// reasonSentinels maps a reason that is a golang-jwt sentinel's text to that
// sentinel, so the Go suite also checks errors.Is for it.
var reasonSentinels = func() map[string]error {
	m := map[string]error{}
	for _, e := range []error{
		jwt.ErrTokenInvalidIssuer, jwt.ErrTokenRequiredClaimMissing,
		jwt.ErrTokenInvalidAudience, jwt.ErrTokenExpired,
	} {
		m[e.Error()] = e
	}
	return m
}()

// TP-10: every committed case verifies to its expect at verify_at, through
// the unexported clock hook, whatever the wall-clock date.
func TestVectors_VerifyAtVerifyAt(t *testing.T) {
	f, _ := loadVectors(t)
	keys := vectorKeys(t, f)
	at := time.Unix(f.VerifyAt, 0)
	clock := withClock(func() time.Time { return at })

	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			for i, opts := range caseOptions(c.Options, clock) {
				v, err := NewVerifier(keys, c.Sub, opts...)
				if err != nil {
					t.Fatalf("order %d: NewVerifier: %v", i, err)
				}
				claims, err := v.Verify(context.Background(), c.Token)
				switch c.Expect {
				case vectors.Accept:
					if err != nil {
						t.Fatalf("order %d: expected accept, got %v", i, err)
					}
					if claims.Subject != c.Sub {
						t.Errorf("order %d: sub = %q, want %q", i, claims.Subject, c.Sub)
					}
					if c.Options.Product != "" && claims.Product != c.Options.Product {
						t.Errorf("order %d: product = %q, want %q", i, claims.Product, c.Options.Product)
					}
					if c.EntExpect != nil {
						e, ok, err := claims.Entitlements()
						if err := c.EntExpect.Match(e.Limits, e.Features, ok, err); err != nil {
							t.Errorf("order %d: %v", i, err)
						}
					}
				case vectors.Reject:
					if err == nil {
						t.Fatalf("order %d: expected reject (%s), got accept", i, c.Reason)
					}
					if c.Reason == "" || !strings.Contains(err.Error(), c.Reason) {
						t.Errorf("order %d: error %q does not contain reason %q", i, err, c.Reason)
					}
					if s, ok := reasonSentinels[c.Reason]; ok && !errors.Is(err, s) {
						t.Errorf("order %d: errors.Is(err, %v) = false; err = %v", i, s, err)
					}
				default:
					t.Fatalf("expect = %q", c.Expect)
				}
			}
		})
	}
}

// The clock hook really controls time: at verify_at the accept cases pass, a
// year after their exp they are rejected as expired. This is what keeps CI
// green after the committed tokens have expired on the wall clock.
func TestVectors_ClockHookControlsTime(t *testing.T) {
	f, _ := loadVectors(t)
	keys := vectorKeys(t, f)
	later := withClock(func() time.Time { return time.Unix(f.VerifyAt, 0).Add(365 * 24 * time.Hour) })
	n := 0
	for _, c := range f.Cases {
		if c.Expect != vectors.Accept {
			continue
		}
		n++
		v, err := NewVerifier(keys, c.Sub, caseOptions(c.Options, later)[0]...)
		if err != nil {
			t.Fatalf("%s: NewVerifier: %v", c.Name, err)
		}
		if _, err := v.Verify(context.Background(), c.Token); !errors.Is(err, jwt.ErrTokenExpired) {
			t.Errorf("%s: a year after verify_at: want ErrTokenExpired, got %v", c.Name, err)
		}
	}
	if n == 0 {
		t.Fatal("no accept cases")
	}
}

// TP-11: the case list covers every SPEC-012 license-go AC and the Scope
// reject cases.
func TestVectors_Coverage(t *testing.T) {
	f, _ := loadVectors(t)
	got := map[string]string{}
	for _, c := range f.Cases {
		got[c.Name] = c.Expect
	}
	want := map[string]string{
		"issuer/default/prod-token":           vectors.Accept,
		"issuer/default/staging-token":        vectors.Reject,
		"issuer/staging/staging-token":        vectors.Accept,
		"issuer/staging/prod-token":           vectors.Reject,
		"issuer/staging+pg-cdc/staging-token": vectors.Accept,

		"product/default/legacy-no-product":                     vectors.Accept,
		"product/default/other-product-present":                 vectors.Accept,
		"product/pg-cdc/accept":                                 vectors.Accept,
		"product/kafka-sink/accept":                             vectors.Accept,
		"product/pg-cdc/other-product":                          vectors.Reject,
		"product/pg-cdc/mismatch-aud-pg-cdc-product-kafka-sink": vectors.Reject,
		"product/pg-cdc/mismatch-aud-kafka-sink-product-pg-cdc": vectors.Reject,
		"product/pg-cdc/missing-product":                        vectors.Reject,
		"product/pg-cdc/aud-burnside-saas-only":                 vectors.Reject,

		"two-aud/pg-cdc":                        vectors.Accept,
		"two-aud/kafka-sink":                    vectors.Reject,
		"two-aud/default":                       vectors.Reject,
		"two-aud-with-burnside-saas/pg-cdc":     vectors.Accept,
		"two-aud-with-burnside-saas/kafka-sink": vectors.Reject,
		"two-aud-with-burnside-saas/default":    vectors.Accept,

		"expiry/default/expired": vectors.Reject,
		"alg/default/none":       vectors.Reject,
	}
	for _, set := range []string{"default", "staging", "pg-cdc", "staging+pg-cdc"} {
		for _, v := range []string{"arbitrary-iss", "empty-iss", "absent-iss"} {
			want["issuer/"+set+"/"+v] = vectors.Reject
		}
	}
	for _, env := range []string{"default", "staging"} {
		for _, v := range []string{"trailing-slash", "upper-case", "http-scheme", "trailing-dot"} {
			want["canonical/"+env+"/"+v] = vectors.Reject
		}
	}
	// SPEC-013 TICKET-091 (TP-10): every ent case verifies (SR-10) and has an
	// ent_expect; the set of ent cases is exactly this one.
	entWant := map[string]string{ // "ok", "absent" or "error"
		"present":               "ok",
		"absent":                "absent",
		"null":                  "absent",
		"empty-object":          "ok",
		"unknown-top-level-key": "ok",
		"limits-wrong-type":     "error",
		"features-wrong-type":   "error",
		"limit-negative":        "error",
		"limit-non-integer":     "error",
		"limit-2pow53":          "error",
		// SPEC-013 TICKET-093: remaining edge cases.
		"limit-2pow53-minus-1":  "ok",
		"limit-exponent":        "error",
		"limit-string":          "error",
		"limits-null":           "error",
		"features-null":         "error",
		"features-null-element": "error",
		"not-object-array":      "error",
		"not-object-string":     "error",
	}
	entGot := map[string]bool{}
	for _, c := range f.Cases {
		if c.EntExpect == nil {
			if strings.HasPrefix(c.Name, "ent/") {
				t.Errorf("case %q: no ent_expect", c.Name)
			}
			continue
		}
		short := strings.TrimPrefix(c.Name, "ent/pg-cdc/")
		kind, known := entWant[short]
		if !known || short == c.Name {
			t.Errorf("unexpected ent case %q", c.Name)
			continue
		}
		entGot[short] = true
		want[c.Name] = vectors.Accept
		gotKind := "absent"
		if c.EntExpect.Error {
			gotKind = "error"
		} else if c.EntExpect.OK {
			gotKind = "ok"
		}
		if gotKind != kind {
			t.Errorf("case %q: ent_expect is %q, want %q", c.Name, gotKind, kind)
		}
	}
	for short := range entWant {
		if !entGot[short] {
			t.Errorf("missing ent case %q", "ent/pg-cdc/"+short)
		}
	}

	for name, expect := range want {
		if g, ok := got[name]; !ok {
			t.Errorf("missing case %q", name)
		} else if g != expect {
			t.Errorf("case %q: expect = %q, want %q", name, g, expect)
		}
	}
	// The case-name set is complete: no case outside the list (TP-10).
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected case %q", name)
		}
	}
	if len(f.Cases) != len(got) {
		t.Errorf("%d cases, %d distinct names", len(f.Cases), len(got))
	}

	// Empty or absent iss is a missing required claim; any other wrong iss is
	// an invalid issuer (TP-03).
	for _, c := range f.Cases {
		switch {
		case strings.HasSuffix(c.Name, "/empty-iss"), strings.HasSuffix(c.Name, "/absent-iss"):
			if c.Reason != jwt.ErrTokenRequiredClaimMissing.Error() {
				t.Errorf("%s: reason = %q", c.Name, c.Reason)
			}
		case strings.HasSuffix(c.Name, "/arbitrary-iss"), strings.HasPrefix(c.Name, "canonical/"):
			if c.Reason != jwt.ErrTokenInvalidIssuer.Error() {
				t.Errorf("%s: reason = %q", c.Name, c.Reason)
			}
		}
	}
}

// TP-12: no key material and test-only identities in the committed file.
func TestVectors_NoKeyMaterial(t *testing.T) {
	f, raw := loadVectors(t)
	if err := vectors.Check(raw); err != nil {
		t.Fatalf("vector check: %v", err)
	}
	if f.Warning != vectors.Warning {
		t.Errorf("warning = %q", f.Warning)
	}
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(f.JWKS, &jwks); err != nil {
		t.Fatal(err)
	}
	kids := map[string]bool{}
	for _, k := range jwks.Keys {
		for _, m := range []string{"d", "p", "q"} {
			if _, ok := k[m]; ok {
				t.Errorf("jwks key %v has private member %q", k["kid"], m)
			}
		}
		kid, _ := k["kid"].(string)
		kids[kid] = true
	}
	// Both kids in the one JWKS, so "the verifier trusts both keys" is exercised.
	if !kids["test-prod-1"] || !kids["test-staging-1"] || len(kids) != 2 {
		t.Errorf("kids = %v, want test-prod-1 and test-staging-1", kids)
	}
}

// TP-12: no PEM private key anywhere in the module tree.
func TestRepo_NoPrivateKeyPEM(t *testing.T) {
	marker := []byte("PRIVATE" + " KEY") // split so this file does not match itself
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return err
		}
		if bytes.Contains(b, marker) {
			t.Errorf("%s contains a PEM private key marker", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TP-10 wall-clock path: a small set generated at test time (never committed)
// and verified with the real clock, no hook.
func TestVectors_WallClock(t *testing.T) {
	prodKey, stagingKey := newKey(t), newKey(t)
	keys := mapKeys{prodKid: &prodKey.PublicKey, stagingKid: &stagingKey.PublicKey}
	sub := vectors.SubPrefix + "wallclock"
	now := time.Now()
	tok := func(key *ecdsa.PrivateKey, kid, iss string, exp time.Time) string {
		return signMap(t, key, kid, jwt.MapClaims{
			"iss": iss, "sub": sub, "aud": []string{Audience, AudiencePrefix + pgcdc}, "product": pgcdc,
			"plan": string(PlanPro), "channel": string(ChannelAWS), "jti": "jti_wallclock",
			"iat": now.Add(-time.Minute).Unix(), "exp": exp.Unix(),
		})
	}
	valid, expired := now.Add(time.Hour), now.Add(-time.Hour)

	cases := []struct {
		name string
		opts []VerifierOption
		tok  string
		want error // nil = accept
	}{
		{"default/prod-token", nil, tok(prodKey, prodKid, Issuer, valid), nil},
		{"default/staging-token", nil, tok(stagingKey, stagingKid, stagingIss, valid), jwt.ErrTokenInvalidIssuer},
		{"staging/staging-token", []VerifierOption{WithIssuer(stagingIss)}, tok(stagingKey, stagingKid, stagingIss, valid), nil},
		{"pg-cdc/accept", []VerifierOption{WithProduct(pgcdc)}, tok(prodKey, prodKid, Issuer, valid), nil},
		{"default/expired", nil, tok(prodKey, prodKid, Issuer, expired), jwt.ErrTokenExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewVerifier(keys, sub, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			_, err = v.Verify(context.Background(), tc.tok)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("expected accept, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}
