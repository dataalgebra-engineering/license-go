package license

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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
	// SPEC-015 TICKET-137 (TP-03, SR-08): cross-product isolation.
	for name, expect := range crossProductWant {
		want[name] = expect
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

// crossProductWant is the SPEC-015 SR-08 cross-product case set (TP-03 items
// 1-7) with each case's expected outcome and reason. "B token" is a
// burnside-test token: aud ["burnside:burnside-test"], product burnside-test.
var crossProductWant = map[string]string{
	"cross-product/pg-cdc/burnside-test-token":                              vectors.Reject, // 1
	"cross-product/default/burnside-test-token":                             vectors.Reject, // 2 (no fallback)
	"cross-product/burnside-test/pg-cdc-token":                              vectors.Reject, // 3
	"cross-product/burnside-test/accept":                                    vectors.Accept, // 4
	"cross-product/burnside-test/mismatch-aud-burnside-test-product-pg-cdc": vectors.Reject, // 5
	"cross-product/burnside-test/staging-token":                             vectors.Reject, // 6 (QA T-8)
	"cross-product/burnside-test/foreign-sub":                               vectors.Reject, // 7 (QA T-8)
}

// TP-03 (SPEC-015 TICKET-137, SR-08): the cross-product cases carry the
// tokens and Verifier options the spec states, so their expect values pin
// product isolation rather than some unrelated failure. The B-token cases
// 1, 2 and 4 share one token: the same token fails WithProduct("pg-cdc") and
// the default Verifier and passes only WithProduct("burnside-test").
func TestVectors_CrossProduct(t *testing.T) {
	const bt = "burnside-test"
	f, _ := loadVectors(t)
	byName := map[string]vectors.Case{}
	for _, c := range f.Cases {
		byName[c.Name] = c
	}
	claimsOf := func(name string) (vectors.Case, jwt.MapClaims, string) {
		t.Helper()
		c, ok := byName[name]
		if !ok {
			t.Fatalf("missing case %q", name)
		}
		mc := jwt.MapClaims{}
		tok, _, err := jwt.NewParser().ParseUnverified(c.Token, mc)
		if err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
		kid, _ := tok.Header["kid"].(string)
		return c, mc, kid
	}
	aud := func(mc jwt.MapClaims) []string {
		a, err := mc.GetAudience()
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	isB := func(name string, mc jwt.MapClaims) {
		t.Helper()
		if a := aud(mc); len(a) != 1 || a[0] != AudiencePrefix+bt {
			t.Errorf("%s: aud = %v, want [%s]", name, a, AudiencePrefix+bt)
		}
		if mc["product"] != bt {
			t.Errorf("%s: product = %v, want %s", name, mc["product"], bt)
		}
	}
	wantCase := func(c vectors.Case, issuer, product, reason string) {
		t.Helper()
		if c.Options.Issuer != issuer || c.Options.Product != product {
			t.Errorf("%s: options = %+v, want issuer %q product %q", c.Name, c.Options, issuer, product)
		}
		if c.Reason != reason {
			t.Errorf("%s: reason = %q, want %q", c.Name, c.Reason, reason)
		}
	}
	rAud := jwt.ErrTokenInvalidAudience.Error()

	// 1, 2, 4: one prod-issued B token, pinned to the case's sub.
	accept, bClaims, bKid := claimsOf("cross-product/burnside-test/accept")
	isB(accept.Name, bClaims)
	if bClaims["iss"] != Issuer || bKid != prodKid || bClaims["sub"] != accept.Sub {
		t.Errorf("B token: iss %v kid %q sub %v, want %s %s %s", bClaims["iss"], bKid, bClaims["sub"], Issuer, prodKid, accept.Sub)
	}
	wantCase(accept, "", bt, "")
	for name, product := range map[string]string{
		"cross-product/pg-cdc/burnside-test-token":  pgcdc,
		"cross-product/default/burnside-test-token": "",
	} {
		c, _, _ := claimsOf(name)
		if c.Token != accept.Token || c.Sub != accept.Sub {
			t.Errorf("%s: not the accepted B token and sub", name)
		}
		wantCase(c, "", product, rAud)
	}

	// 3: a pg-cdc token under WithProduct("burnside-test").
	c, mc, _ := claimsOf("cross-product/burnside-test/pg-cdc-token")
	if mc["product"] != pgcdc || slices.Contains(aud(mc), AudiencePrefix+bt) {
		t.Errorf("%s: product %v aud %v, want a pg-cdc token", c.Name, mc["product"], aud(mc))
	}
	wantCase(c, "", bt, rAud)

	// 5: aud matches, product does not (non-Go rule: aud and product).
	c, mc, _ = claimsOf("cross-product/burnside-test/mismatch-aud-burnside-test-product-pg-cdc")
	if a := aud(mc); len(a) != 1 || a[0] != AudiencePrefix+bt || mc["product"] != pgcdc {
		t.Errorf("%s: aud %v product %v", c.Name, a, mc["product"])
	}
	wantCase(c, "", bt, "does not match expected product")

	// 6: a staging B token under a prod-configured Verifier (no WithIssuer).
	c, mc, kid := claimsOf("cross-product/burnside-test/staging-token")
	isB(c.Name, mc)
	if mc["iss"] != stagingIss || kid != stagingKid {
		t.Errorf("%s: iss %v kid %q, want %s %s", c.Name, mc["iss"], kid, stagingIss, stagingKid)
	}
	wantCase(c, "", bt, jwt.ErrTokenInvalidIssuer.Error())

	// 7: a prod B token for another org.
	c, mc, _ = claimsOf("cross-product/burnside-test/foreign-sub")
	isB(c.Name, mc)
	if sub, _ := mc["sub"].(string); sub == c.Sub || !strings.HasPrefix(sub, vectors.SubPrefix) || mc["iss"] != Issuer {
		t.Errorf("%s: token sub %q iss %v, case sub %q", c.Name, sub, mc["iss"], c.Sub)
	}
	wantCase(c, "", bt, "does not match pinned customer_id")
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

// SPEC-015 TICKET-136 (TP-02, SR-09): the /token request-body vectors. The
// file pins the server's parsing (spec §1 step 1); license-go has no parser.
// These tests check the file's schema, its exact case set and the TokenRequest
// round trip. Never edit an expectation to match a server: the reviewed file
// wins.

const tokenRequestFile = "testdata/vectors/token_request.json"

// badRequest is the expect.status value of a 400 case.
const badRequest = "bad_request"

type tokenRequestFileT struct {
	Description  string             `json:"description"`
	MaxBodyBytes int                `json:"max_body_bytes"`
	Cases        []tokenRequestCase `json:"cases"`
}

// tokenRequestCase is one vector: the decoded request body is Body, or
// BodyB64 base64-decoded (exactly one is present); Expect is
// {"status":"bad_request"} or {"product":"<name or empty>"}.
type tokenRequestCase struct {
	Name    string  `json:"name"`
	Body    *string `json:"body"`
	BodyB64 *string `json:"body_b64"`
	Expect  struct {
		Status  *string `json:"status"`
		Product *string `json:"product"`
	} `json:"expect"`
}

// decoded returns the case's request body bytes.
func (c tokenRequestCase) decoded() ([]byte, error) {
	switch {
	case c.Body != nil && c.BodyB64 != nil:
		return nil, errors.New("both body and body_b64")
	case c.Body != nil:
		return []byte(*c.Body), nil
	case c.BodyB64 != nil:
		return base64.StdEncoding.Strict().DecodeString(*c.BodyB64)
	}
	return nil, errors.New("neither body nor body_b64")
}

func loadTokenRequestVectors(t *testing.T) tokenRequestFileT {
	t.Helper()
	raw, err := os.ReadFile(tokenRequestFile)
	if err != nil {
		t.Fatalf("read request vectors: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f tokenRequestFileT
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("decode request vectors: %v", err)
	}
	return f
}

// wantTokenRequestCases is the exact SR-09 case set: name -> the expected
// product, or badRequest for a 400.
var wantTokenRequestCases = func() map[string]string {
	long64 := strings.Repeat("a", 64)
	m := map[string]string{
		// No product (pg-cdc).
		"empty/no-body":              "",
		"empty/whitespace":           "",
		"empty/empty-object":         "",
		"empty/null":                 "",
		"empty/product-empty-string": "",
		"empty/product-null":         "",
		"empty/unknown-key-only":     "",
		// A valid name; catalog membership is never checked here.
		"valid/pg-cdc":                      "pg-cdc",
		"valid/burnside-test":               "burnside-test",
		"valid/not-in-catalog":              "kafka-sink",
		"valid/unknown-key-ignored":         "burnside-test",
		"valid/nested-case-variant-ignored": "pg-cdc",
		"valid/surrounding-whitespace":      "pg-cdc",
		"valid/escaped-key":                 "pg-cdc",
		"valid/escaped-value":               "pg-cdc",
		"valid/max-length-64":               long64,
		// Size, after decoding.
		"size/1024-valid":      "pg-cdc",
		"size/1025-oversize":   badRequest,
		"size/1025-whitespace": badRequest,
	}
	for _, n := range []string{
		"invalid-name/upper-case", "invalid-name/hash", "invalid-name/leading-hyphen", "invalid-name/colon",
		"invalid-name/space", "invalid-name/too-long-65", "invalid-name/invalid-utf8",
		"non-string/number", "non-string/true", "non-string/object", "non-string/array",
		"non-object/array", "non-object/string", "non-object/number", "non-object/true",
		"non-object/array-of-object", "non-object/binary", "non-object/utf8-bom",
		"malformed/unterminated", "malformed/trailing-comma", "malformed/ignored-key-bad-value",
		"trailing/two-objects", "trailing/garbage", "trailing/after-product", "trailing/null-then-object",
		"duplicate/same-value", "duplicate/different-value", "duplicate/null-then-value",
		"case-variant/title", "case-variant/upper", "case-variant/with-product-after",
		"case-variant/with-product-before", "case-variant/null-value",
	} {
		m[n] = badRequest
	}
	return m
}()

// TP-02: every case is well formed, the case-name set is exactly the SR-09
// list with its expected outcomes, and the 1024/1025-byte pair is exact.
func TestTokenRequestVectors_Schema(t *testing.T) {
	f := loadTokenRequestVectors(t)
	if f.MaxBodyBytes != 1024 {
		t.Errorf("max_body_bytes = %d, want 1024", f.MaxBodyBytes)
	}
	if f.Description == "" {
		t.Error("description missing")
	}
	got := map[string]string{}
	for _, c := range f.Cases {
		if _, dup := got[c.Name]; dup {
			t.Errorf("case %q: duplicate name", c.Name)
		}
		body, err := c.decoded()
		if err != nil {
			t.Errorf("case %q: body: %v", c.Name, err)
			continue
		}
		var outcome string
		switch e := c.Expect; {
		case (e.Status == nil) == (e.Product == nil):
			t.Errorf("case %q: expect must have exactly one of status and product", c.Name)
			continue
		case e.Status != nil:
			if *e.Status != badRequest {
				t.Errorf("case %q: expect.status = %q, want %q", c.Name, *e.Status, badRequest)
			}
			outcome = badRequest
		default:
			if p := *e.Product; p != "" && !ValidProduct(p) {
				t.Errorf("case %q: expect.product %q fails ValidProduct", c.Name, p)
			}
			if len(body) > f.MaxBodyBytes {
				t.Errorf("case %q: %d-byte body cannot be accepted (max %d)", c.Name, len(body), f.MaxBodyBytes)
			}
			outcome = *e.Product
		}
		got[c.Name] = outcome
		switch {
		case strings.HasPrefix(c.Name, "size/1024-") && len(body) != 1024,
			strings.HasPrefix(c.Name, "size/1025-") && len(body) != 1025:
			t.Errorf("case %q: decoded body is %d bytes", c.Name, len(body))
		}
	}
	for name, want := range wantTokenRequestCases {
		if g, ok := got[name]; !ok {
			t.Errorf("missing case %q", name)
		} else if g != want {
			t.Errorf("case %q: expect = %q, want %q", name, g, want)
		}
	}
	for name := range got {
		if _, ok := wantTokenRequestCases[name]; !ok {
			t.Errorf("unexpected case %q", name)
		}
	}
}

// TP-02: for every accepted case, a client's TokenRequest for that product
// encodes to a body that decodes to the same product ({} for no product).
func TestTokenRequestVectors_RoundTrip(t *testing.T) {
	f := loadTokenRequestVectors(t)
	n := 0
	for _, c := range f.Cases {
		if c.Expect.Product == nil {
			continue
		}
		n++
		p := *c.Expect.Product
		b, err := json.Marshal(TokenRequest{Product: p})
		if err != nil {
			t.Fatalf("case %q: marshal: %v", c.Name, err)
		}
		var back TokenRequest
		if err := json.Unmarshal(b, &back); err != nil || back.Product != p {
			t.Errorf("case %q: %s decodes to %q (err %v), want %q", c.Name, b, back.Product, err, p)
		}
		if p == "" && string(b) != `{}` {
			t.Errorf("case %q: no-product request encodes to %s, want {}", c.Name, b)
		}
	}
	if n == 0 {
		t.Fatal("no accepted cases")
	}
}
