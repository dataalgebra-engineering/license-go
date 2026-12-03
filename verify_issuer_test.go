package license

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// SPEC-012 TICKET-065: WithIssuer and IssuerMismatchError (TP-01..TP-05, SR-1).

const (
	prodIss    = Issuer
	stagingIss = "https://license-staging.burnsideproject.ai"
	prodKid    = "test-prod-1"
	stagingKid = "test-staging-1"
)

// mapKeys is an in-memory key source. The fixture holds both the prod and the
// staging key, so "the verifier trusts both keys" is the default case.
type mapKeys map[string]*ecdsa.PublicKey

func (m mapKeys) KeyByID(_ context.Context, kid string) (*ecdsa.PublicKey, error) {
	if k, ok := m[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

type issuerFixture struct {
	prodKey, stagingKey *ecdsa.PrivateKey
	keys                mapKeys
}

func newIssuerFixture(t *testing.T) issuerFixture {
	t.Helper()
	p, s := newKey(t), newKey(t)
	return issuerFixture{
		prodKey: p, stagingKey: s,
		keys: mapKeys{prodKid: &p.PublicKey, stagingKid: &s.PublicKey},
	}
}

// tokenWithIss signs otherwise-valid claims carrying iss.
func tokenWithIss(t *testing.T, key *ecdsa.PrivateKey, kid, iss string) string {
	t.Helper()
	c := validClaims()
	c.Issuer = iss
	return signES256(t, key, kid, c)
}

// signMap signs raw map claims (used for an explicit "iss": "" and absent iss,
// which RegisteredClaims cannot express because of omitempty).
func signMap(t *testing.T, key *ecdsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func validMapClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"sub": testSub, "aud": []string{Audience}, "jti": "jti_map",
		"plan": string(PlanPro), "channel": string(ChannelAWS),
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
	}
}

func mustVerifier(t *testing.T, keys keySource, opts ...VerifierOption) *Verifier {
	t.Helper()
	v, err := NewVerifier(keys, testSub, opts...)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// TP-01: empty and whitespace-padded values are rejected; no https rule (AR-06).
func TestWithIssuer_RejectsEmptyAndPadded(t *testing.T) {
	keys := newIssuerFixture(t).keys
	for _, iss := range []string{"", " ", " x", "x ", "\tx", "x\n", " " + stagingIss} {
		v, err := NewVerifier(keys, testSub, WithIssuer(iss))
		if err == nil {
			t.Errorf("WithIssuer(%q): expected error", iss)
		}
		if v != nil {
			t.Errorf("WithIssuer(%q): expected nil Verifier", iss)
		}
	}
	for _, iss := range []string{stagingIss, prodIss, "http://keyserver:8080"} {
		v, err := NewVerifier(keys, testSub, WithIssuer(iss))
		if err != nil {
			t.Errorf("WithIssuer(%q): unexpected error: %v", iss, err)
			continue
		}
		if v.issuer != iss {
			t.Errorf("WithIssuer(%q): pinned %q", iss, v.issuer)
		}
	}
}

// TP-02: an invalid WithIssuer anywhere in the list errors; a later valid one
// cannot mask it.
func TestWithIssuer_OptionOrder(t *testing.T) {
	keys := newIssuerFixture(t).keys
	invalid := map[string][]VerifierOption{
		"empty then valid":     {WithIssuer(""), WithIssuer(stagingIss)},
		"valid then empty":     {WithIssuer(stagingIss), WithIssuer("")},
		"padded then valid":    {WithIssuer(" x"), WithIssuer(stagingIss)},
		"valid then padded":    {WithIssuer(stagingIss), WithIssuer("x ")},
		"leeway then empty":    {WithVerifyLeeway(time.Second), WithIssuer("")},
		"empty then leeway":    {WithIssuer(""), WithVerifyLeeway(time.Second)},
		"two invalid":          {WithIssuer("\tx"), WithIssuer("")},
		"valid, empty, valid":  {WithIssuer(prodIss), WithIssuer(""), WithIssuer(stagingIss)},
		"padded between valid": {WithIssuer(stagingIss), WithIssuer("x\n"), WithIssuer(stagingIss)},
	}
	for name, opts := range invalid {
		if v, err := NewVerifier(keys, testSub, opts...); err == nil || v != nil {
			t.Errorf("%s: expected error and nil Verifier, got v=%v err=%v", name, v, err)
		}
	}

	// Valid lists in either order build Verifiers with the same pin.
	a := mustVerifier(t, keys, WithIssuer(stagingIss), WithVerifyLeeway(time.Second))
	b := mustVerifier(t, keys, WithVerifyLeeway(time.Second), WithIssuer(stagingIss))
	if a.issuer != stagingIss || b.issuer != stagingIss || a.leeway != b.leeway {
		t.Errorf("order changed the result: a=(%q,%v) b=(%q,%v)", a.issuer, a.leeway, b.issuer, b.leeway)
	}
}

// The parser is always built with a non-empty expected issuer (SR-1).
func TestNewVerifier_IssuerNeverEmpty(t *testing.T) {
	keys := newIssuerFixture(t).keys
	for name, opts := range map[string][]VerifierOption{
		"default":      nil,
		"leeway only":  {WithVerifyLeeway(time.Second)},
		"with issuer":  {WithIssuer(stagingIss)},
		"http keysrv":  {WithIssuer("http://keyserver:8080")},
		"issuer twice": {WithIssuer(prodIss), WithIssuer(stagingIss)},
	} {
		v := mustVerifier(t, keys, opts...)
		if v.issuer == "" || v.parser == nil {
			t.Errorf("%s: issuer=%q parser=%v", name, v.issuer, v.parser)
		}
	}
	if v := mustVerifier(t, keys); v.issuer != Issuer {
		t.Errorf("default issuer = %q, want %q", v.issuer, Issuer)
	}
}

// TP-04: environment isolation with both keys trusted.
func TestVerify_IssuerIsolation(t *testing.T) {
	f := newIssuerFixture(t)
	prodTok := tokenWithIss(t, f.prodKey, prodKid, prodIss)
	stgTok := tokenWithIss(t, f.stagingKey, stagingKid, stagingIss)

	def := mustVerifier(t, f.keys)
	stg := mustVerifier(t, f.keys, WithIssuer(stagingIss))

	cases := []struct {
		name   string
		v      *Verifier
		tok    string
		accept bool
	}{
		{"default + prod", def, prodTok, true},
		{"default + staging", def, stgTok, false},
		{"WithIssuer(staging) + staging", stg, stgTok, true},
		{"WithIssuer(staging) + prod", stg, prodTok, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := tc.v.Verify(context.Background(), tc.tok)
			if tc.accept {
				if err != nil {
					t.Fatalf("expected accept, got %v", err)
				}
				if claims.Subject != testSub {
					t.Errorf("sub = %q", claims.Subject)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection")
			}
			if !errors.Is(err, jwt.ErrTokenInvalidIssuer) {
				t.Errorf("expected issuer error, got %v", err)
			}
		})
	}
}

// WithIssuer does not require https: an http:// keyserver issuer verifies (AR-06).
func TestVerify_WithIssuerHTTP(t *testing.T) {
	f := newIssuerFixture(t)
	const ks = "http://keyserver:8080"
	v := mustVerifier(t, f.keys, WithIssuer(ks))
	if _, err := v.Verify(context.Background(), tokenWithIss(t, f.prodKey, prodKid, ks)); err != nil {
		t.Fatalf("http issuer: %v", err)
	}
}

// Exact match: near-miss spellings of the prod issuer are rejected.
func TestVerify_IssuerExactMatch(t *testing.T) {
	f := newIssuerFixture(t)
	def := mustVerifier(t, f.keys)
	for _, iss := range []string{
		prodIss + "/", "https://LICENSE.burnsideproject.ai", "http://license.burnsideproject.ai",
		"https://license.burnsideproject.ai.", " " + prodIss,
	} {
		_, err := def.Verify(context.Background(), tokenWithIss(t, f.prodKey, prodKid, iss))
		var mm *IssuerMismatchError
		if !errors.As(err, &mm) || mm.Got != iss {
			t.Errorf("iss %q: expected IssuerMismatchError with Got=%q, got %v", iss, iss, err)
		}
	}
}

// Tokens with an arbitrary iss, iss = "" or no iss are rejected by the
// default Verifier and by WithIssuer(x) (SR-1).
func TestVerify_ArbitraryEmptyMissingIssuer(t *testing.T) {
	f := newIssuerFixture(t)
	verifiers := map[string]*Verifier{
		"default":             mustVerifier(t, f.keys),
		"WithIssuer(staging)": mustVerifier(t, f.keys, WithIssuer(stagingIss)),
	}

	emptyIss := validMapClaims()
	emptyIss["iss"] = ""
	tokens := map[string]string{
		"arbitrary iss": tokenWithIss(t, f.prodKey, prodKid, "https://evil.example"),
		"iss empty":     signMap(t, f.prodKey, prodKid, emptyIss),
		"iss absent":    signMap(t, f.prodKey, prodKid, validMapClaims()),
	}

	for vn, v := range verifiers {
		for tn, tok := range tokens {
			t.Run(vn+"/"+tn, func(t *testing.T) {
				_, err := v.Verify(context.Background(), tok)
				if err == nil {
					t.Fatal("expected rejection")
				}
				var mm *IssuerMismatchError
				if tn == "arbitrary iss" {
					if !errors.Is(err, jwt.ErrTokenInvalidIssuer) || !errors.As(err, &mm) {
						t.Errorf("expected IssuerMismatchError, got %v", err)
					}
					return
				}
				// golang-jwt reports an empty or absent iss as a missing
				// required claim, not as an issuer mismatch.
				if !errors.Is(err, jwt.ErrTokenRequiredClaimMissing) {
					t.Errorf("expected required-claim error, got %v", err)
				}
				if errors.As(err, &mm) {
					t.Errorf("unexpected IssuerMismatchError for %s: %v", tn, err)
				}
			})
		}
	}

	// Control: the map-claims fixture verifies once iss is set correctly.
	ok := validMapClaims()
	ok["iss"] = prodIss
	if _, err := verifiers["default"].Verify(context.Background(), signMap(t, f.prodKey, prodKid, ok)); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
}

// TP-05: IssuerMismatchError semantics, and only after the signature verified.
func TestVerify_IssuerMismatchError(t *testing.T) {
	f := newIssuerFixture(t)
	ctx := context.Background()

	t.Run("staging on default", func(t *testing.T) {
		v := mustVerifier(t, f.keys)
		_, err := v.Verify(ctx, tokenWithIss(t, f.stagingKey, stagingKid, stagingIss))
		if !errors.Is(err, jwt.ErrTokenInvalidIssuer) {
			t.Fatalf("errors.Is ErrTokenInvalidIssuer: false (%v)", err)
		}
		if !errors.Is(err, jwt.ErrTokenInvalidClaims) {
			t.Errorf("original golang-jwt error chain lost: %v", err)
		}
		var mm *IssuerMismatchError
		if !errors.As(err, &mm) {
			t.Fatalf("errors.As IssuerMismatchError: false (%v)", err)
		}
		if mm.Expected != prodIss || mm.Got != stagingIss {
			t.Errorf("Expected=%q Got=%q", mm.Expected, mm.Got)
		}
	})

	t.Run("prod on WithIssuer(staging)", func(t *testing.T) {
		v := mustVerifier(t, f.keys, WithIssuer(stagingIss))
		_, err := v.Verify(ctx, tokenWithIss(t, f.prodKey, prodKid, prodIss))
		var mm *IssuerMismatchError
		if !errors.As(err, &mm) || mm.Expected != stagingIss || mm.Got != prodIss {
			t.Fatalf("expected IssuerMismatchError{%q,%q}, got %v", stagingIss, prodIss, err)
		}
	})

	t.Run("Error names both values", func(t *testing.T) {
		msg := (&IssuerMismatchError{Expected: prodIss, Got: stagingIss}).Error()
		for _, want := range []string{prodIss, stagingIss} {
			if !strings.Contains(msg, want) {
				t.Errorf("Error() = %q, missing %q", msg, want)
			}
		}
	})

	t.Run("bad signature and wrong iss gives signature error", func(t *testing.T) {
		v := mustVerifier(t, f.keys)
		// staging iss, signed with a key the source does not hold under this kid
		tok := tokenWithIss(t, newKey(t), stagingKid, stagingIss)
		_, err := v.Verify(ctx, tok)
		if !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
			t.Fatalf("expected signature error, got %v", err)
		}
		var mm *IssuerMismatchError
		if errors.As(err, &mm) || errors.Is(err, jwt.ErrTokenInvalidIssuer) {
			t.Errorf("issuer error leaked before signature check: %v", err)
		}
	})

	t.Run("corrupted signature and wrong iss gives signature error", func(t *testing.T) {
		v := mustVerifier(t, f.keys)
		tok := tokenWithIss(t, f.stagingKey, stagingKid, stagingIss)
		// flip a character in the middle of the signature segment
		b := []byte(tok)
		i := len(b) - 10
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		_, err := v.Verify(ctx, string(b))
		if !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
			t.Fatalf("expected signature error, got %v", err)
		}
		var mm *IssuerMismatchError
		if errors.As(err, &mm) {
			t.Errorf("unexpected IssuerMismatchError: %v", err)
		}
	})

	t.Run("unknown kid and wrong iss gives key error", func(t *testing.T) {
		v := mustVerifier(t, f.keys)
		_, err := v.Verify(ctx, tokenWithIss(t, f.stagingKey, "test-unknown-1", stagingIss))
		if !errors.Is(err, jwt.ErrTokenUnverifiable) {
			t.Fatalf("expected key error, got %v", err)
		}
		var mm *IssuerMismatchError
		if errors.As(err, &mm) {
			t.Errorf("unexpected IssuerMismatchError: %v", err)
		}
	})
}
