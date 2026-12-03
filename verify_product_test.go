package license

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// SPEC-012 TICKET-066: Claims.Product, AudiencePrefix, ValidProduct,
// WithProduct (TP-02, TP-03, TP-06..TP-09, SR-1 audience half, D5).

const (
	pgcdc     = "pg-cdc"
	kafkaSink = "kafka-sink"
)

// productToken signs otherwise-valid claims with the given iss, aud and
// product ("" leaves the product claim out, as in pre-SPEC-012 tokens).
func productToken(t *testing.T, key *ecdsa.PrivateKey, kid, iss string, aud []string, product string) string {
	t.Helper()
	c := validClaims()
	c.Issuer = iss
	c.Audience = aud
	c.Product = product
	return signES256(t, key, kid, c)
}

// pgcdcAud is the audience amk issues for pg-cdc tokens (SPEC-011).
var pgcdcAud = []string{Audience, AudiencePrefix + pgcdc}

// TP-07: the one product-name grammar (AR-06).
func TestValidProduct(t *testing.T) {
	cases := map[string]bool{
		pgcdc:                         true,
		kafkaSink:                     true,
		"a":                           true,
		"0":                           true,
		"a1-b2":                       true,
		"a-":                          true,
		strings.Repeat("a", 64):       true,
		"":                            false,
		"Bad":                         false,
		"PG-CDC":                      false,
		"a:b":                         false,
		"burnside:pg-cdc":             false,
		"-x":                          false,
		"a_b":                         false,
		"a.b":                         false,
		"a/b":                         false,
		" pg-cdc":                     false,
		"pg-cdc ":                     false,
		"pg-cdc\n":                    false,
		"pg cdc":                      false,
		"pg-cdé":                      false,
		strings.Repeat("a", 65):       false,
		"a" + strings.Repeat("-", 64): false,
	}
	for p, want := range cases {
		if got := ValidProduct(p); got != want {
			t.Errorf("ValidProduct(%q) = %v, want %v", p, got, want)
		}
	}
}

// TP-07: WithProduct with an invalid name makes NewVerifier error.
func TestWithProduct_RejectsInvalid(t *testing.T) {
	keys := newIssuerFixture(t).keys
	for _, p := range []string{
		"", "Bad", "a:b", "-x", "a_b", "a.b", " pg-cdc", "pg-cdc ", strings.Repeat("a", 65),
	} {
		v, err := NewVerifier(keys, testSub, WithProduct(p))
		if err == nil || v != nil {
			t.Errorf("WithProduct(%q): expected error and nil Verifier, got v=%v err=%v", p, v, err)
		}
	}
	for _, p := range []string{pgcdc, kafkaSink, "a", strings.Repeat("a", 64)} {
		v, err := NewVerifier(keys, testSub, WithProduct(p))
		if err != nil {
			t.Errorf("WithProduct(%q): unexpected error: %v", p, err)
			continue
		}
		if v.product != p || v.audience != AudiencePrefix+p {
			t.Errorf("WithProduct(%q): product=%q audience=%q", p, v.product, v.audience)
		}
	}
}

// TP-02: an invalid WithProduct or WithIssuer anywhere in the list errors,
// even when a valid one of the same option follows it.
func TestWithProduct_OptionOrder(t *testing.T) {
	keys := newIssuerFixture(t).keys
	invalid := map[string][]VerifierOption{
		"bad product then valid":              {WithProduct("Bad"), WithProduct(pgcdc)},
		"valid then bad product":              {WithProduct(pgcdc), WithProduct("Bad")},
		"empty product then valid":            {WithProduct(""), WithProduct(pgcdc)},
		"valid then 65-char product":          {WithProduct(pgcdc), WithProduct(strings.Repeat("a", 65))},
		"product then padded issuer":          {WithProduct(pgcdc), WithIssuer(" x")},
		"padded issuer then product":          {WithIssuer(" x"), WithProduct(pgcdc)},
		"issuer then bad product":             {WithIssuer(stagingIss), WithProduct("a:b")},
		"bad product then issuer":             {WithProduct("a:b"), WithIssuer(stagingIss)},
		"empty issuer, valid issuer, product": {WithIssuer(""), WithIssuer(stagingIss), WithProduct(pgcdc)},
		"bad product between valid":           {WithProduct(pgcdc), WithProduct("-x"), WithProduct(pgcdc)},
	}
	for name, opts := range invalid {
		if v, err := NewVerifier(keys, testSub, opts...); err == nil || v != nil {
			t.Errorf("%s: expected error and nil Verifier, got v=%v err=%v", name, v, err)
		}
	}

	// Valid lists in both orders build the same Verifier, with the same
	// accept/reject results on the TP-04/TP-06 tokens.
	f := newIssuerFixture(t)
	a := mustVerifier(t, f.keys, WithIssuer(stagingIss), WithProduct(pgcdc))
	b := mustVerifier(t, f.keys, WithProduct(pgcdc), WithIssuer(stagingIss))
	if a.issuer != b.issuer || a.product != b.product || a.audience != b.audience {
		t.Fatalf("order changed the result: a=(%q,%q,%q) b=(%q,%q,%q)",
			a.issuer, a.product, a.audience, b.issuer, b.product, b.audience)
	}
	tokens := map[string]string{
		"staging pg-cdc":     productToken(t, f.stagingKey, stagingKid, stagingIss, pgcdcAud, pgcdc),
		"prod pg-cdc":        productToken(t, f.prodKey, prodKid, prodIss, pgcdcAud, pgcdc),
		"staging kafka-sink": productToken(t, f.stagingKey, stagingKid, stagingIss, []string{AudiencePrefix + kafkaSink}, kafkaSink),
		"staging no product": productToken(t, f.stagingKey, stagingKid, stagingIss, pgcdcAud, ""),
	}
	for name, tok := range tokens {
		_, errA := a.Verify(context.Background(), tok)
		_, errB := b.Verify(context.Background(), tok)
		if (errA == nil) != (errB == nil) {
			t.Errorf("%s: order changed result: a=%v b=%v", name, errA, errB)
		}
		if want := name == "staging pg-cdc"; (errA == nil) != want {
			t.Errorf("%s: accepted=%v, want %v (err=%v)", name, errA == nil, want, errA)
		}
	}
}

// TP-06 / AC-3 / AC-18: WithProduct accept/reject matrix.
func TestVerify_WithProduct(t *testing.T) {
	f := newIssuerFixture(t)
	key, kid := f.prodKey, prodKid
	pg := mustVerifier(t, f.keys, WithProduct(pgcdc))
	ks := mustVerifier(t, f.keys, WithProduct(kafkaSink))
	twoAud := []string{AudiencePrefix + pgcdc, AudiencePrefix + kafkaSink}

	cases := []struct {
		name    string
		v       *Verifier
		aud     []string
		product string
		accept  bool
		audErr  bool // reject expected from the audience check (else the product check)
	}{
		{"pg-cdc token (amk shape)", pg, pgcdcAud, pgcdc, true, false},
		{"pg-cdc token, product audience only", pg, []string{AudiencePrefix + pgcdc}, pgcdc, true, false},
		{"another product", pg, []string{AudiencePrefix + kafkaSink}, kafkaSink, false, true},
		{"aud pg-cdc, product kafka-sink", pg, pgcdcAud, kafkaSink, false, false},
		{"aud kafka-sink, product pg-cdc", pg, []string{AudiencePrefix + kafkaSink}, pgcdc, false, true},
		{"no product (D5 legacy)", pg, pgcdcAud, "", false, false},
		{"two burnside audiences, product pg-cdc, WithProduct(pg-cdc)", pg, twoAud, pgcdc, true, false},
		{"two burnside audiences, product pg-cdc, WithProduct(kafka-sink)", ks, twoAud, pgcdc, false, false},
		{"two burnside audiences, product kafka-sink, WithProduct(pg-cdc)", pg, twoAud, kafkaSink, false, false},
		{"pg-cdc token on WithProduct(kafka-sink)", ks, pgcdcAud, pgcdc, false, true},
		{"kafka-sink token on WithProduct(kafka-sink)", ks, []string{AudiencePrefix + kafkaSink}, kafkaSink, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := productToken(t, key, kid, prodIss, tc.aud, tc.product)
			claims, err := tc.v.Verify(context.Background(), tok)
			if tc.accept {
				if err != nil {
					t.Fatalf("expected accept, got %v", err)
				}
				if claims.Product != tc.v.product || claims.Subject != testSub {
					t.Errorf("claims: product=%q sub=%q", claims.Product, claims.Subject)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection")
			}
			if tc.audErr != errors.Is(err, jwt.ErrTokenInvalidAudience) {
				t.Errorf("audience error = %v, want %v (err=%v)", !tc.audErr, tc.audErr, err)
			}
		})
	}
}

// TP-08: WithProduct replaces the audience value but never drops the check.
func TestVerify_WithProductKeepsAudienceCheck(t *testing.T) {
	f := newIssuerFixture(t)
	v := mustVerifier(t, f.keys, WithProduct(pgcdc))
	for name, aud := range map[string][]string{
		"burnside-saas only":     {Audience},
		"other":                  {"other"},
		"burnside-pg-cdc (no :)": {"burnside-pg-cdc"},
		"no aud":                 nil,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), productToken(t, f.prodKey, prodKid, prodIss, aud, pgcdc))
			if err == nil {
				t.Fatal("expected rejection")
			}
			if aud == nil {
				if !errors.Is(err, jwt.ErrTokenRequiredClaimMissing) {
					t.Errorf("expected required-claim error, got %v", err)
				}
				return
			}
			if !errors.Is(err, jwt.ErrTokenInvalidAudience) {
				t.Errorf("expected audience error, got %v", err)
			}
		})
	}
}

// TP-03 / SR-1: for every combination and order of WithIssuer/WithProduct,
// tokens with an arbitrary iss, iss = "" or no iss are rejected, and the
// parser always holds a non-empty issuer and audience.
//
// golang-jwt v5 reports an empty or absent iss as jwt.ErrTokenRequiredClaimMissing,
// not jwt.ErrTokenInvalidIssuer (same as TICKET-065); rejection is what SR-1
// requires.
func TestVerify_SR1OptionMatrix(t *testing.T) {
	f := newIssuerFixture(t)
	sets := []struct {
		name string
		opts []VerifierOption
		iss  string // issuer the set pins
		key  *ecdsa.PrivateKey
		kid  string
	}{
		{"none", nil, prodIss, f.prodKey, prodKid},
		{"WithIssuer", []VerifierOption{WithIssuer(stagingIss)}, stagingIss, f.stagingKey, stagingKid},
		{"WithProduct", []VerifierOption{WithProduct(pgcdc)}, prodIss, f.prodKey, prodKid},
		{"WithIssuer+WithProduct", []VerifierOption{WithIssuer(stagingIss), WithProduct(pgcdc)}, stagingIss, f.stagingKey, stagingKid},
		{"WithProduct+WithIssuer", []VerifierOption{WithProduct(pgcdc), WithIssuer(stagingIss)}, stagingIss, f.stagingKey, stagingKid},
	}
	for _, s := range sets {
		v := mustVerifier(t, f.keys, s.opts...)
		if v.issuer == "" || v.audience == "" || v.parser == nil {
			t.Fatalf("%s: issuer=%q audience=%q parser=%v", s.name, v.issuer, v.audience, v.parser)
		}
		if v.issuer != s.iss {
			t.Errorf("%s: issuer=%q want %q", s.name, v.issuer, s.iss)
		}

		// Tokens otherwise valid for every set: amk's pg-cdc shape.
		mapClaims := func() jwt.MapClaims {
			c := validMapClaims()
			c["aud"] = pgcdcAud
			c["product"] = pgcdc
			return c
		}
		emptyIss := mapClaims()
		emptyIss["iss"] = ""
		tokens := map[string]string{
			"arbitrary iss": productToken(t, s.key, s.kid, "https://evil.example", pgcdcAud, pgcdc),
			"iss empty":     signMap(t, s.key, s.kid, emptyIss),
			"iss absent":    signMap(t, s.key, s.kid, mapClaims()),
		}
		for tn, tok := range tokens {
			t.Run(s.name+"/"+tn, func(t *testing.T) {
				_, err := v.Verify(context.Background(), tok)
				if err == nil {
					t.Fatal("expected rejection")
				}
				want := jwt.ErrTokenRequiredClaimMissing
				if tn == "arbitrary iss" {
					want = jwt.ErrTokenInvalidIssuer
				}
				if !errors.Is(err, want) {
					t.Errorf("expected %v, got %v", want, err)
				}
			})
		}

		// Control: the same token with the pinned iss verifies.
		ok := mapClaims()
		ok["iss"] = s.iss
		if _, err := v.Verify(context.Background(), signMap(t, s.key, s.kid, ok)); err != nil {
			t.Errorf("%s: control token rejected: %v", s.name, err)
		}
	}
}

// TP-09 / AC-4: the default (pg-cdc legacy) Verifier is unchanged: it requires
// burnside-saas, ignores product, and returns Product populated.
func TestVerify_DefaultIgnoresProduct(t *testing.T) {
	f := newIssuerFixture(t)
	def := mustVerifier(t, f.keys)
	if def.product != "" || def.audience != Audience {
		t.Fatalf("default Verifier: product=%q audience=%q", def.product, def.audience)
	}
	cases := []struct {
		name    string
		aud     []string
		product string
		accept  bool
	}{
		{"burnside-saas, product pg-cdc", pgcdcAud, pgcdc, true},
		{"burnside-saas, product kafka-sink", []string{Audience}, kafkaSink, true},
		{"burnside-saas, no product", []string{Audience}, "", true},
		{"two burnside audiences + burnside-saas", []string{Audience, AudiencePrefix + pgcdc, AudiencePrefix + kafkaSink}, pgcdc, true},
		{"burnside:pg-cdc only (no burnside-saas)", []string{AudiencePrefix + pgcdc}, pgcdc, false},
		{"two burnside audiences, no burnside-saas", []string{AudiencePrefix + pgcdc, AudiencePrefix + kafkaSink}, pgcdc, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := def.Verify(context.Background(), productToken(t, f.prodKey, prodKid, prodIss, tc.aud, tc.product))
			if !tc.accept {
				if !errors.Is(err, jwt.ErrTokenInvalidAudience) {
					t.Fatalf("expected audience error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected accept, got %v", err)
			}
			if claims.Product != tc.product {
				t.Errorf("Product = %q, want %q", claims.Product, tc.product)
			}
		})
	}
}

// WithProduct composes with the other pins: sub, exp, alg still apply.
func TestVerify_WithProductKeepsOtherPins(t *testing.T) {
	f := newIssuerFixture(t)
	v := mustVerifier(t, f.keys, WithProduct(pgcdc))

	wrongSub := validClaims()
	wrongSub.Audience, wrongSub.Product, wrongSub.Subject = pgcdcAud, pgcdc, "cust_other"
	if _, err := v.Verify(context.Background(), signES256(t, f.prodKey, prodKid, wrongSub)); err == nil {
		t.Error("wrong sub accepted under WithProduct")
	}

	expired := validClaims()
	expired.Audience, expired.Product = pgcdcAud, pgcdc
	expired.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	if _, err := v.Verify(context.Background(), signES256(t, f.prodKey, prodKid, expired)); !errors.Is(err, jwt.ErrTokenExpired) {
		t.Errorf("expired token under WithProduct: %v", err)
	}
}
