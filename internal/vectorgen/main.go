// Command vectorgen regenerates testdata/vectors/vectors.json, the license-go
// test vectors for non-Go clients (SPEC-012 TICKET-067).
//
// Every run makes fresh ephemeral P-256 keys in memory, signs the cases, and
// writes only the public JWKS and the signed tokens. The private keys are
// never written anywhere: regenerating the file re-keys it (SR-5).
//
//	go run ./internal/vectorgen            # verify_at = now
//	go run ./internal/vectorgen -verify-at 1796000000
//
// The expected result of each case is stated here, from the spec, and is never
// derived by running the Verifier; vectors_test.go checks the Verifier against it.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	license "github.com/dataalgebra-engineering/license-go"
	"github.com/dataalgebra-engineering/license-go/internal/vectors"
)

const (
	prodKid    = vectors.KidPrefix + "prod-1"
	stagingKid = vectors.KidPrefix + "staging-1"
	sub        = vectors.SubPrefix + "vectors"

	prodIss    = license.Issuer
	stagingIss = "https://license-staging.burnsideproject.ai"

	pgcdc        = "pg-cdc"
	kafkaSink    = "kafka-sink"
	burnsideTest = "burnside-test" // the test product (SPEC-015 D8 Q5)

	foreignSub = vectors.SubPrefix + "foreign" // another org's subject (SPEC-015 SR-08)

	ttl = 72 * time.Hour // realistic token TTL: accept cases expire after verify_at
)

// reason substrings (of the Go error text).
var (
	rIss       = jwt.ErrTokenInvalidIssuer.Error()
	rMissing   = jwt.ErrTokenRequiredClaimMissing.Error()
	rAud       = jwt.ErrTokenInvalidAudience.Error()
	rExpired   = jwt.ErrTokenExpired.Error()
	rProduct   = "does not match expected product"
	rAlgNone   = "signing method none is invalid"
	rSub       = "does not match pinned customer_id"
	pgcdcAud   = []string{license.Audience, license.AudiencePrefix + pgcdc}
	kafkaAud   = []string{license.AudiencePrefix + kafkaSink}
	twoAud     = []string{license.AudiencePrefix + pgcdc, license.AudiencePrefix + kafkaSink}
	twoAudSaas = []string{license.Audience, license.AudiencePrefix + pgcdc, license.AudiencePrefix + kafkaSink}
	btAud      = []string{license.AudiencePrefix + burnsideTest}
)

type signer struct {
	key *ecdsa.PrivateKey
	kid string
}

type gen struct {
	verifyAt      time.Time
	prod, staging signer
	jti           int
	cases         []vectors.Case
}

func main() {
	out := flag.String("out", "testdata/vectors/vectors.json", "output file")
	at := flag.Int64("verify-at", 0, "verify_at as Unix seconds (default: now)")
	flag.Parse()

	verifyAt := time.Now().Truncate(time.Second)
	if *at > 0 {
		verifyAt = time.Unix(*at, 0)
	}
	if err := run(*out, verifyAt); err != nil {
		fmt.Fprintln(os.Stderr, "vectorgen:", err)
		os.Exit(1)
	}
}

func run(out string, verifyAt time.Time) error {
	prodKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	stagingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	g := &gen{
		verifyAt: verifyAt,
		prod:     signer{prodKey, prodKid},
		staging:  signer{stagingKey, stagingKid},
	}
	if err := g.build(); err != nil {
		return err
	}

	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{
		publicJWK(&prodKey.PublicKey, prodKid), publicJWK(&stagingKey.PublicKey, stagingKid),
	}})
	if err != nil {
		return err
	}
	f := vectors.File{Warning: vectors.Warning, VerifyAt: verifyAt.Unix(), JWKS: jwks, Cases: g.cases}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return err
	}
	// Refuse to write anything that fails the SR-5 checks.
	if err := vectors.Check(buf.Bytes()); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o600)
}

// publicJWK renders only the public members of an EC P-256 key.
func publicJWK(pub *ecdsa.PublicKey, kid string) map[string]string {
	b64 := func(n interface{ FillBytes([]byte) []byte }) string {
		return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32)))
	}
	return map[string]string{
		"kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256", "use": "sig",
		"x": b64(pub.X), "y": b64(pub.Y),
	}
}

// claims returns valid claims at verify_at for iss, aud and product
// (product "" leaves the claim out, as in pre-SPEC-012 tokens).
func (g *gen) claims(iss string, aud []string, product string) jwt.MapClaims {
	g.jti++
	c := jwt.MapClaims{
		"iss": iss, "sub": sub, "aud": aud,
		"plan": "pro", "channel": string(license.ChannelAWS),
		"jti": fmt.Sprintf("jti_test_%03d", g.jti),
		"iat": g.verifyAt.Add(-time.Minute).Unix(),
		"exp": g.verifyAt.Add(ttl).Unix(),
	}
	if product != "" {
		c["product"] = product
	}
	return c
}

func (g *gen) sign(s signer, c jwt.MapClaims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	t.Header["kid"] = s.kid
	return t.SignedString(s.key)
}

func (g *gen) add(name string, s signer, c jwt.MapClaims, opts vectors.Options, reason string) error {
	tok, err := g.sign(s, c)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	g.addToken(name, tok, opts, reason)
	return nil
}

// addToken appends a case; reason "" means accept.
func (g *gen) addToken(name, tok string, opts vectors.Options, reason string) {
	expect := vectors.Reject
	if reason == "" {
		expect = vectors.Accept
	}
	g.cases = append(g.cases, vectors.Case{
		Name: name, Token: tok, Sub: sub, Options: opts, Expect: expect, Reason: reason,
	})
}

func (g *gen) build() error {
	var (
		def   = vectors.Options{}
		stg   = vectors.Options{Issuer: stagingIss}
		pg    = vectors.Options{Product: pgcdc}
		ks    = vectors.Options{Product: kafkaSink}
		stgPg = vectors.Options{Issuer: stagingIss, Product: pgcdc}
		errs  []error
		add   = func(name string, s signer, c jwt.MapClaims, o vectors.Options, reason string) {
			if err := g.add(name, s, c, o, reason); err != nil {
				errs = append(errs, err)
			}
		}
	)

	// Issuer per environment (AC-2); both keys are in the one JWKS.
	add("issuer/default/prod-token", g.prod, g.claims(prodIss, pgcdcAud, pgcdc), def, "")
	add("issuer/default/staging-token", g.staging, g.claims(stagingIss, pgcdcAud, pgcdc), def, rIss)
	add("issuer/staging/staging-token", g.staging, g.claims(stagingIss, pgcdcAud, pgcdc), stg, "")
	add("issuer/staging/prod-token", g.prod, g.claims(prodIss, pgcdcAud, pgcdc), stg, rIss)
	add("issuer/staging+pg-cdc/staging-token", g.staging, g.claims(stagingIss, pgcdcAud, pgcdc), stgPg, "")

	// Arbitrary, empty and absent iss under every option set (AC-1, SR-1, TP-03).
	for _, set := range []struct {
		name string
		opts vectors.Options
		s    signer
	}{
		{"default", def, g.prod},
		{"staging", stg, g.staging},
		{"pg-cdc", pg, g.prod},
		{"staging+pg-cdc", stgPg, g.staging},
	} {
		add("issuer/"+set.name+"/arbitrary-iss", set.s, g.claims("https://evil.example", pgcdcAud, pgcdc), set.opts, rIss)
		add("issuer/"+set.name+"/empty-iss", set.s, g.claims("", pgcdcAud, pgcdc), set.opts, rMissing)
		absent := g.claims("", pgcdcAud, pgcdc)
		delete(absent, "iss")
		add("issuer/"+set.name+"/absent-iss", set.s, absent, set.opts, rMissing)
	}

	// Issuer canonicalisation rejects (SR-5, T6): exact match only.
	for _, env := range []struct {
		name, iss string
		opts      vectors.Options
		s         signer
	}{
		{"default", prodIss, def, g.prod},
		{"staging", stagingIss, stg, g.staging},
	} {
		host := strings.TrimPrefix(env.iss, "https://")
		for _, v := range []struct{ name, iss string }{
			{"trailing-slash", env.iss + "/"},
			{"upper-case", "https://" + strings.ToUpper(host)},
			{"http-scheme", "http://" + host},
			{"trailing-dot", env.iss + "."},
		} {
			add("canonical/"+env.name+"/"+v.name, env.s, g.claims(v.iss, pgcdcAud, pgcdc), env.opts, rIss)
		}
	}

	// Default Verifier unchanged (AC-4): accepts aud ∋ burnside-saas, ignores product.
	add("product/default/legacy-no-product", g.prod, g.claims(prodIss, []string{license.Audience}, ""), def, "")
	add("product/default/other-product-present", g.prod,
		g.claims(prodIss, []string{license.Audience, license.AudiencePrefix + kafkaSink}, kafkaSink), def, "")

	// WithProduct (AC-3, TP-06, TP-08, D5).
	add("product/pg-cdc/accept", g.prod, g.claims(prodIss, pgcdcAud, pgcdc), pg, "")
	add("product/kafka-sink/accept", g.prod, g.claims(prodIss, kafkaAud, kafkaSink), ks, "")
	add("product/pg-cdc/other-product", g.prod, g.claims(prodIss, kafkaAud, kafkaSink), pg, rAud)
	add("product/pg-cdc/mismatch-aud-pg-cdc-product-kafka-sink", g.prod, g.claims(prodIss, pgcdcAud, kafkaSink), pg, rProduct)
	add("product/pg-cdc/mismatch-aud-kafka-sink-product-pg-cdc", g.prod, g.claims(prodIss, kafkaAud, pgcdc), pg, rAud)
	add("product/pg-cdc/missing-product", g.prod, g.claims(prodIss, pgcdcAud, ""), pg, rProduct)
	add("product/pg-cdc/aud-burnside-saas-only", g.prod, g.claims(prodIss, []string{license.Audience}, pgcdc), pg, rAud)

	// Two burnside:* audiences (spec AC; amk never issues one, AR-07/SR-8):
	// WithProduct(p) accepts only when product == p; the default Verifier
	// accepts iff aud ∋ burnside-saas. One token per audience set, verified
	// under three option sets.
	two, err := g.sign(g.prod, g.claims(prodIss, twoAud, pgcdc))
	if err != nil {
		return err
	}
	g.addToken("two-aud/pg-cdc", two, pg, "")
	g.addToken("two-aud/kafka-sink", two, ks, rProduct)
	g.addToken("two-aud/default", two, def, rAud)
	twoSaas, err := g.sign(g.prod, g.claims(prodIss, twoAudSaas, pgcdc))
	if err != nil {
		return err
	}
	g.addToken("two-aud-with-burnside-saas/pg-cdc", twoSaas, pg, "")
	g.addToken("two-aud-with-burnside-saas/kafka-sink", twoSaas, ks, rProduct)
	g.addToken("two-aud-with-burnside-saas/default", twoSaas, def, "")

	// Expired at verify_at (beyond the 60s leeway).
	exp := g.claims(prodIss, pgcdcAud, pgcdc)
	exp["iat"] = g.verifyAt.Add(-ttl - time.Hour).Unix()
	exp["exp"] = g.verifyAt.Add(-time.Hour).Unix()
	add("expiry/default/expired", g.prod, exp, def, rExpired)

	// alg=none, otherwise valid.
	none := jwt.NewWithClaims(jwt.SigningMethodNone, g.claims(prodIss, pgcdcAud, pgcdc))
	none.Header["kid"] = prodKid
	noneTok, err := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		return err
	}
	g.addToken("alg/default/none", noneTok, def, rAlgNone)

	// ent claim (SPEC-013 TICKET-091, SR-10, D12): every token verifies (ent is
	// never an access decision); ent_expect is the accessor result. ent values
	// are written verbatim, so the token carries exactly these JSON bytes.
	ok := func(limits map[string]int64, features ...string) *vectors.EntExpect {
		return &vectors.EntExpect{OK: true, Limits: limits, Features: features}
	}
	malformed := &vectors.EntExpect{Error: true}
	for _, e := range []struct {
		name   string
		ent    string // "" = no ent claim
		expect *vectors.EntExpect
	}{
		{"present", `{"limits":{"max_slots":4,"max_tables":200},"features":["snapshot","ddl_capture"]}`,
			ok(map[string]int64{"max_slots": 4, "max_tables": 200}, "snapshot", "ddl_capture")},
		{"absent", "", &vectors.EntExpect{}},
		{"null", `null`, &vectors.EntExpect{}},
		{"empty-object", `{}`, ok(nil)}, // what amk issues for today's pg-cdc plans
		{"unknown-top-level-key", `{"limits":{"max_slots":4},"x_future":{"a":1}}`, ok(map[string]int64{"max_slots": 4})},
		{"limits-wrong-type", `{"limits":[4]}`, malformed},
		{"features-wrong-type", `{"features":"snapshot"}`, malformed},
		{"limit-negative", `{"limits":{"max_slots":-1}}`, malformed},
		{"limit-non-integer", `{"limits":{"max_slots":1.5}}`, malformed},
		{"limit-2pow53", `{"limits":{"max_slots":9007199254740992}}`, malformed}, // one above the 2^53-1 cap
		// Remaining edge cases (SPEC-013 TICKET-093, PO-approved).
		{"limit-2pow53-minus-1", `{"limits":{"max_slots":9007199254740991}}`, // the accept boundary
			ok(map[string]int64{"max_slots": 9007199254740991})},
		{"limit-exponent", `{"limits":{"max_slots":1e3}}`, malformed},
		{"limit-string", `{"limits":{"max_slots":"3"}}`, malformed},
		{"limits-null", `{"limits":null}`, malformed},
		{"features-null", `{"features":null}`, malformed},
		{"features-null-element", `{"features":["a",null]}`, malformed},
		{"not-object-array", `[]`, malformed},
		{"not-object-string", `"x"`, malformed},
	} {
		c := g.claims(prodIss, pgcdcAud, pgcdc)
		if e.ent != "" {
			c["ent"] = json.RawMessage(e.ent)
		}
		name := "ent/pg-cdc/" + e.name
		tok, err := g.sign(g.prod, c)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		g.addToken(name, tok, pg, "")
		g.cases[len(g.cases)-1].EntExpect = e.expect
	}

	// Cross-product isolation (SPEC-015 TICKET-137, SR-08, TP-03). burnside-test
	// is the test product (D8 Q5). Appended last so the claims of every earlier
	// case, jti included, are unchanged. One B token is verified under three
	// option sets: it fails WithProduct("pg-cdc") and the default Verifier
	// (there is no fallback) and passes only WithProduct("burnside-test").
	bt := vectors.Options{Product: burnsideTest}
	b, err := g.sign(g.prod, g.claims(prodIss, btAud, burnsideTest))
	if err != nil {
		return err
	}
	g.addToken("cross-product/pg-cdc/burnside-test-token", b, pg, rAud)
	g.addToken("cross-product/default/burnside-test-token", b, def, rAud)
	g.addToken("cross-product/burnside-test/accept", b, bt, "")
	add("cross-product/burnside-test/pg-cdc-token", g.prod, g.claims(prodIss, pgcdcAud, pgcdc), bt, rAud)
	// Matching aud, other product: non-Go clients check aud and product.
	add("cross-product/burnside-test/mismatch-aud-burnside-test-product-pg-cdc", g.prod,
		g.claims(prodIss, btAud, pgcdc), bt, rProduct)
	// QA T-8: a staging B token under a prod-configured Verifier (no WithIssuer).
	add("cross-product/burnside-test/staging-token", g.staging, g.claims(stagingIss, btAud, burnsideTest), bt, rIss)
	// QA T-8: a B token for another org; the Verifier is pinned to sub.
	foreign := g.claims(prodIss, btAud, burnsideTest)
	foreign["sub"] = foreignSub
	add("cross-product/burnside-test/foreign-sub", g.prod, foreign, bt, rSub)

	if len(errs) > 0 {
		return errs[0]
	}
	return nil
}
