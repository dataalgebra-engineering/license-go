package license

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// DefaultLeeway absorbs minor clock skew on customer deployments.
const DefaultLeeway = 60 * time.Second

// keySource is the subset of JWKSClient the Verifier needs (also eases testing).
type keySource interface {
	KeyByID(ctx context.Context, kid string) (*ecdsa.PublicKey, error)
}

// Verifier validates Burnside license tokens **offline**. It pins:
//   - alg = ES256 (rejects "none" and alg-confusion);
//   - iss = Issuer (or the value given to WithIssuer);
//   - aud ∋ Audience, or, under WithProduct(p), aud ∋ AudiencePrefix+p and
//     product == p;
//   - exp present (with leeway), iat not implausibly future;
//   - sub = the deployment's own customer_id (REQUIRED) — so a token minted for
//     one customer cannot be replayed in another.
//
// The default Verifier (no WithProduct) is the pg-cdc legacy verifier: it
// accepts aud ∋ "burnside-saas" and ignores the product claim. New products
// must use WithProduct (SPEC-012 SR-7).
//
// Building a product client: follow the key service's product-client
// onboarding checklist (SPEC-015 SR-08),
// https://github.com/dataalgebra-engineering/aws-marketplace-keys/blob/main/docs/licensing-contract.md#product-client-onboarding-checklist.
// A product client verifies with WithProduct(<p>) only, with no fallback to
// the default Verifier: a token that fails WithProduct(<p>) is refused, never
// retried under the default Verifier.
type Verifier struct {
	keys        keySource
	expectedSub string
	leeway      time.Duration
	issuer      string
	product     string // "" = default (pg-cdc legacy) Verifier
	audience    string // expected aud value handed to the parser; never ""
	optErr      error  // first invalid option value; sticky so a later option cannot mask it
	clock       *clock // test-only clock (withClock); nil = time.Now. A pointer keeps Verifier comparable.
	parser      *jwt.Parser
}

// VerifierOption configures a Verifier.
type VerifierOption func(*Verifier)

// WithVerifyLeeway overrides the clock-skew leeway (default 60s).
func WithVerifyLeeway(d time.Duration) VerifierOption { return func(v *Verifier) { v.leeway = d } }

// withClock sets the clock used for the exp, nbf and iat checks. It is
// deliberately unexported: the package's own tests use it to verify the
// committed test vectors at their verify_at time. An exported time override
// would be an "accept expired tokens" switch for any importer (SPEC-012 SR-4,
// SR-5), so none exists.
func withClock(now func() time.Time) VerifierOption {
	return func(v *Verifier) { v.clock = &clock{now: now} }
}

// clock holds the time source. Verifier stores a *clock, not a func, so Verifier
// stays comparable as it was in v0.5.0 (apidiff, SPEC-012 TICKET-068).
type clock struct{ now func() time.Time }

// WithIssuer pins the expected iss claim to issuer instead of the default,
// Issuer (production). It is for staging and test clients and must be paired
// with that environment's JWKS URL (ADR-0001). The comparison is exact: no
// case folding, no trailing-slash equivalence, and no scheme requirement (a
// self-hosted keyserver may serve http://).
//
// An empty or whitespace-padded value makes NewVerifier return an error, even
// if a valid WithIssuer follows it in the option list: an empty expected
// issuer would disable the iss check entirely (SPEC-012 SR-1).
func WithIssuer(issuer string) VerifierOption {
	return func(v *Verifier) {
		if issuer == "" || strings.TrimSpace(issuer) != issuer {
			if v.optErr == nil {
				v.optErr = fmt.Errorf("license: WithIssuer: issuer %q must be non-empty with no leading or trailing whitespace", issuer)
			}
			return
		}
		v.issuer = issuer
	}
}

// WithProduct pins the Verifier to product p: a token is accepted only if its
// aud contains AudiencePrefix+p (e.g. "burnside:pg-cdc") and its product claim
// equals p. It replaces the expected audience value (Audience, "burnside-saas"
// is then not required) but never removes the audience check (SPEC-012 SR-1).
// A token with no product claim (issued before SPEC-012) is rejected (D5).
//
// Every product other than pg-cdc must verify with WithProduct; the default
// Verifier is the pg-cdc legacy verifier (SR-7).
//
// A p that fails ValidProduct makes NewVerifier return an error, even if a
// valid WithProduct follows it in the option list.
func WithProduct(p string) VerifierOption {
	return func(v *Verifier) {
		if !ValidProduct(p) {
			if v.optErr == nil {
				v.optErr = fmt.Errorf("license: WithProduct: invalid product name %q (want ^[a-z0-9][a-z0-9-]*$, at most %d characters)", p, maxProductLen)
			}
			return
		}
		v.product = p
	}
}

// IssuerMismatchError reports that a token's iss claim differs from the
// issuer the Verifier pins. Verify returns it (wrapped) only after the token's
// signature has verified, so Got comes from a validly-signed token; it is
// returned as-is and callers that log it should bound its length.
// errors.Is(err, jwt.ErrTokenInvalidIssuer) is true for it.
type IssuerMismatchError struct {
	Expected string // issuer the Verifier pins
	Got      string // iss claim of the token
}

func (e *IssuerMismatchError) Error() string {
	return fmt.Sprintf("token issuer %q does not match expected issuer %q", e.Got, e.Expected)
}

// Is reports whether target is jwt.ErrTokenInvalidIssuer.
func (e *IssuerMismatchError) Is(target error) bool { return target == jwt.ErrTokenInvalidIssuer }

// NewVerifier builds a Verifier. expectedSub is REQUIRED: it is the deployment's
// own customer_id, and verification fails for any other subject. Making it a
// required argument means tenancy pinning cannot be silently skipped.
//
// Options are validated after all of them have run; an invalid option value
// (see WithIssuer, WithProduct) is an error.
func NewVerifier(keys keySource, expectedSub string, opts ...VerifierOption) (*Verifier, error) {
	if keys == nil {
		return nil, errors.New("license: nil key source")
	}
	if expectedSub == "" {
		return nil, errors.New("license: expectedSub is required (pin the deployment's customer_id)")
	}
	v := &Verifier{keys: keys, expectedSub: expectedSub, leeway: DefaultLeeway, issuer: Issuer}
	for _, o := range opts {
		o(v)
	}
	if v.optErr != nil {
		return nil, v.optErr
	}
	// golang-jwt skips the iss check when the expected issuer is "" (SR-1).
	if v.issuer == "" {
		return nil, errors.New("license: expected issuer is empty")
	}
	// WithProduct replaces the audience value; the audience check stays (SR-1).
	v.audience = Audience
	if v.product != "" {
		v.audience = AudiencePrefix + v.product
	}
	if v.clock == nil {
		v.clock = &clock{now: time.Now}
	}
	v.parser = jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(v.leeway),
		jwt.WithTimeFunc(v.clock.now),
	)
	return v, nil
}

// Verify parses and validates tokenString, returning its claims if valid.
func (v *Verifier) Verify(ctx context.Context, tokenString string) (*LicenseClaims, error) {
	claims := &LicenseClaims{}

	keyFunc := func(t *jwt.Token) (interface{}, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token missing kid header")
		}
		return v.keys.KeyByID(ctx, kid)
	}

	if _, err := v.parser.ParseWithClaims(tokenString, claims, keyFunc); err != nil {
		// golang-jwt validates claims only after the signature verified, so an
		// issuer error means claims.Issuer came from a validly-signed token.
		if errors.Is(err, jwt.ErrTokenInvalidIssuer) {
			return nil, fmt.Errorf("license: verify: %w: %w",
				&IssuerMismatchError{Expected: v.issuer, Got: claims.Issuer}, err)
		}
		return nil, fmt.Errorf("license: verify: %w", err)
	}

	// Product pin (WithProduct only): aud already matched AudiencePrefix+product.
	if v.product != "" && claims.Product != v.product {
		return nil, fmt.Errorf("license: token product %q does not match expected product %q", claims.Product, v.product)
	}

	// Tenancy pin: sub must equal this deployment's customer_id.
	if claims.Subject != v.expectedSub {
		return nil, fmt.Errorf("license: subject %q does not match pinned customer_id", claims.Subject)
	}

	// Reject implausibly future-dated tokens (iat) beyond the leeway window.
	if iat := claims.IssuedAt; iat != nil && iat.Time.After(v.clock.now().Add(v.leeway)) {
		return nil, errors.New("license: token issued in the future")
	}

	return claims, nil
}
