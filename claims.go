package license

import "github.com/golang-jwt/jwt/v5"

const (
	// Issuer is the production issuer and the Verifier default; immutable
	// (ADR-0001). Each environment that issues tokens has its own issuer;
	// staging and test clients pin theirs with WithIssuer. This value never
	// changes, even if the production API hostname moves.
	Issuer = "https://license.burnsideproject.ai"

	// Audience is the audience every Burnside license token carries
	// (SPEC-001). The default Verifier pins it.
	Audience = "burnside-saas"

	// AudiencePrefix prefixes a product name to form that product's audience,
	// e.g. "burnside:pg-cdc" (SPEC-011, SPEC-012). A token carries exactly one
	// AudiencePrefix entry, equal to AudiencePrefix + its product claim.
	// WithProduct pins it.
	AudiencePrefix = "burnside:"
)

// Channel identifies the sales channel a license originated from. It is
// informational (issuance topology) and not security-relevant — verifiers
// ignore it.
type Channel string

const (
	ChannelAWS    Channel = "aws"
	ChannelGCP    Channel = "gcp"    // future
	ChannelGitHub Channel = "github" // future
	ChannelStripe Channel = "stripe" // future
)

// Plan is a coarse entitlement tier. Plans are deliberately coarse — there
// are no per-feature scopes (SPEC-001 non-goals).
type Plan string

const (
	PlanStandard   Plan = "standard"
	PlanPro        Plan = "pro"
	PlanEnterprise Plan = "enterprise"
)

// Claims is the shared JWT claim set for a Burnside license token and
// the single source of truth imported by both the issuer (backend) and the
// offline Verifier. The embedded jwt.RegisteredClaims carries the standard
// claims (iss, sub, aud, exp, iat, jti, nbf).
//
// Note: this contract depends only on golang-jwt/jwt — never aws-sdk-go-v2 —
// keeping the module dependency-light for customer import.
type Claims struct {
	Plan    Plan    `json:"plan"`
	Channel Channel `json:"channel"`

	// Product names the product the token is for (SPEC-012), e.g. "pg-cdc".
	// Tokens issued before SPEC-012 carry none. The default Verifier ignores
	// it; WithProduct requires it.
	Product string `json:"product,omitempty"`

	jwt.RegisteredClaims
}

// Compile-time guarantee that Claims satisfies the jwt.Claims interface
// so it can be signed and verified by golang-jwt.
var _ jwt.Claims = (*Claims)(nil)

// LicenseClaims is the former name of Claims.
//
// Deprecated: use Claims. Kept as a back-compat alias for existing importers;
// it will be removed in a future major version.
//nolint:revive // intentional deprecated alias on the public contract
type LicenseClaims = Claims
