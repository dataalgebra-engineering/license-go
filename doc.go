// Package license is the shared, dependency-light contract for Burnside
// license tokens (SPEC-001). It holds the claim structs and an offline
// Verifier that customer deployments use to validate ES256 license JWTs
// against a published JWKS — no AWS SDK, no network dependency beyond JWKS.
//
// Implemented across:
//   - TICKET-005  claims (LicenseClaims, plan codes, iss/aud constants)
//   - TICKET-006  JWKS client (cache, rotation, fail-open)
//   - TICKET-007  Verifier (alg pin, exp/iss/aud + required sub pin)
//   - TICKET-065  WithIssuer (per-environment iss pin, ADR-0001) and
//     IssuerMismatchError (SPEC-012)
//   - TICKET-066  Claims.Product, AudiencePrefix, ValidProduct and WithProduct
//     (SPEC-012)
//   - TICKET-090  Claims.Ent, Ent and Claims.Entitlements (SPEC-013); the
//     Plan* constants are deprecated (plans are catalog data)
//
// The default Verifier is the pg-cdc legacy verifier: it requires
// aud ∋ "burnside-saas" and ignores the product claim. New products must use
// WithProduct.
//
// The ent claim (Claims.Entitlements) is customer-visible plan data, never an
// access decision: Verify ignores it. An absent or malformed ent, or an absent
// or empty member, means the client's built-in default for the token's plan;
// never unlimited, never zero (SPEC-013 D12).
package license
