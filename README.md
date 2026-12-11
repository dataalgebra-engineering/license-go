# license-go

Dependency-light Go module for verifying Burnside license tokens **offline**
(SPEC-001). Import it in your SaaS deployment to verify an ES256 license JWT
against Burnside's JWKS.

```
go get github.com/dataalgebra-engineering/license-go@v0.3.0
```

The only runtime dependency is `golang-jwt/jwt/v5`; it deliberately does **not**
import `aws-sdk-go-v2`.

> This repo is **private** — `go get` needs `GOPRIVATE=github.com/dataalgebra-engineering/*`
> plus read access. See [`docs/integration.md`](docs/integration.md).

## Verifier contract (security-critical)
- Pin `alg=ES256` (reject `none`/alg-confusion).
- Require `exp` (~60s leeway); reject far-future `iat`.
- Validate `iss`, `aud=burnside-saas`, and a **required** deployment-pinned `sub`.
- `iss` is compared exactly. The default is `license.Issuer`
  (`https://license.burnsideproject.ai`, the production issuer, immutable per
  ADR-0001). Staging/test clients pin their environment with `WithIssuer(...)`,
  paired with that environment's JWKS URL; an empty or whitespace-padded value
  makes `NewVerifier` fail (it would otherwise disable the `iss` check). On a
  mismatch `Verify` returns a wrapped `*IssuerMismatchError{Expected, Got}`
  (`errors.Is(err, jwt.ErrTokenInvalidIssuer)`), only after the signature verified.
- The default Verifier is the **pg-cdc legacy** verifier: it requires
  `aud ∋ burnside-saas` and ignores the `product` claim. **New products must use
  `WithProduct(<name>)`**, which requires `aud ∋ burnside:<name>` (`AudiencePrefix`)
  **and** `product == <name>`; it replaces the audience value but never drops the
  audience check. A token with no `product` (issued before SPEC-012) is rejected
  under `WithProduct`. An invalid name (see `ValidProduct`:
  `^[a-z0-9][a-z0-9-]*$`, at most 64 characters) makes `NewVerifier` fail.
- `Verify` never reads the `ent` claim and never fails because of it (SPEC-013).
- JWKS fail-open is **bounded** (`WithFailOpenTTL`, default 24h since last
  successful fetch), then fails closed; tokens still fail closed at `exp`.

## Building a product client (SPEC-015)
Every product client follows the key service's
[product-client onboarding checklist](https://github.com/dataalgebra-engineering/aws-marketplace-keys/blob/main/docs/licensing-contract.md#product-client-onboarding-checklist)
(SR-08). In short: verify with `WithProduct(<p>)` only, with **no fallback** to
the default Verifier; release builds use the prod issuer default and prod JWKS
(no `WithIssuer`); pin `sub` to your org id; send `{"product":"<p>"}` on every
`/token` call. The `cross-product/…` vectors pin this isolation with the test
product `burnside-test`.

## Plan entitlements: `ent` (SPEC-013)
Tokens may carry an `ent` claim with the plan's `limits` and `features`.
Read it with `claims.Entitlements()`, which returns `(Ent, ok, error)`. `ent` is
customer-visible data, never an access decision. An absent `ent`
(`ok == false`), an accessor error, or an absent or empty `limits` name or
`features` member means **your built-in default for the token's `plan`; never
unlimited, never zero** (D12). The `Plan*` constants are deprecated: plans are
catalog data. Details in
[`docs/integration.md`](docs/integration.md#plan-entitlements-ent-spec-013).

## Test vectors for non-Go clients
`testdata/vectors/vectors.json` holds signed tokens and the expected result for
each (`{warning, verify_at, jwks, cases[{name, token, sub, options{issuer, product}, expect, reason, ent_expect?}]}`).
Verify every case at `verify_at` (inject it as your clock; the tokens are
expired on the wall clock); `reason` is a Go error substring you may ignore.
The `ent/…` cases (SPEC-013) also carry `ent_expect`, the expected result of
decoding `ent` (`{ok, limits, features}` or `{ok: false, error: true}`); every
one of them verifies, because `ent` is never an access decision.
**Test vectors only — never trust this JWKS:** its keys are ephemeral, their
private halves were never stored, and every kid starts with `test-`. Details in
[`docs/integration.md`](docs/integration.md#test-vectors-for-non-go-clients-spec-012).

## `/token` request body (SPEC-015)
`license.TokenRequest` is the optional `POST /token` body, `{"product": "<name>"}`.
An empty `Product` means **pg-cdc**: `TokenRequest{}` encodes to `{}`, and no body,
`{}`, `null` and `{"product":""}` are all pg-cdc requests, so a new product must
always send its own name. `testdata/vectors/token_request.json` pins how the key
service parses the body (SR-09). Each case is a body (`body`, or base64 `body_b64`)
and either `{"status": "bad_request"}` (400) or `{"product": "<name or empty>"}`. Body rules:
the key service's `docs/licensing-contract.md`. Details in
[`docs/integration.md`](docs/integration.md#token-request-body-and-vectors-spec-015).

## Docs
- [`docs/integration.md`](docs/integration.md) — consumer integration guide.
- [`docs/runbooks/release.md`](docs/runbooks/release.md) — cutting a new version.

Delivery/process artifacts (spec, tickets, verification) live in the workspace
repo; see SPEC-001/002/003.
