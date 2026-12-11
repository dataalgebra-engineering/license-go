# Integration: Offline License Verification

For a **customer SaaS deployment** integrating Burnside license verification. Your
deployment verifies a signed license token **offline** (no per-request call to
Burnside) and refreshes it from `POST /token` when online.

## Install

```
go get github.com/dataalgebra-engineering/license-go@v0.3.0
```

Only dependency pulled: `golang-jwt/jwt/v5` (no `aws-sdk-go-v2`).

> **Private module.** This repo is private, so `go get` needs repo access plus:
> ```
> export GOPRIVATE=github.com/dataalgebra-engineering/*
> # auth: git config --global url."git@github.com:".insteadOf "https://github.com/"
> #   or a ~/.netrc token with read access
> ```
> Use `v0.3.0`+ (first tag at this module path; v0.1.x/v0.2.0 carry the old
> `burnsideproject` path).

## Configuration you receive

| Item | Source |
|---|---|
| **API key** `bk_<key_id>_<secret>` | shown once at registration + emailed (one-time link) |
| **JWKS URL** | `https://license.burnsideproject.ai/.well-known/jwks.json` |
| **Your `customer_id`** | returned at registration; pin it as the expected `sub` |

## Verify a token offline

```go
import (
    "context"
    "time"

    license "github.com/dataalgebra-engineering/license-go"
)

// Build once at startup. expectedSub (YOUR customer_id) is REQUIRED — a token
// minted for another customer is rejected.
jwks := license.NewJWKSClient(jwksURL, license.WithMaxAge(6*time.Hour))
verifier, err := license.NewVerifier(jwks, myCustomerID)
if err != nil { /* fatal config error */ }

claims, err := verifier.Verify(ctx, cachedToken)
if err != nil {
    // not licensed right now — deny the gated feature (and try a refresh if online)
}
```

## Issuer per environment (SPEC-012, ADR-0001)

Every environment that issues tokens has its own `iss`. The Verifier compares
`iss` exactly (no case folding, no trailing-slash equivalence):

| Environment | `iss` | Verifier |
|---|---|---|
| Production | `https://license.burnsideproject.ai` (`license.Issuer`, immutable) | default, no option |
| Staging | `https://license-staging.burnsideproject.ai` | `license.WithIssuer("https://license-staging.burnsideproject.ai")` |

```go
// staging / test only; never set an issuer for prod.
verifier, err := license.NewVerifier(jwks, myCustomerID, license.WithIssuer(stagingIssuer))
```

- `jwks_url` and issuer are **one pair**: the trust anchor is the configured
  JWKS URL, never the token's `iss`. Never fetch keys from `iss` or merge key
  sets across environments.
- `WithIssuer("")` or a value with leading/trailing whitespace makes
  `NewVerifier` return an error, wherever it appears in the option list. Treat
  an empty config value as "unset" and pass no option.
- `WithIssuer` does not require `https` (a self-hosted keyserver may be `http://`).
- A production Verifier rejects staging tokens even if its key source holds the
  staging key.

On a mismatch, `Verify` returns an error wrapping `*license.IssuerMismatchError`
(only after the signature verified), so you can log both values:

```go
var mm *license.IssuerMismatchError
if errors.As(err, &mm) {
    // errors.Is(err, jwt.ErrTokenInvalidIssuer) is also true.
    // mm.Got is token-controlled: bound its length before logging.
    log.Warn("license issuer mismatch", "expected", mm.Expected, "got", mm.Got)
}
```

A token with an empty or absent `iss` is rejected as a missing required claim
(`jwt.ErrTokenRequiredClaimMissing`), not as an `IssuerMismatchError`.

## Product pin: `WithProduct` (SPEC-012)

Tokens name the product they are for in a `product` claim (`Claims.Product`) and
carry the matching audience `burnside:<product>` (`license.AudiencePrefix + product`).
pg-cdc tokens carry `aud = ["burnside-saas", "burnside:pg-cdc"]`, `product = "pg-cdc"`.

**The default Verifier is the pg-cdc legacy verifier.** It requires
`aud ∋ burnside-saas` and ignores `product`. It is kept unchanged for deployed
pg-cdc clients. **Every new product must verify with `WithProduct`**:

```go
verifier, err := license.NewVerifier(jwks, myCustomerID, license.WithProduct("kafka-sink"))
// non-prod: add license.WithIssuer(stagingIssuer); option order does not matter.
```

Under `WithProduct(p)` a token is accepted only if **both** hold:

- `aud` contains `burnside:<p>` (the `burnside-saas` audience is then not required;
  the audience check itself is never dropped), and
- `product == p`.

So a token for another product is rejected, a token whose `aud` and `product`
disagree is rejected, and a token with no `product` (issued before SPEC-012) is
rejected. All the other pins (`alg`, `iss`, `exp`, `iat`, `sub`) still apply.

`p` must satisfy `license.ValidProduct` (`^[a-z0-9][a-z0-9-]*$`, at most 64
characters; the one product-name grammar). An invalid `WithProduct` anywhere in
the option list makes `NewVerifier` return an error, even if a valid one follows.

Product isolation is a claim check under one signing key per environment, not a
cryptographic boundary.

## Plan entitlements: `ent` (SPEC-013)

A token may carry an `ent` claim with the limits and features of its plan, copied
by the issuer from its catalog:

```json
"ent": { "limits": { "max_slots": 3 }, "features": ["kafka"] }
```

The issuer omits empty members, so a plan with neither sends `"ent": {}`. Tokens
issued before SPEC-013, and tokens whose plan the issuer's catalog does not know,
carry no `ent`. Read it after `Verify` succeeds:

```go
claims, err := verifier.Verify(ctx, cachedToken)
if err != nil { /* not licensed */ }

ent, ok, err := claims.Entitlements()
slots := defaultSlots(claims.Plan) // your built-in default for this plan
if err == nil && ok {
    if n, found := ent.Limits["max_slots"]; found {
        slots = n
    }
}
```

**Default rule (D12).** Each of these means *your built-in default for the
token's `plan`*. It never means unlimited and never means zero:

- `ent` absent or `null` (`ok == false`, `err == nil`);
- `Entitlements` returns an error (malformed `ent`);
- a limit name absent from `Limits`, or `limits` absent or empty;
- `features` absent or empty.

So in v1 a plan cannot express "zero features": an empty list means the plan
default. `ok` reports only whether the claim was present.

**`ent` is never an access decision.** `Verify` never reads it and never fails
because of it, so a malformed `ent` still verifies. `ent` is customer-visible.

`Entitlements` returns an error when:

- `ent` is not a JSON object (a string, array, number or boolean);
- `limits` is present but is not an object of integers in 0..2^53−1: a negative,
  fractional (`1.5`), exponent-form (`1e3`), out-of-range (≥ 2^53), string (`"3"`)
  or `null` value, or `limits: null`;
- `features` is present but is not an array of strings: an object, `null`, or an
  element that is not a string.

Unknown top-level keys in `ent` are ignored.

The issuer side of this contract (which plans carry `ent`, what the key service
puts in it, and the same D12 default rule) is in the key service's
[licensing contract, `ent` section](https://github.com/dataalgebra-engineering/aws-marketplace-keys/blob/main/docs/licensing-contract.md#plan-entitlements-the-ent-claim-spec-013-license-go-v070).

The `Plan*` constants (`PlanStandard`, `PlanPro`, `PlanEnterprise`) are
deprecated: plans are catalog data, and a token's `plan` is any string the
issuer's catalog defines. Use `license.Plan("...")` where you need a literal.

## Test vectors for non-Go clients (SPEC-012)

A verifier written in another language can prove it implements the issuer and
product contract against `testdata/vectors/vectors.json` (in this module, so it
ships with every tag).

> **Warning: test vectors only — never trust this JWKS.** The file's top-level
> `warning` says so. Its keys are throwaway: they were generated in memory for
> one run, their private halves were never written anywhere, and every kid starts
> with `test-`. Never put this JWKS (or any `test-` kid) in a key source, sample
> config or harness that verifies real tokens.

Format:

```json
{
  "warning": "test vectors only — never trust this JWKS",
  "verify_at": 1796338491,
  "jwks": { "keys": [ { "kid": "test-prod-1", ... }, { "kid": "test-staging-1", ... } ] },
  "cases": [
    {
      "name": "issuer/default/staging-token",
      "token": "eyJ...",
      "sub": "cust_test_vectors",
      "options": { "issuer": "", "product": "" },
      "expect": "reject",
      "reason": "token has invalid issuer"
    },
    {
      "name": "ent/pg-cdc/present",
      "token": "eyJ...",
      "sub": "cust_test_vectors",
      "options": { "issuer": "", "product": "pg-cdc" },
      "expect": "accept",
      "reason": "",
      "ent_expect": { "ok": true, "limits": { "max_slots": 4, "max_tables": 200 }, "features": [ "snapshot", "ddl_capture" ] }
    }
  ]
}
```

- `verify_at` (Unix seconds): verify **every** case as if the current time were
  `verify_at` (for `exp`, `nbf` and the future-`iat` check, with the usual 60 s
  leeway). The tokens have a realistic 72 h TTL, so on the wall clock the accept
  cases have long expired; your test must inject `verify_at` as its clock. The Go
  suite does this through an unexported hook; license-go has no exported time
  override.
- `jwks`: one JWKS holding both keys (`test-prod-1` signs production-issuer
  tokens, `test-staging-1` staging-issuer tokens), so "the verifier trusts both
  keys" is the case under test. Public members only (no `d`, `p`, `q`).
- Per case, build a verifier pinned to `sub` (the deployment's `customer_id`)
  with `options`: `issuer` `""` means the default production issuer
  (`https://license.burnsideproject.ai`), otherwise the equivalent of
  `WithIssuer(issuer)`; `product` `""` means the default (pg-cdc legacy) Verifier,
  otherwise `WithProduct(product)`. Then verify `token` and compare with `expect`
  (`accept` or `reject`).
- `reason` (reject cases only) is a substring of the Go error text. Non-Go
  clients can ignore it; only `expect` is the contract. An empty or absent `iss`
  is a missing required claim (`token is missing required claim`); any other
  wrong `iss`, including near-misses such as a trailing `/`, an upper-case host,
  `http://` or a trailing `.`, is `token has invalid issuer`. Compare `iss`
  exactly; do not normalise it.
- Cases cover: issuer per environment, arbitrary/empty/absent `iss` under every
  option set, the four canonicalisation rejects, `WithProduct` accept and reject
  (other product, `aud`/`product` mismatch both ways, missing `product`,
  `burnside-saas`-only `aud`), the default Verifier ignoring `product`, a token
  with two `burnside:*` audiences (accepted only under `WithProduct` of its own
  `product`; on the default Verifier accepted iff `aud` contains `burnside-saas`),
  expired, and `alg=none`.
- `cross-product/…` cases (SPEC-015 SR-08), with the test product
  `burnside-test`: one token with `aud ["burnside:burnside-test"]` and
  `product burnside-test` is rejected by `WithProduct("pg-cdc")` and by the
  default Verifier and accepted only by `WithProduct("burnside-test")`; a pg-cdc
  token is rejected by `WithProduct("burnside-test")`; a matching `aud` with
  `product pg-cdc` is rejected (check `aud` **and** `product`); a staging-issuer
  token is rejected by a prod-configured `WithProduct("burnside-test")` (no
  `WithIssuer`); a token for another `sub` is rejected. See the
  [product-client onboarding checklist](https://github.com/dataalgebra-engineering/aws-marketplace-keys/blob/main/docs/licensing-contract.md#product-client-onboarding-checklist).
- `ent_expect` (optional, SPEC-013; present only on the `ent/…` cases): the
  expected result of decoding the verified token's `ent` claim (Go:
  `Claims.Entitlements()`, see [Plan entitlements](#plan-entitlements-ent-spec-013)).
  `{"ok": true, "limits": {...}, "features": [...]}` means `ent` is a valid
  object with these members (an omitted member is absent or empty);
  `{"ok": false}` means `ent` is absent or `null`; `{"ok": false, "error": true}`
  means `ent` is malformed and your accessor must report an error. Every case
  with `ent_expect` has `expect: accept`: `ent` never affects verification.
  Consumers that predate the member can ignore it; the other cases are unchanged.
- `ent` cases (all `WithProduct("pg-cdc")`): `present`, `absent`, `null`,
  `empty-object` (`{}`, what the issuer sends for today's pg-cdc plans),
  `unknown-top-level-key` (ignored), and the malformed `limits-wrong-type`
  (`limits` an array), `features-wrong-type` (`features` a string),
  `limit-negative` (`-1`), `limit-non-integer` (`1.5`) and `limit-2pow53`
  (`9007199254740992`, one above the 2^53−1 cap). The `ent` JSON in each token is
  exactly as listed in `internal/vectorgen`.

Maintainers regenerate the file with `make vectors` (`go run ./internal/vectorgen`);
every run makes new keys and a new `verify_at`. CI runs
`go run ./internal/vectorcheck testdata/vectors/vectors.json` (fails on any kid
without `test-`, a thumbprint-shaped kid, a non-public JWKS member, a
subject without `cust_test_`, or an `ent_expect` that the Go accessor does not
produce) and gitleaks on every PR.

## `/token` request body and vectors (SPEC-015)

`POST /token` keeps the Bearer key and takes an optional JSON body,
`license.TokenRequest`:

```json
{ "product": "burnside-test" }
```

The product only selects which of the key's org entitlements is authorized; the
token's `product`, `plan`, `channel` and `ent` always come from that record. An
**empty product means pg-cdc**: `TokenRequest{}` encodes to `{}`. No body, an
empty or whitespace-only body, `{}`, `null`, `{"product":""}` and
`{"product":null}` are all pg-cdc requests. A new product must send its name on
every call. A product client that forgets it gets a pg-cdc request, never a
token for its own product.

The key service never unmarshals the body into a struct. It runs a raw-key scan
(`json.Decoder.Token()`) on at most 1024 decoded bytes and answers 400
`bad_request` for a larger body, a non-object, trailing data, a duplicate or
case-variant `product` key (`Product`, `PRODUCT`), a non-string `product`, or a
non-empty `product` failing `ValidProduct`. Other keys are ignored. A valid name
that is not in the catalog is **not** a 400. The full algorithm is in the key
service's
[licensing contract](https://github.com/dataalgebra-engineering/aws-marketplace-keys/blob/main/docs/licensing-contract.md).

`testdata/vectors/token_request.json` pins that behaviour for the key service and
for any other server or client:

```json
{
  "description": "...",
  "max_body_bytes": 1024,
  "cases": [
    { "name": "empty/null", "body": "null", "expect": { "product": "" } },
    { "name": "valid/burnside-test", "body": "{\"product\":\"burnside-test\"}", "expect": { "product": "burnside-test" } },
    { "name": "case-variant/title", "body": "{\"Product\":\"pg-cdc\"}", "expect": { "status": "bad_request" } },
    { "name": "size/1025-oversize", "body_b64": "eyJwcm9k...", "expect": { "status": "bad_request" } }
  ]
}
```

- Each case has exactly one of `body` (the raw body) or `body_b64` (standard
  base64, used for non-text and oversize bodies). Feed the decoded bytes to the
  parser.
- `expect` is `{"status": "bad_request"}` (400, before any key or store work) or
  `{"product": "<name>"}`, where `""` means no product (pg-cdc).
- Case groups: `empty/…`, `valid/…` (including an unknown key, a nested
  `Product` at depth 2, JSON escapes, a 64-character name and a name not in any
  catalog), `size/…` (exactly 1024 bytes accepted, 1025 rejected even if all
  whitespace), `invalid-name/…`, `non-string/…`, `non-object/…`, `malformed/…`,
  `trailing/…`, `duplicate/…` and `case-variant/…`.
- The file is hand-reviewed, not generated. If a server disagrees with it, fix
  the server, not the file. `go test` checks the exact case set and the
  `TokenRequest` round trip.

## JWKS caching & fail-open (v0.2.0+)

The `JWKSClient` serves a fresh cached key, refreshes on an unknown `kid` or when
stale (`WithMaxAge`, default 1h), and is **fail-open within a bounded window**: if
a refresh fails it keeps serving the cached key — but only up to `failOpenTTL`
(`WithFailOpenTTL`, default **24h** since the last successful fetch). Past that it
**fails closed**, so a revoked/compromised key is not trusted indefinitely.

## What the verifier enforces

`alg=ES256` (rejects `none`/HS256 alg-confusion), `iss` (exact; default
`license.Issuer`, or `WithIssuer`), `aud` (`burnside-saas` by default, pg-cdc
legacy; `burnside:<p>` plus `product == p` under `WithProduct`), `exp` (60s
default leeway), rejects future `iat`, and pins `sub` to your `customer_id`. It
never checks `ent` (SPEC-013).

See the workspace integration guide for the full refresh/online flow.
