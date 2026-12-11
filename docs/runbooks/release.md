# Runbook: Releasing license-go

Audience: maintainers cutting a new version of the verifier library.

## Versioning (semver, pre-1.0)
- **Patch** (`v0.x.Y`) — bug fix, no API change.
- **Minor** (`v0.Y.0`) — new exported API or a default-behavior change
  (e.g. v0.2.0 added `WithFailOpenTTL` + bounded fail-open).
- A **module-path change** starts a fresh tag line (e.g. v0.3.0 = first tag at
  `github.com/dataalgebra-engineering/license-go`). Pre-1.0 needs no `/vN` suffix.

## Cut a release
```bash
# 0. main is green
make test-docker            # go vet + go test -race -cover + go build

# 1. tag (annotated) on the release commit
git tag -a vX.Y.Z -m "vX.Y.Z — <summary>"
git push origin vX.Y.Z

# 2. confirm
git ls-remote --tags origin
```

## After a release
- Update the consumer (`aws-marketplace-keys`): its `go.mod` uses a local
  `replace => ../license-go`, so in-workspace builds need no bump; for a
  standalone build, `go get github.com/dataalgebra-engineering/license-go@vX.Y.Z`.
- Update this repo's `docs/` if behavior/API changed (do it in the same PR).
- Record the release in the workspace delivery ledger + `knowledge/`.

## Private-module consumers
The repo is private — consumers need `GOPRIVATE=github.com/dataalgebra-engineering/*`
and read access (see `docs/integration.md`). If external customers must `go get`
directly, decide on making the repo public or vendoring.

## Tag history
| Tag | Notes |
|---|---|
| v0.1.0 / v0.1.1 | SPEC-001 era (old `burnsideproject` path; +PlanEnterprise at v0.1.1) |
| v0.2.0 | SPEC-002: bounded JWKS fail-open (old path) |
| v0.3.0 | SPEC-003: module renamed to `dataalgebra-engineering` (first tag at new path) |
| v0.4.0 | SPEC-006: shared wire DTOs + constants (`wire.go`) |
| v0.5.0 | TICKET-062: `LicenseClaims` → `Claims` (deprecated alias kept) |
| v0.6.0 | SPEC-012: issuer per environment + product claim (additive; see release notes below) |
| v0.7.0 | SPEC-013: `ent` claim + `Claims.Entitlements()` accessor (additive; see release notes below) |
| v0.8.0 | SPEC-015: `TokenRequest` (`/token` body) + request and cross-product vectors (additive; see release notes below) |

## Release notes

### v0.8.0 (SPEC-015)
Additive only (`apidiff` v0.7.0 → v0.8.0: `TokenRequest` added; no incompatible changes). **`Verify` and the default
Verifier are unchanged**, so deployed clients (pg-cdc, which sends no `/token` body and uses the default Verifier)
need no change.

- ``TokenRequest{Product string `json:"product,omitempty"`}``: the optional `/token` request body. No body, an empty
  body, `{}`, a body that is exactly `null`, or an empty/`null` `product` means pg-cdc. The parsing rules (exact
  `product` key, no duplicates or case variants, string or `null` value, no trailing data, 1024-byte cap, otherwise
  400) are the key service's `docs/licensing-contract.md`, "`/token` request body" section.
- Test vectors:
  - `testdata/vectors/token_request.json` (new): 52 request-body cases (`bad_request` or the resolved product),
    pinning those rules for every client implementation.
  - `vectors.json`: 7 `cross-product/…` cases with the staging-only test product `burnside-test`: a `burnside-test`
    token is refused by `WithProduct("pg-cdc")` and by the default Verifier; a pg-cdc token, an aud/product
    mismatch, a staging-issuer token and a foreign-`sub` token are refused by `WithProduct("burnside-test")`; the
    correct token is accepted. Regenerated with `-verify-at 1796338491` (`verify_at` unchanged; fresh ephemeral
    `test-` keys; every existing case keeps its name, options, expectation and claims). The v0.7.0 Verifier passes
    all 67 cases.
- A new product client must follow the key service's product-client onboarding checklist
  (`docs/licensing-contract.md#product-client-onboarding-checklist`, linked from the README and the `Verifier`
  doc): `WithProduct(<p>)` only, no fallback to the default Verifier, no `WithIssuer` in release builds.

### v0.7.0 (SPEC-013)
Additive only (`apidiff` v0.6.0 → v0.7.0: `Claims.Ent`, `Claims.Entitlements`, `Ent` added; no incompatible
changes). **`Verify` is unchanged** and never reads `ent`, so deployed clients need no change: the v0.6.0
Verifier accepts every `ent/…` vector, malformed ones included (checked at release prep).

- `Claims.Ent json.RawMessage` (`json:"ent,omitempty"`) and `Ent{Limits map[string]int64; Features []string}`.
- `Claims.Entitlements() (Ent, bool, error)`: `ok = false` for absent or `null`; an error for a non-object `ent`,
  `limits` that is not an object of integers in 0..2^53−1, or `features` that is not an array of strings; unknown
  top-level keys ignored. Absent, error, or an absent or empty member means the client's built-in default for the
  token's `plan`; never unlimited, never zero (D12). Issuer side: the key service's `docs/licensing-contract.md`,
  `ent` section (linked from `docs/integration.md`).
- `PlanStandard`, `PlanPro`, `PlanEnterprise` are deprecated (plans are catalog data); nothing removed.
- Test vectors: `ent/pg-cdc/…` cases with an optional, additive `ent_expect` (the accessor result), covering
  present, absent, `null`, `{}`, unknown key, wrong types, `null` members and elements, negative, fractional,
  exponent-form and string limits, and the 2^53−1 / 2^53 boundary. `verify_at` is unchanged; v0.6.0's
  `vectorcheck` still accepts the file.
- Housekeeping: removed a stray 8 MB `consumer` binary committed at the repo root in TICKET-008 (now in
  `.gitignore`); `examples/consumer` is unchanged.

### v0.6.0 (SPEC-012)
Additive only (`apidiff` v0.5.0 → v0.6.0: additions, no incompatible changes). **The default Verifier is
unchanged**: it pins `iss = Issuer` (prod), requires `aud ∋ burnside-saas` and ignores `product`, so deployed
clients need no change.

- `WithIssuer(string)`: pin a non-prod issuer (staging, self-hosted). Empty or whitespace-padded values make
  `NewVerifier` fail wherever they appear in the option list (golang-jwt skips the check on `""`).
- `IssuerMismatchError{Expected, Got}`: returned (wrapped) on an issuer mismatch, after the signature verified;
  `errors.Is(err, jwt.ErrTokenInvalidIssuer)` holds. An empty or absent `iss` is rejected as
  `jwt.ErrTokenRequiredClaimMissing`.
- `Claims.Product`, `AudiencePrefix` (`"burnside:"`), `ValidProduct`, `WithProduct(p)`: accept only tokens with
  `aud ∋ burnside:<p>` and `product == p`. The default Verifier is the pg-cdc legacy verifier; new products must use
  `WithProduct`.
- Test vectors for non-Go clients in `testdata/vectors/vectors.json` (ephemeral `test-` keys, fixed `verify_at`).
- ADR-0002 (token issuer per environment) mirrors the delivery workspace's ADR-0001.
