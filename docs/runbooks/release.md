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

## Release notes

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
