# ADR-0002: Token issuer per environment

> Mirror of the delivery workspace's ADR-0001 (accepted 2026-12-03, SPEC-012 D8). license-go already has its own
> ADR-0001 (claims rename), so this copy is numbered ADR-0002. The delivery copy is authoritative.


- **Status:** Accepted 2026-12-03 (product owner; SPEC-012 D8). Drafted by Architect in the SPEC-012 architecture review.
- **Context specs:** SPEC-009 (issuer per environment, O4, O14), SPEC-012 (license-go v0.6.0, D1–D5), SPEC-010
  (dedicated accounts, custom domains).
- **Scope:** `license-go` (normative contract), `aws-marketplace-keys` (producer), every verifier (pg-cdc and later
  products, Go or not). If accepted, mirror into `license-go/docs/decisions/` as its next ADR (that repo already has
  ADR-0001).

## Context

Until license-go v0.5.0, `iss` was a constant (`https://license.burnsideproject.ai`) for every environment. Staging
and prod tokens differed only by signing key, so environment isolation depended entirely on each client's
`jwks_url`. SPEC-012 makes `iss` the environment's API origin, derived in Terraform from `api_domain`, and adds
`WithIssuer` to the Verifier while the default stays the prod value.

Every deployed verifier pins `iss` by exact string comparison and cannot be updated quickly (customer-run pg-cdc,
offline). The API hostname, on the other hand, is infrastructure: it has already moved between AWS accounts once
(SPEC-010) and is set from a GitHub environment variable.

## Decision

1. **`iss` identifies the issuing environment.** Each environment that issues tokens has its own issuer; no two
   environments share one. Staging is `https://license-staging.burnsideproject.ai`.
2. **The prod issuer is an immutable contract value:** exactly `https://license.burnsideproject.ai` (lowercase, no
   trailing slash, no path). It is `license.Issuer` and the Verifier default. It never changes, even if the prod API
   hostname moves; a hostname move keeps serving this origin or keeps this `iss` value explicitly.
3. **Derivation is checked, not trusted.** The deployment renders `iss` from the environment's API hostname, but plan
   time enforces: prod equals the constant; non-prod differs from it; the hostname is canonical (lowercase, no scheme,
   port, path, trailing dot or slash); an empty hostname fails (SPEC-012 D4). The service validates the canonical
   form again at start-up and never falls back to the prod value.
4. **Verifiers pin, they do not discover.** `iss + /.well-known/jwks.json` equals the environment's JWKS URL as a
   documented property, but a verifier's trust anchor is its configured `jwks_url` and issuer, never a URL taken
   from the token. `iss` is a label, not proof of origin: verifiers never fetch keys from `iss` and never merge key
   sets across issuers or environments (SPEC-012 SR-9).
5. **Non-Burnside issuers** (the self-hosted keyserver) set their own issuer. Using the prod value there is a
   temporary, documented exception (SPEC-012 D3) to be removed once clients can configure `issuer`. It is safe only
   because a keyserver's signing key is never published in a Burnside JWKS (SR-9).

## Consequences

- A prod-configured verifier rejects staging tokens even when it trusts the staging key; tokens and logs show which
  environment issued them.
- Changing the prod issuer is a breaking change for every deployed client and needs a major version and a client
  migration, not a config change.
- Staging and test clients must configure `issuer` next to `jwks_url`; a mismatch fails closed.
- Infrastructure work (domain moves, account moves) must preserve the prod issuer value; this ADR is the reference
  for that check.

## Alternatives considered

- **Keep one issuer, isolate by key only:** rejected; a verifier trusting both key sets cannot tell environments
  apart (SPEC-009 security impact).
- **Explicit `ISSUER` variable independent of the hostname:** workable, but lets `iss` and the serving origin drift
  and adds a second operator input. Derivation plus plan-time pinning gives the same safety with one input.
- **Normalise operator input silently (lowercase, strip slash):** rejected in favour of rejecting non-canonical input,
  so the rendered value always equals what was configured.
