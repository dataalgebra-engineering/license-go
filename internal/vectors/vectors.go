// Package vectors defines the license-go test-vector file format and the
// checks that keep it free of key material (SPEC-012 TICKET-067, SR-5).
//
// It is internal: the committed file testdata/vectors/vectors.json is the
// artefact non-Go clients use; this package is not part of the public API.
package vectors

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	// Warning is the required top-level warning field.
	Warning = "test vectors only — never trust this JWKS"

	// KidPrefix prefixes every vector kid, so vector keys can never be mistaken
	// for (or collide with) a live kid.
	KidPrefix = "test-"

	// SubPrefix prefixes every vector subject.
	SubPrefix = "cust_test_"

	// Accept and Reject are the two values of Case.Expect.
	Accept = "accept"
	Reject = "reject"
)

// File is the vector file: {warning, verify_at, jwks, cases}.
type File struct {
	Warning  string          `json:"warning"`
	VerifyAt int64           `json:"verify_at"` // Unix seconds; verify every case at this time
	JWKS     json.RawMessage `json:"jwks"`
	Cases    []Case          `json:"cases"`
}

// Case is one vector: build a verifier pinned to Sub with Options, verify
// Token at VerifyAt, and expect Expect. Reason is a substring of the Go
// error text (informational for non-Go clients).
type Case struct {
	Name    string  `json:"name"`
	Token   string  `json:"token"`
	Sub     string  `json:"sub"`
	Options Options `json:"options"`
	Expect  string  `json:"expect"`
	Reason  string  `json:"reason"`
}

// Options are the verifier options of a case. "" means "option not set":
// Issuer "" is the default (production) issuer, Product "" is the default
// (pg-cdc legacy) Verifier.
type Options struct {
	Issuer  string `json:"issuer"`
	Product string `json:"product"`
}

// publicJWKMembers are the only members an EC public JWK in the vector JWKS
// may carry. Anything else (notably the private members d, p, q, dp, dq, qi,
// or a symmetric k) fails Check.
var publicJWKMembers = map[string]bool{
	"kty": true, "crv": true, "x": true, "y": true, "kid": true, "alg": true, "use": true,
}

// thumbprintRE matches the shape of an RFC 7638 SHA-256 thumbprint
// (43 base64url characters). Vector kids must never look like one.
var thumbprintRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// CheckKid reports whether kid is an acceptable vector kid: it starts with
// KidPrefix and is not thumbprint-shaped.
func CheckKid(kid string) error {
	if !strings.HasPrefix(kid, KidPrefix) {
		return fmt.Errorf("kid %q lacks the %q prefix", kid, KidPrefix)
	}
	if thumbprintRE.MatchString(kid) {
		return fmt.Errorf("kid %q is shaped like an RFC 7638 thumbprint", kid)
	}
	return nil
}

// Check validates a vector file's raw bytes: the warning is present, every
// JWKS key is a public key with a test- kid, and every case uses a test- kid
// and a cust_test_ subject. It returns every problem found, joined.
func Check(raw []byte) error {
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return fmt.Errorf("decode vectors: %w", err)
	}
	var errs []error
	if f.Warning != Warning {
		errs = append(errs, fmt.Errorf("warning = %q, want %q", f.Warning, Warning))
	}
	if f.VerifyAt <= 0 {
		errs = append(errs, errors.New("verify_at missing"))
	}

	var jwks struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(f.JWKS, &jwks); err != nil {
		errs = append(errs, fmt.Errorf("decode jwks: %w", err))
	}
	if len(jwks.Keys) == 0 {
		errs = append(errs, errors.New("jwks has no keys"))
	}
	kids := map[string]bool{}
	for i, k := range jwks.Keys {
		for m := range k {
			if !publicJWKMembers[m] {
				errs = append(errs, fmt.Errorf("jwks key %d: member %q is not allowed (public EC members only)", i, m))
			}
		}
		var kid string
		if err := json.Unmarshal(k["kid"], &kid); err != nil {
			errs = append(errs, fmt.Errorf("jwks key %d: kid missing or not a string", i))
			continue
		}
		if err := CheckKid(kid); err != nil {
			errs = append(errs, fmt.Errorf("jwks key %d: %w", i, err))
		}
		kids[kid] = true
	}

	if len(f.Cases) == 0 {
		errs = append(errs, errors.New("no cases"))
	}
	names := map[string]bool{}
	for _, c := range f.Cases {
		if names[c.Name] {
			errs = append(errs, fmt.Errorf("case %q: duplicate name", c.Name))
		}
		names[c.Name] = true
		if c.Expect != Accept && c.Expect != Reject {
			errs = append(errs, fmt.Errorf("case %q: expect = %q", c.Name, c.Expect))
		}
		if !strings.HasPrefix(c.Sub, SubPrefix) {
			errs = append(errs, fmt.Errorf("case %q: sub %q lacks the %q prefix", c.Name, c.Sub, SubPrefix))
		}
		hdr, claims, err := decodeToken(c.Token)
		if err != nil {
			errs = append(errs, fmt.Errorf("case %q: %w", c.Name, err))
			continue
		}
		kid, _ := hdr["kid"].(string)
		if err := CheckKid(kid); err != nil {
			errs = append(errs, fmt.Errorf("case %q: token %w", c.Name, err))
		} else if !kids[kid] {
			errs = append(errs, fmt.Errorf("case %q: token kid %q not in jwks", c.Name, kid))
		}
		if sub, _ := claims["sub"].(string); !strings.HasPrefix(sub, SubPrefix) {
			errs = append(errs, fmt.Errorf("case %q: token sub %q lacks the %q prefix", c.Name, sub, SubPrefix))
		}
	}
	return errors.Join(errs...)
}

// decodeToken decodes a compact JWS's header and payload without verifying it.
func decodeToken(tok string) (hdr, claims map[string]any, err error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("token has %d parts, want 3", len(parts))
	}
	for i, dst := range []*map[string]any{&hdr, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return nil, nil, fmt.Errorf("token part %d: %w", i, err)
		}
		if err := json.Unmarshal(b, dst); err != nil {
			return nil, nil, fmt.Errorf("token part %d: %w", i, err)
		}
	}
	return hdr, claims, nil
}
