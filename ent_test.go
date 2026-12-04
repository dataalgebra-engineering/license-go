package license

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// entCase is one ent claim value and the accessor result it must give.
type entCase struct {
	name     string
	raw      string // "" = claim absent
	wantOK   bool
	wantErr  bool
	limits   map[string]int64
	features []string
}

// entCases is the TP-07 table (SPEC-013 TICKET-090).
var entCases = []entCase{
	{name: "absent", raw: "", wantOK: false},
	{name: "null", raw: `null`, wantOK: false},
	{name: "empty object", raw: `{}`, wantOK: true},
	{name: "present", raw: `{"limits":{"max_slots":3},"features":["kafka"]}`, wantOK: true,
		limits: map[string]int64{"max_slots": 3}, features: []string{"kafka"}},
	{name: "unknown top-level key", raw: `{"limits":{},"x":1}`, wantOK: true, limits: map[string]int64{}},
	{name: "unknown key only", raw: `{"tier":"gold"}`, wantOK: true},
	{name: "zero limit", raw: `{"limits":{"max_slots":0}}`, wantOK: true, limits: map[string]int64{"max_slots": 0}},
	{name: "limit 2^53-1", raw: `{"limits":{"max_slots":9007199254740991}}`, wantOK: true,
		limits: map[string]int64{"max_slots": 9007199254740991}},
	{name: "empty features", raw: `{"features":[]}`, wantOK: true, features: []string{}},

	{name: "ent string", raw: `"s"`, wantErr: true},
	{name: "ent array", raw: `[]`, wantErr: true},
	{name: "ent number", raw: `1`, wantErr: true},
	{name: "ent bool", raw: `true`, wantErr: true},
	{name: "limits array", raw: `{"limits":[]}`, wantErr: true},
	{name: "limits null", raw: `{"limits":null}`, wantErr: true},
	{name: "limit negative", raw: `{"limits":{"max_slots":-1}}`, wantErr: true},
	{name: "limit fractional", raw: `{"limits":{"max_slots":1.5}}`, wantErr: true},
	{name: "limit exponent", raw: `{"limits":{"max_slots":1e3}}`, wantErr: true},
	{name: "limit 2^53", raw: `{"limits":{"max_slots":9007199254740992}}`, wantErr: true},
	{name: "limit beyond int64", raw: `{"limits":{"max_slots":99999999999999999999}}`, wantErr: true},
	{name: "limit string", raw: `{"limits":{"max_slots":"3"}}`, wantErr: true},
	{name: "limit null", raw: `{"limits":{"max_slots":null}}`, wantErr: true},
	{name: "features object", raw: `{"features":{}}`, wantErr: true},
	{name: "features null", raw: `{"features":null}`, wantErr: true},
	{name: "feature number", raw: `{"features":[1]}`, wantErr: true},
	{name: "feature null", raw: `{"features":["kafka",null]}`, wantErr: true},
}

func entClaims(raw string) LicenseClaims {
	c := validClaims()
	if raw != "" {
		c.Ent = json.RawMessage(raw)
	}
	return c
}

func checkEntitlements(t *testing.T, tc entCase, c Claims) {
	t.Helper()
	e, ok, err := c.Entitlements()
	if tc.wantErr {
		if err == nil {
			t.Fatalf("Entitlements(%s) = %+v, %v, nil; want error", tc.raw, e, ok)
		}
		if ok || e.Limits != nil || e.Features != nil {
			t.Errorf("Entitlements(%s) error result = %+v, %v; want zero Ent, false", tc.raw, e, ok)
		}
		return
	}
	if err != nil {
		t.Fatalf("Entitlements(%s) error: %v", tc.raw, err)
	}
	if ok != tc.wantOK {
		t.Errorf("Entitlements(%s) ok = %v, want %v", tc.raw, ok, tc.wantOK)
	}
	if !reflect.DeepEqual(e.Limits, tc.limits) {
		t.Errorf("Entitlements(%s) limits = %#v, want %#v", tc.raw, e.Limits, tc.limits)
	}
	if !reflect.DeepEqual(e.Features, tc.features) {
		t.Errorf("Entitlements(%s) features = %#v, want %#v", tc.raw, e.Features, tc.features)
	}
}

// TP-07: the accessor table, on tokens signed in-test and decoded by Verify.
func TestEntitlements(t *testing.T) {
	f := newIssuerFixture(t)
	v := mustVerifier(t, f.keys)
	for _, tc := range entCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.Verify(context.Background(), signES256(t, f.prodKey, prodKid, entClaims(tc.raw)))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			checkEntitlements(t, tc, *got)
		})
	}
}

// TP-07: a v0.6.0-era token (no ent key at all) is the client-default path.
func TestEntitlements_PreSPEC013Token(t *testing.T) {
	f := newIssuerFixture(t)
	mc := validMapClaims()
	mc["iss"] = Issuer
	got, err := mustVerifier(t, f.keys).Verify(context.Background(), signMap(t, f.prodKey, prodKid, mc))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Ent != nil {
		t.Errorf("Claims.Ent = %s, want nil", got.Ent)
	}
	if e, ok, err := got.Entitlements(); ok || err != nil || !reflect.DeepEqual(e, Ent{}) {
		t.Errorf("Entitlements() = %+v, %v, %v; want Ent{}, false, nil", e, ok, err)
	}
}

// TP-08 (SR-10): ent is never an access decision. Every ent value, malformed
// included, verifies under the default Verifier, WithIssuer and WithProduct, and
// yields the same identity claims as the same token without ent.
func TestVerify_IgnoresEnt(t *testing.T) {
	f := newIssuerFixture(t)
	const staging = "https://license-staging.burnsideproject.ai"
	configs := []struct {
		name    string
		key     string
		opts    []VerifierOption
		mutate  func(*LicenseClaims)
		product string
	}{
		{name: "default", key: prodKid},
		{name: "WithIssuer", key: stagingKid, opts: []VerifierOption{WithIssuer(staging)},
			mutate: func(c *LicenseClaims) { c.Issuer = staging }},
		{name: "WithProduct", key: prodKid, opts: []VerifierOption{WithProduct("pg-cdc")},
			mutate: func(c *LicenseClaims) {
				c.Product = "pg-cdc"
				c.Audience = jwt.ClaimStrings{Audience, AudiencePrefix + "pg-cdc"}
			}},
	}
	for _, cfg := range configs {
		key := f.prodKey
		if cfg.key == stagingKid {
			key = f.stagingKey
		}
		v := mustVerifier(t, f.keys, cfg.opts...)
		sign := func(t *testing.T, raw string) *Claims {
			t.Helper()
			c := entClaims(raw)
			if cfg.mutate != nil {
				cfg.mutate(&c)
			}
			got, err := v.Verify(context.Background(), signES256(t, key, cfg.key, c))
			if err != nil {
				t.Fatalf("Verify with ent %s: %v", raw, err)
			}
			return got
		}
		t.Run(cfg.name, func(t *testing.T) {
			base := sign(t, "")
			for _, tc := range entCases {
				got := sign(t, tc.raw)
				if got.Subject != base.Subject || got.Plan != base.Plan || got.Product != base.Product ||
					!reflect.DeepEqual(got.Audience, base.Audience) {
					t.Errorf("ent %s changed identity claims: %+v vs %+v", tc.raw, got, base)
				}
			}
		})
	}
}

// TP-08 (static): Verify's code never references Ent or Entitlements.
func TestVerify_DoesNotReadEnt(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "verify.go", nil, 0)
	if err != nil {
		t.Fatalf("parse verify.go: %v", err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && (id.Name == "Ent" || id.Name == "Entitlements") {
			t.Errorf("verify.go references %s; Verify must never read ent (SPEC-013 SR-10)", id.Name)
		}
		return true
	})
}

// TP-09: the doc comments of Ent and Entitlements state the D12 rule.
func TestEnt_DocStatesD12(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "ent.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse ent.go: %v", err)
	}
	// Read the doc comments from the AST (Claims is declared in claims.go, so
	// go/doc cannot attach Entitlements to it from ent.go alone).
	docs := map[string]string{}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Name.Name == "Entitlements" {
				docs["Entitlements"] = d.Doc.Text()
			}
		case *ast.GenDecl:
			for _, sp := range d.Specs {
				if ts, ok := sp.(*ast.TypeSpec); ok && ts.Name.Name == "Ent" {
					docs["Ent"] = d.Doc.Text()
				}
			}
		}
	}
	for _, name := range []string{"Ent", "Entitlements"} {
		text := strings.Join(strings.Fields(docs[name]), " ")
		for _, want := range []string{
			"D12", "built-in default for the token's plan", "never unlimited", "never zero",
			`cannot express "zero features" in v1`,
		} {
			if !strings.Contains(strings.ToLower(text), strings.ToLower(want)) {
				t.Errorf("%s doc comment lacks %q:\n%s", name, want, text)
			}
		}
	}
}

// The ent claim is omitted when unset, so pre-SPEC-013 tokens keep their wire
// shape, and round-trips unchanged when set.
func TestClaims_EntJSON(t *testing.T) {
	b, err := json.Marshal(sampleClaims())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := m["ent"]; ok {
		t.Errorf("unset ent must be omitted, got keys %v", keys(m))
	}

	in := sampleClaims()
	in.Ent = json.RawMessage(`{"limits":{"max_slots":3}}`)
	b, err = json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out Claims
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(out.Ent) != `{"limits":{"max_slots":3}}` {
		t.Errorf("round-trip ent = %s", out.Ent)
	}
}
