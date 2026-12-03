package license

// Verifier was comparable in v0.5.0; keeping it so is part of the additive
// v0.6.0 contract (apidiff, SPEC-012 TICKET-068). This fails to compile if a
// non-comparable field (func, map, slice) is added to Verifier.
var _ = func(a, b Verifier) bool { return a == b }
