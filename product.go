package license

import "regexp"

// maxProductLen is the longest product name ValidProduct accepts (AR-06).
const maxProductLen = 64

var productRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// ValidProduct reports whether p is a well-formed product name: lower-case
// ASCII letters, digits and '-', starting with a letter or digit, at most 64
// characters (SPEC-012 AR-06). It is the one product-name grammar; issuers
// and catalogs delegate to it. Names never contain ':' or other separators, so
// AudiencePrefix+p cannot collide with a differently-scoped audience.
func ValidProduct(p string) bool {
	return len(p) <= maxProductLen && productRE.MatchString(p)
}
