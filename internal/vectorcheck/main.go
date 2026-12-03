// Command vectorcheck fails (exit 1) if a license-go test-vector file carries
// key material or a non-test identity: a kid without the "test-" prefix or
// shaped like an RFC 7638 thumbprint, a JWKS member other than the public EC
// ones (d, p, q, ...), a subject without "cust_test_", or a missing warning
// (SPEC-012 TICKET-067, SR-5). CI runs it on testdata/vectors/vectors.json.
//
//	go run ./internal/vectorcheck testdata/vectors/vectors.json
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/dataalgebra-engineering/license-go/internal/vectors"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run checks each file and returns the process exit code: 0 all clean,
// 1 any file failed, 2 usage error.
func run(paths []string, stdout, stderr io.Writer) int {
	if len(paths) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: vectorcheck FILE...")
		return 2
	}
	code := 0
	for _, path := range paths {
		raw, err := os.ReadFile(filepath.Clean(path))
		if err == nil {
			err = vectors.Check(raw)
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "vectorcheck: %s: FAIL\n%v\n", path, err)
			code = 1
			continue
		}
		_, _ = fmt.Fprintf(stdout, "vectorcheck: %s: OK\n", path)
	}
	return code
}
