// Command rbacgen generates every RBAC and admission artifact of the Kimera operator from
// the canonical permission matrix. ClusterRole manifests are generated afterwards by the
// controller-gen loop of the go-generate target, which reads generated-roles.txt.
package main

import (
	"fmt"
	"os"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: rbacgen <matrix-file> <controller-dir> <doc-output-file>\n")
		os.Exit(2)
	}
	if err := rbacgen.Generate(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintf(os.Stderr, "rbacgen: %v\n", err)
		os.Exit(1)
	}
}
