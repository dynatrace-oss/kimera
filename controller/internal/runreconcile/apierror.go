package runreconcile

import (
	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

func wrapAPIError(err error, op permdeny.Operation) error {
	return kubeerr.Wrap(err, op)
}

func isAPIOperationError(err error) bool {
	return kubeerr.Is(err)
}
