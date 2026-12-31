package handlers

import (
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

func paramList(name, value string) []apicommon.Parameter {
	return []apicommon.Parameter{{Name: name, Value: value}}
}

func forbiddenError(resource, namespace string) error {
	return apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", fmt.Errorf("test forbidden in %s", namespace))
}
