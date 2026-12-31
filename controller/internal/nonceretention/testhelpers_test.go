package nonceretention

import (
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func retentionNonce(name, expiresAt string) *validationv1alpha1.ApprovalNonce {
	consumedAt := apicommon.Timestamp("2026-01-01T00:00:00Z")
	return &validationv1alpha1.ApprovalNonce{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: validationv1alpha1.ApprovalNonceSpec{
			State:         validationv1alpha1.NonceStateConsumed,
			ReceiptDigest: strings.Repeat("a", 64),
			KeyID:         strings.Repeat("b", 64),
			Issuer:        "issuer-alpha",
			ExpiresAt:     apicommon.Timestamp(expiresAt),
			ConsumedBy:    "11111111-1111-4111-8111-111111111111",
			ConsumedAt:    &consumedAt,
		},
	}
}
