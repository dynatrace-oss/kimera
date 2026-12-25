package runreconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

var errForeignNonceRecord = errors.New("foreign approval nonce record")

type approvalOutcome struct {
	Satisfied bool
	Pending   bool
	Denied    bool
	Ignored   bool
	Reason    string
	Grant     *approval.Grant
}

type approvalFlow struct {
	reader            client.Reader
	writer            client.Client
	verifier          *approval.Verifier
	preflight         PermissionPreflight
	operatorNamespace string
	clock             func() time.Time
}

func newApprovalFlow(reader client.Reader, writer client.Client, verifier *approval.Verifier, preflight PermissionPreflight, operatorNamespace string, clock func() time.Time) *approvalFlow {
	return &approvalFlow{reader: reader, writer: writer, verifier: verifier, preflight: preflight, operatorNamespace: operatorNamespace, clock: clock}
}

func (f *approvalFlow) reconcileApproval(ctx context.Context, run *validationv1alpha1.ValidationRun, facts approval.RunFacts) (approvalOutcome, error) {
	return f.reconcileApprovalMode(ctx, run, facts, true)
}

func (f *approvalFlow) reconcileApprovalMode(ctx context.Context, run *validationv1alpha1.ValidationRun, facts approval.RunFacts, allowNewConsumption bool) (approvalOutcome, error) {
	if run.Namespace != f.operatorNamespace {
		return approvalOutcome{Ignored: true}, nil
	}
	if run.Spec.ApprovalRef == "" {
		return approvalOutcome{Pending: true}, nil
	}

	approvalKey := client.ObjectKey{Namespace: f.operatorNamespace, Name: run.Spec.ApprovalRef}
	approvalObject := &validationv1alpha1.ValidationApproval{}
	err := f.reader.Get(ctx, approvalKey, approvalObject)
	if apierrors.IsNotFound(err) {
		return approvalOutcome{Pending: true}, nil
	}
	if err != nil {
		return approvalOutcome{}, fmt.Errorf("read validationapproval: %w", wrapAPIError(err, approvalGetOperation(f.operatorNamespace, run.Spec.ApprovalRef)))
	}

	// The nonce record is the only self-consumption authority (R16), and reconstruction is
	// impossible without the typed proof built from it. The lookup hash is derived without
	// trusting the receipt; a structurally self-consumed record supplies the proof, and the
	// proof validation inside reconstruction binds it to the verified artifact, closing the
	// mismatch dimension the grant-side comparison previously carried.
	if lookupHash, hashErr := approval.ReceiptNonceHash(approvalObject.Spec.Receipt); hashErr == nil {
		record, recordErr := f.readNonceRecord(ctx, lookupHash)
		if recordErr != nil {
			return approvalOutcome{}, recordErr
		}
		if record != nil {
			switch classifyNonceStructure(record, string(run.UID)) {
			case nonceSelf:
				proof := &approval.ConsumptionProof{
					NonceHash:     lookupHash,
					ReceiptDigest: record.Spec.ReceiptDigest,
					KeyID:         record.Spec.KeyID,
					Issuer:        record.Spec.Issuer,
					ExpiresAt:     string(record.Spec.ExpiresAt),
				}
				candidate, reconstructErr := f.verifier.Reconstruct(approvalObject.Spec.Receipt, facts, proof)
				switch {
				case reconstructErr == nil:
					if err := f.writeApprovalConsumption(ctx, approvalKey, string(run.UID)); err != nil {
						return approvalOutcome{}, err
					}
					return approvalOutcome{Satisfied: true, Grant: candidate}, nil
				case errors.Is(reconstructErr, approval.ErrConsumptionProofMismatch):
					return f.denyApproval(ctx, approvalKey, "NonceConsumptionMismatch")
				}
				// Any other reconstruction failure falls through to normal verification,
				// which denies with the authoritative reason.
			case nonceForeign:
				return f.denyApproval(ctx, approvalKey, "NonceConsumed")
			case nonceRevoked:
				return f.denyApproval(ctx, approvalKey, "ReceiptRevoked")
			case nonceMalformed:
				return f.denyApproval(ctx, approvalKey, "NonceRecordForeign")
			}
		} else if foreignApprovalConsumption(approvalObject, string(run.UID)) {
			// Approval status is never sufficient for self-consumption, but status evidence
			// of foreign consumption still denies: denial is the safe direction when the
			// single-use record was lost to retention or interference.
			return f.denyApproval(ctx, approvalKey, "NonceConsumed")
		}
	}

	grant, verifyErr := f.verifier.Verify(ctx, approvalObject.Spec.Receipt, facts)
	if verifyErr != nil {
		if isAPIOperationError(verifyErr) {
			return approvalOutcome{}, fmt.Errorf("verify approval nonce state: %w", verifyErr)
		}
		reason, ok := approvalDenialReason(verifyErr)
		if !ok {
			return approvalOutcome{}, fmt.Errorf("verify approval: %w", verifyErr)
		}
		return f.denyApproval(ctx, approvalKey, reason)
	}

	if !allowNewConsumption {
		return approvalOutcome{Pending: true}, nil
	}
	requirements := []AccessRequirement{{Group: validationv1alpha1.Group, Resource: "approvalnonces", Verb: "create"}}
	if err := f.preflight.Check(ctx, requirements); err != nil {
		return approvalOutcome{}, fmt.Errorf("preflight approvalnonce create: %w", err)
	}

	nonce := consumptionNonce(grant, string(run.UID), f.clock())
	err = f.writer.Create(ctx, nonce, client.FieldOwner("kimera-operator"))
	switch {
	case err == nil:
	case apierrors.IsAlreadyExists(err):
		observation, observeErr := f.observeNonce(ctx, grant, string(run.UID))
		if observeErr != nil {
			return approvalOutcome{}, observeErr
		}
		if observation != nonceSelf {
			reason := "NonceConsumed"
			if observation == nonceMismatch {
				reason = "NonceConsumptionMismatch"
			}
			if observation == nonceRevoked {
				reason = "ReceiptRevoked"
			}
			if observation == nonceMalformed {
				reason = "NonceRecordForeign"
			}
			return f.denyApproval(ctx, approvalKey, reason)
		}
	default:
		return approvalOutcome{}, fmt.Errorf("create approvalnonce: %w", wrapAPIError(err, nonceCreateOperation()))
	}

	if err := f.writeApprovalConsumption(ctx, approvalKey, string(run.UID)); err != nil {
		return approvalOutcome{}, err
	}
	return approvalOutcome{Satisfied: true, Grant: grant}, nil
}

type nonceObservation int

const (
	nonceAbsent nonceObservation = iota
	nonceSelf
	nonceForeign
	nonceMismatch
	nonceRevoked
	nonceMalformed
)

func (f *approvalFlow) observeNonce(ctx context.Context, grant *approval.Grant, runUID string) (nonceObservation, error) {
	nonce := &validationv1alpha1.ApprovalNonce{}
	name := approval.NonceObjectNameFromHash(grant.NonceHash)
	err := f.reader.Get(ctx, client.ObjectKey{Name: name}, nonce)
	if apierrors.IsNotFound(err) {
		return nonceAbsent, nil
	}
	if err != nil {
		return nonceAbsent, fmt.Errorf("read approvalnonce: %w", wrapAPIError(err, nonceGetOperation(name)))
	}
	return classifyNonce(nonce, grant, runUID), nil
}

// readNonceRecord loads the durable nonce record keyed by hash. Absence is not an error.
func (f *approvalFlow) readNonceRecord(ctx context.Context, nonceHash string) (*validationv1alpha1.ApprovalNonce, error) {
	nonce := &validationv1alpha1.ApprovalNonce{}
	name := approval.NonceObjectNameFromHash(nonceHash)
	err := f.reader.Get(ctx, client.ObjectKey{Name: name}, nonce)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read approvalnonce: %w", wrapAPIError(err, nonceGetOperation(name)))
	}
	return nonce, nil
}

// classifyNonceStructure is the grant-independent part of nonce classification: the structural
// state of the record relative to this run. Receipt-content equality is proven inside
// reconstruction through the typed consumption proof, never duplicated here.
func classifyNonceStructure(nonce *validationv1alpha1.ApprovalNonce, runUID string) nonceObservation {
	spec := nonce.Spec
	if spec.State == validationv1alpha1.NonceStateRevoked {
		return nonceRevoked
	}
	if spec.State != validationv1alpha1.NonceStateConsumed || spec.ConsumedBy == "" || spec.ConsumedAt == nil {
		return nonceMalformed
	}
	if spec.ConsumedBy != runUID {
		return nonceForeign
	}
	return nonceSelf
}

func classifyNonce(nonce *validationv1alpha1.ApprovalNonce, grant *approval.Grant, runUID string) nonceObservation {
	spec := nonce.Spec
	if spec.State == validationv1alpha1.NonceStateRevoked {
		return nonceRevoked
	}
	if spec.State != validationv1alpha1.NonceStateConsumed || spec.ConsumedBy == "" || spec.ConsumedAt == nil {
		return nonceMalformed
	}
	if spec.ConsumedBy != runUID {
		return nonceForeign
	}
	if spec.ReceiptDigest != grant.ReceiptDigest || spec.KeyID != grant.KeyID || spec.Issuer != grant.Issuer || !timestampEqual(string(spec.ExpiresAt), grant.ExpiresAt) {
		return nonceMismatch
	}
	return nonceSelf
}

func timestampEqual(encoded string, instant time.Time) bool {
	parsed, err := time.Parse(time.RFC3339, encoded)
	return err == nil && parsed.Equal(instant)
}

func consumptionNonce(grant *approval.Grant, runUID string, now time.Time) *validationv1alpha1.ApprovalNonce {
	consumedAt := apicommon.Timestamp(now.UTC().Format(time.RFC3339))
	return &validationv1alpha1.ApprovalNonce{
		ObjectMeta: metav1.ObjectMeta{Name: approval.NonceObjectNameFromHash(grant.NonceHash)},
		Spec: validationv1alpha1.ApprovalNonceSpec{
			State:         validationv1alpha1.NonceStateConsumed,
			ReceiptDigest: grant.ReceiptDigest,
			KeyID:         grant.KeyID,
			Issuer:        grant.Issuer,
			// RFC3339Nano keeps sub-second precision: expiry equality compares exact parsed
			// instants, so truncation reads as a mismatch. Worst case 30 chars, inside the 32 bound.
			ExpiresAt:  apicommon.Timestamp(grant.ExpiresAt.UTC().Format(time.RFC3339Nano)),
			ConsumedBy: runUID,
			ConsumedAt: &consumedAt,
		},
	}
}

func foreignApprovalConsumption(obj *validationv1alpha1.ValidationApproval, runUID string) bool {
	return obj.Status.ConsumedBy != "" && obj.Status.ConsumedBy != runUID
}

func (f *approvalFlow) denyApproval(ctx context.Context, key client.ObjectKey, reason string) (approvalOutcome, error) {
	if err := f.writeApprovalDenial(ctx, key, reason); err != nil {
		return approvalOutcome{}, err
	}
	return approvalOutcome{Denied: true, Reason: reason}, nil
}

func (f *approvalFlow) writeApprovalDenial(ctx context.Context, key client.ObjectKey, reason string) error {
	return f.updateApprovalStatus(ctx, key, func(obj *validationv1alpha1.ValidationApproval) {
		if obj.Status.Verification == validationv1alpha1.VerificationVerified || obj.Status.ConsumedBy != "" {
			return
		}
		obj.Status.Verification = validationv1alpha1.VerificationDenied
		obj.Status.ObservedGeneration = obj.Generation
		setApprovalCondition(&obj.Status, obj.Generation, apicommon.ConditionFalse, reason, "Approval verification denied.", f.clock())
	})
}

func (f *approvalFlow) writeApprovalConsumption(ctx context.Context, key client.ObjectKey, runUID string) error {
	return f.updateApprovalStatus(ctx, key, func(obj *validationv1alpha1.ValidationApproval) {
		obj.Status.Verification = validationv1alpha1.VerificationVerified
		obj.Status.ObservedGeneration = obj.Generation
		if obj.Status.ConsumedBy == "" {
			obj.Status.ConsumedBy = runUID
		}
		if obj.Status.ConsumedAt == nil {
			consumedAt := apicommon.Timestamp(f.clock().UTC().Format(time.RFC3339))
			obj.Status.ConsumedAt = &consumedAt
		}
		setApprovalCondition(&obj.Status, obj.Generation, apicommon.ConditionTrue, "ConsumptionVerified", "Approval consumption verified.", f.clock())
	})
}

func (f *approvalFlow) updateApprovalStatus(ctx context.Context, key client.ObjectKey, mutate func(*validationv1alpha1.ValidationApproval)) error {
	var lastConflict error
	for range defaultStatusConflicts {
		current := &validationv1alpha1.ValidationApproval{}
		if err := f.reader.Get(ctx, key, current); err != nil {
			return fmt.Errorf("read validationapproval before status write: %w", wrapAPIError(err, approvalGetOperation(key.Namespace, key.Name)))
		}
		mutate(current)
		err := f.writer.Status().Update(ctx, current, client.FieldOwner("kimera-operator"))
		if err == nil {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("write validationapproval status: %w", wrapAPIError(err, approvalStatusOperation(key.Namespace, key.Name)))
		}
		lastConflict = err
	}
	return fmt.Errorf("write validationapproval status: %w: %w", ErrStatusConflictExhausted, lastConflict)
}

func setApprovalCondition(status *validationv1alpha1.ValidationApprovalStatus, generation int64, conditionStatus apicommon.ConditionStatus, reason, message string, now time.Time) {
	for i := range status.Conditions {
		condition := &status.Conditions[i]
		if condition.Type != ConditionApprovalVerified {
			continue
		}
		if condition.Status != conditionStatus || condition.Reason != reason || condition.Message != message {
			condition.LastTransitionTime = apicommon.Timestamp(now.UTC().Format(time.RFC3339))
		}
		condition.Status = conditionStatus
		condition.ObservedGeneration = generation
		condition.Reason = reason
		condition.Message = message
		return
	}
	if len(status.Conditions) >= maxConditions {
		return
	}
	status.Conditions = append(status.Conditions, apicommon.Condition{
		Type:               ConditionApprovalVerified,
		Status:             conditionStatus,
		ObservedGeneration: generation,
		LastTransitionTime: apicommon.Timestamp(now.UTC().Format(time.RFC3339)),
		Reason:             reason,
		Message:            message,
	})
}

func approvalDenialReason(err error) (string, bool) {
	for _, entry := range []struct {
		sentinel error
		reason   string
	}{
		{approval.ErrMalformedReceipt, "MalformedReceipt"},
		{approval.ErrUnknownKey, "UnknownKey"},
		{approval.ErrRevokedKey, "RevokedKey"},
		{approval.ErrKeyOutsideValidity, "KeyOutsideValidity"},
		{approval.ErrInvalidSignature, "InvalidSignature"},
		{approval.ErrIssuerMismatch, "IssuerMismatch"},
		{approval.ErrAudienceMismatch, "AudienceMismatch"},
		{approval.ErrNotYetValid, "NotYetValid"},
		{approval.ErrExpired, "Expired"},
		{approval.ErrNonceConsumed, "NonceConsumed"},
		{approval.ErrReceiptRevoked, "ReceiptRevoked"},
		{approval.ErrNonceStateUnverifiable, "NonceStateUnverifiable"},
		{approval.ErrClusterMismatch, "ClusterMismatch"},
		{approval.ErrNamespaceMismatch, "NamespaceMismatch"},
		{approval.ErrTargetMismatch, "TargetMismatch"},
		{approval.ErrRecipeDigestMismatch, "RecipeDigestMismatch"},
		{approval.ErrPlanDigestMismatch, "PlanDigestMismatch"},
		{approval.ErrInsufficientRisk, "InsufficientRisk"},
		{approval.ErrBudgetExceedsCeiling, "BudgetExceedsCeiling"},
	} {
		if errors.Is(err, entry.sentinel) {
			return entry.reason, true
		}
	}
	return "", false
}

func approvalGetOperation(namespace, name string) permdeny.Operation {
	return permdeny.Operation{Verb: "get", Group: validationv1alpha1.Group, Resource: "validationapprovals", Namespace: namespace, Name: name}
}

func approvalStatusOperation(namespace, name string) permdeny.Operation {
	return permdeny.Operation{Verb: "update", Group: validationv1alpha1.Group, Resource: "validationapprovals/status", Namespace: namespace, Name: name}
}

func nonceGetOperation(name string) permdeny.Operation {
	return permdeny.Operation{Verb: "get", Group: validationv1alpha1.Group, Resource: "approvalnonces", Name: name}
}

func nonceCreateOperation() permdeny.Operation {
	return permdeny.Operation{Verb: "create", Group: validationv1alpha1.Group, Resource: "approvalnonces"}
}

// ClusterNonceLookup is the lookup-only ApprovalNonce reader required by the verifier.
type ClusterNonceLookup struct {
	reader client.Reader
}

func NewClusterNonceLookup(reader client.Reader) *ClusterNonceLookup {
	return &ClusterNonceLookup{reader: reader}
}

func (l *ClusterNonceLookup) LookupNonce(ctx context.Context, nonceHash string) (approval.NonceState, error) {
	name := approval.NonceObjectNameFromHash(nonceHash)
	nonce := &validationv1alpha1.ApprovalNonce{}
	err := l.reader.Get(ctx, client.ObjectKey{Name: name}, nonce)
	if apierrors.IsNotFound(err) {
		return approval.NonceAbsent, nil
	}
	if err != nil {
		return approval.NonceAbsent, wrapAPIError(err, nonceGetOperation(name))
	}
	switch nonce.Spec.State {
	case validationv1alpha1.NonceStateConsumed:
		return approval.NonceConsumed, nil
	case validationv1alpha1.NonceStateRevoked:
		return approval.NonceRevoked, nil
	default:
		return approval.NonceAbsent, errForeignNonceRecord
	}
}
