package runexec

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

var adapterUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Definite reasons of the executable-registry-v1 closed vocabulary.
const (
	ReasonOperationInputInvalid      = "operation-input-invalid"
	ReasonOperationShapeInvalid      = "operation-shape-invalid"
	ReasonOperationOutputInvalid     = "operation-output-invalid"
	ReasonOutputLimitExceeded        = "output_limit_exceeded"
	ReasonOperationOutputUnjournaled = "operation-output-unjournaled"
)

// OperationAdapter binds one registry entry and one operation-SDK handler into the closed
// executor seam. It performs exactly one translation of the SDK carriers into the executor
// taxonomy and owns output validation, writing, adoption and the unjournaled-outcome carrier.
type OperationAdapter struct {
	entry     operations.Entry
	handler   operations.Handler
	client    client.Client
	namespace string
	writer    *opoutwrite.Writer
}

// NewOperationAdapter constructs the adapter for one entry. The client is the direct API
// client output evidence flows through; the namespace is the operator residence namespace.
func NewOperationAdapter(entry operations.Entry, handler operations.Handler, c client.Client, operatorNamespace string) (*OperationAdapter, error) {
	if entry.OperationType == "" {
		return nil, fmt.Errorf("operation adapter requires a registry entry")
	}
	if handler == nil {
		return nil, fmt.Errorf("operation adapter for %s requires a handler", entry.OperationType)
	}
	if c == nil {
		return nil, fmt.Errorf("operation adapter for %s requires a client", entry.OperationType)
	}
	if operatorNamespace == "" {
		return nil, fmt.Errorf("operation adapter for %s requires the operator namespace", entry.OperationType)
	}
	return &OperationAdapter{entry: entry, handler: handler, client: c, namespace: operatorNamespace, writer: opoutwrite.NewWriter(c, operatorNamespace)}, nil
}

func definiteInputError(err error) error {
	return Definite(ReasonOperationInputInvalid, err)
}

// invocation performs common input preparation: exact type match, nonempty run name,
// lowercase UUID shapes, typed parameter decoding, singular target validation and the
// invocation digest. Every rejection is a definite operation-input-invalid before any effect.
func (a *OperationAdapter) invocation(input OperationInput) (operations.Invocation, error) {
	if input.Type != a.entry.OperationType {
		return operations.Invocation{}, definiteInputError(fmt.Errorf("operation type %q does not match the bound entry %q", input.Type, a.entry.OperationType))
	}
	if input.RunName == "" {
		return operations.Invocation{}, definiteInputError(errors.New("run name is empty"))
	}
	if !adapterUUID.MatchString(input.RunUID) {
		return operations.Invocation{}, definiteInputError(fmt.Errorf("run UID %q is not a lowercase UUID", input.RunUID))
	}
	if !adapterUUID.MatchString(input.OperationID) {
		return operations.Invocation{}, definiteInputError(fmt.Errorf("operation ID %q is not a lowercase UUID", input.OperationID))
	}
	parameters, err := operations.DecodeParameters(a.entry.Input.Parameters, input.Parameters)
	if err != nil {
		return operations.Invocation{}, definiteInputError(fmt.Errorf("decode typed parameters: %w", err))
	}
	namespaces := make([]operations.NamespaceIdentity, 0, len(input.Namespaces))
	for _, namespace := range input.Namespaces {
		namespaces = append(namespaces, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
	}
	workloads := make([]operations.WorkloadIdentity, 0, len(input.Targets))
	for _, target := range input.Targets {
		workloads = append(workloads, operations.WorkloadIdentity{Namespace: target.Namespace, Kind: target.Kind, Name: target.Name, UID: target.UID})
	}
	canonical, err := operations.ValidateTarget(a.entry, namespaces, workloads)
	if err != nil {
		return operations.Invocation{}, definiteInputError(fmt.Errorf("validate target shape: %w", err))
	}
	digest, err := operations.InvocationDigest(a.entry.OperationType, parameters, canonical)
	if err != nil {
		return operations.Invocation{}, definiteInputError(fmt.Errorf("compute invocation digest: %w", err))
	}
	return operations.Invocation{
		Entry:            a.entry,
		Parameters:       parameters,
		Target:           canonical,
		InvocationDigest: digest,
		RunName:          input.RunName,
		RunUID:           input.RunUID,
		OperationID:      input.OperationID,
		Namespaces:       namespaces,
		Targets:          workloads,
	}, nil
}

func (a *OperationAdapter) timeoutContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := time.Duration(a.entry.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}

// translateHandlerError performs the single carrier translation. Uncarried errors are
// mutating-uncertain because unknown capability is never treated as safe.
func translateHandlerError(err error, mutatingDefault bool) error {
	if err == nil {
		return nil
	}
	var unjournaled *operations.UnjournaledOutcomeError
	if errors.As(err, &unjournaled) {
		return Definite(ReasonOperationOutputInvalid, fmt.Errorf("adapter contract violation: handler supplied the unjournaled carrier: %w", err))
	}
	var definite *operations.DefiniteError
	if errors.As(err, &definite) {
		switch definite.Reason {
		case ReasonOperationOutputUnjournaled:
			return Definite(ReasonOperationOutputInvalid, fmt.Errorf("adapter contract violation: handler supplied operation-output-unjournaled: %w", err))
		case ReasonOperationInputInvalid, ReasonOperationShapeInvalid, ReasonOperationOutputInvalid, ReasonOutputLimitExceeded:
			return Definite(definite.Reason, definite.Err)
		default:
			return Definite(ReasonOperationOutputInvalid, fmt.Errorf("adapter contract violation: unknown definite reason %q: %w", definite.Reason, err))
		}
	}
	var foreign *operations.ForeignError
	if errors.As(err, &foreign) {
		if foreign.Kind == "" || foreign.Name == "" || foreign.UID == "" {
			return Definite(ReasonOperationOutputInvalid, fmt.Errorf("adapter contract violation: foreign evidence without valid kind, name and UID: %w", err))
		}
		return fmt.Errorf("%w: foreign %s %s/%s (uid %s)", ErrForeignObject, foreign.Kind, foreign.Namespace, foreign.Name, foreign.UID)
	}
	var apiErr *operations.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Operation.Verb != "" && apiErr.Operation.Resource != "" {
			if class := classifyAPIErrorShape(apiErr.Err, apiErr.Mutating); class == ErrorPermission {
				return &PermissionError{Operation: apiErr.Operation, Err: &ClassifiedError{Class: class, Err: err}}
			} else {
				return &ClassifiedError{Class: class, Err: err}
			}
		}
		return &ClassifiedError{Class: classifyAPIErrorShape(apiErr.Err, apiErr.Mutating), Err: err}
	}
	return &ClassifiedError{Class: classifyAPIErrorShape(err, mutatingDefault), Err: err}
}

// Prepare implements the prepare leg: timeout wrap, input validation, handler preparation
// and the exact object cardinality contract of the entry mutation cost.
func (a *OperationAdapter) Prepare(ctx context.Context, input OperationInput) (PreparedOperation, error) {
	invocation, err := a.invocation(input)
	if err != nil {
		return PreparedOperation{}, err
	}
	ctx, cancel := a.timeoutContext(ctx)
	defer cancel()
	preparation, err := a.handler.Prepare(ctx, invocation)
	if err != nil {
		return PreparedOperation{}, translateHandlerError(err, false)
	}
	if a.entry.MutationCost == 0 && preparation.Object != nil {
		return PreparedOperation{}, Definite(ReasonOperationShapeInvalid, fmt.Errorf("mutation-cost-zero entry %s prepared a nonnil object", a.entry.OperationType))
	}
	if a.entry.MutationCost != 0 && preparation.Object == nil {
		return PreparedOperation{}, Definite(ReasonOperationShapeInvalid, fmt.Errorf("mutation-cost-nonzero entry %s prepared no object", a.entry.OperationType))
	}
	return PreparedOperation{Input: input, Object: preparation.Object}, nil
}

// preparedInvocation rebuilds the invocation evidence of one prepared operation.
func (a *OperationAdapter) preparedInvocation(operation PreparedOperation) (operations.Invocation, error) {
	return a.invocation(operation.Input)
}

// Execute implements the execute leg: synchronous measurement, independent output validation
// and recomputation, output object write or adoption, and the opout-sha256 result handle.
func (a *OperationAdapter) Execute(ctx context.Context, operation PreparedOperation) (ExecutionResult, error) {
	invocation, err := a.preparedInvocation(operation)
	if err != nil {
		return ExecutionResult{}, err
	}
	ctx, cancel := a.timeoutContext(ctx)
	defer cancel()
	execution, err := a.handler.Execute(ctx, operations.PreparedOperation{Invocation: invocation, Object: operation.Object})
	if err != nil {
		return ExecutionResult{}, translateHandlerError(err, true)
	}
	built, err := operations.BuildOutput(a.entry, invocation.InvocationDigest, execution.Facts)
	if err != nil {
		reason := ReasonOperationOutputInvalid
		if errors.Is(err, operations.ErrLimit) {
			reason = ReasonOutputLimitExceeded
		}
		return ExecutionResult{}, Definite(reason, fmt.Errorf("build canonical operation output: %w", err))
	}
	writeResult, err := a.writer.WriteOrClassify(ctx, opoutwrite.WriteInput{
		RunName:          invocation.RunName,
		RunUID:           invocation.RunUID,
		OperationID:      invocation.OperationID,
		Entry:            a.entry,
		InvocationDigest: invocation.InvocationDigest,
		Output:           built.Canonical,
	})
	if err != nil {
		var foreign *opoutwrite.ForeignError
		if errors.As(err, &foreign) {
			return ExecutionResult{}, fmt.Errorf("%w: foreign %s %s/%s (uid %s): %s", ErrForeignObject, foreign.Kind, foreign.Namespace, foreign.Name, foreign.UID, foreign.Reason)
		}
		return ExecutionResult{}, &ClassifiedError{Class: classifyAPIErrorShape(err, true), Err: fmt.Errorf("write operation output evidence: %w", err)}
	}
	return ExecutionResult{TargetUID: execution.TargetUID, Result: "opout-sha256:" + writeResult.Digest}, nil
}

// Observe implements the observe leg. Absence of the output object under a persisted intent
// is the adapter-carried unjournaled-outcome error, never ObservationAbsent: the intent
// receipt proves the operation was execution-admitted and a direct read cannot distinguish
// a write that never landed from foreign deletion.
func (a *OperationAdapter) Observe(ctx context.Context, operation PreparedOperation, receipt ReceiptFacts) (Observation, error) {
	invocation, err := a.preparedInvocation(operation)
	if err != nil {
		return Observation{}, err
	}
	if receipt.RunID != invocation.RunUID || receipt.OperationID != invocation.OperationID {
		return Observation{}, Definite(ReasonOperationInputInvalid, fmt.Errorf("receipt identity does not match the prepared operation instance"))
	}
	ctx, cancel := a.timeoutContext(ctx)
	defer cancel()
	primaryUID := ""
	if a.entry.MutationCost != 0 {
		observation, err := a.handler.Observe(ctx, operations.PreparedOperation{Invocation: invocation, Object: operation.Object}, operations.ReceiptFacts{
			RunID: receipt.RunID, OperationID: receipt.OperationID, TargetUID: receipt.TargetUID, Digest: receipt.Digest,
		})
		if err != nil {
			return Observation{}, translateHandlerError(err, false)
		}
		if observation.Disposition == operations.ObservationForeign {
			reference := &ForeignObjectRef{}
			if observation.ForeignObject != nil {
				reference = &ForeignObjectRef{
					Kind: observation.ForeignObject.Kind, Namespace: observation.ForeignObject.Namespace,
					Name: observation.ForeignObject.Name, UID: observation.ForeignObject.UID, OperationLabel: observation.ForeignObject.OperationLabel,
				}
			}
			return Observation{Disposition: ObservationForeign, ForeignObject: reference}, nil
		}
		if observation.Disposition == operations.ObservationOwned {
			primaryUID = observation.TargetUID
		}
	}
	return a.observeOutput(ctx, invocation, primaryUID)
}

// observeOutput direct-reads the deterministic output object and classifies it exactly.
func (a *OperationAdapter) observeOutput(ctx context.Context, invocation operations.Invocation, primaryUID string) (Observation, error) {
	digest, err := a.writer.ValidateStored(ctx, opoutwrite.WriteInput{
		RunName:          invocation.RunName,
		RunUID:           invocation.RunUID,
		OperationID:      invocation.OperationID,
		Entry:            a.entry,
		InvocationDigest: invocation.InvocationDigest,
	})
	if err != nil {
		var foreign *opoutwrite.ForeignError
		if errors.As(err, &foreign) {
			return Observation{Disposition: ObservationForeign, ForeignObject: &ForeignObjectRef{
				Kind: foreign.Kind, Namespace: foreign.Namespace, Name: foreign.Name, UID: foreign.UID,
			}}, nil
		}
		if apierrors.IsNotFound(err) {
			return Observation{}, Definite(ReasonOperationOutputUnjournaled, &operations.UnjournaledOutcomeError{
				Err: fmt.Errorf("output object absent under persisted intent for operation %s", invocation.OperationID),
			})
		}
		return Observation{}, &ClassifiedError{Class: classifyAPIErrorShape(err, false), Err: err}
	}
	return Observation{Disposition: ObservationOwned, Complete: true, TargetUID: primaryUID, Result: "opout-sha256:" + digest}, nil
}

// Cleanup implements the cleanup leg. Nil-object operations perform no target write and
// return absent: output objects are evidence infrastructure, never target residue.
func (a *OperationAdapter) Cleanup(ctx context.Context, operation PreparedOperation, receipt ReceiptFacts) (CleanupResult, error) {
	if a.entry.MutationCost == 0 {
		return CleanupResult{Absent: true}, nil
	}
	invocation, err := a.preparedInvocation(operation)
	if err != nil {
		return CleanupResult{}, err
	}
	ctx, cancel := a.timeoutContext(ctx)
	defer cancel()
	result, err := a.handler.Cleanup(ctx, operations.PreparedOperation{Invocation: invocation, Object: operation.Object}, operations.ReceiptFacts{
		RunID: receipt.RunID, OperationID: receipt.OperationID, TargetUID: receipt.TargetUID, Digest: receipt.Digest,
	})
	if err != nil {
		return CleanupResult{}, translateHandlerError(err, true)
	}
	out := CleanupResult{Absent: result.Absent, Foreign: result.Foreign}
	if result.ForeignObject != nil {
		out.ForeignObject = &ForeignObjectRef{
			Kind: result.ForeignObject.Kind, Namespace: result.ForeignObject.Namespace,
			Name: result.ForeignObject.Name, UID: result.ForeignObject.UID, OperationLabel: result.ForeignObject.OperationLabel,
		}
	}
	return out, nil
}
