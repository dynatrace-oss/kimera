package runreconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

type reconcileResult struct {
	Requeue      bool
	RequeueAfter time.Duration
}

type executorRegistry interface {
	operationTypeSet
	Resolve(operationType string) (runexec.Executor, error)
}

type ReconcilerDependencies struct {
	Reader         client.Reader
	Writer         client.Client
	Config         operatorconfig.Config
	Registry       executorRegistry
	Catalog        *operations.Document
	Preflight      PermissionPreflight
	Verifier       *approval.Verifier
	Clock          func() time.Time
	NewOperationID func() (string, error)
	Events         events.EventRecorder
	Metrics        *Metrics
}

type Reconciler struct {
	reader         client.Reader
	writer         client.Client
	config         operatorconfig.Config
	registry       executorRegistry
	catalog        *operations.Document
	preflight      PermissionPreflight
	status         *StatusWriter
	environment    *EnvironmentResolver
	approval       *approvalFlow
	targetLocks    *runcontrol.TargetLockManager
	semaphore      *runcontrol.MutationSemaphore
	quarantine     *runcontrol.TargetQuarantineManager
	clock          func() time.Time
	newOperationID func() (string, error)
	events         events.EventRecorder
	metrics        *Metrics
}

func NewReconciler(deps ReconcilerDependencies) *Reconciler {
	clock := deps.Clock
	if clock == nil {
		clock = time.Now
	}
	newOperationID := deps.NewOperationID
	if newOperationID == nil {
		newOperationID = randomUUIDv4
	}
	return &Reconciler{
		reader:         deps.Reader,
		writer:         deps.Writer,
		config:         deps.Config,
		registry:       deps.Registry,
		catalog:        catalogOrEmbedded(deps.Catalog),
		preflight:      deps.Preflight,
		status:         NewStatusWriter(deps.Reader, deps.Writer, StatusWriterOptions{}),
		environment:    NewEnvironmentResolver(deps.Reader, deps.Config),
		approval:       newApprovalFlow(deps.Reader, deps.Writer, deps.Verifier, deps.Preflight, deps.Config.OperatorNamespace, clock),
		targetLocks:    runcontrol.NewTargetLockManager(deps.Reader, deps.Writer, deps.Config.OperatorNamespace, clock),
		semaphore:      runcontrol.NewMutationSemaphore(deps.Reader, deps.Writer, deps.Config.OperatorNamespace, clock),
		quarantine:     runcontrol.NewTargetQuarantineManager(deps.Reader, deps.Writer),
		clock:          clock,
		newOperationID: newOperationID,
		events:         deps.Events,
		metrics:        deps.Metrics,
	}
}

func (r *Reconciler) Reconcile(ctx context.Context, key client.ObjectKey) (result reconcileResult, err error) {
	defer func() {
		if err != nil {
			if decision, blocked := permissionDecision(err); blocked {
				if writeErr := r.writePhaseCondition(ctx, key, decision.ConditionType, apicommon.ConditionFalse, decision.Reason, decision.Message); writeErr == nil {
					result = reconcileResult{RequeueAfter: decision.RequeueAfter}
					err = nil
				}
			}
		}
		r.metrics.observeReconcile(err)
	}()
	run := &validationv1alpha1.ValidationRun{}
	err = r.reader.Get(ctx, key, run)
	if apierrors.IsNotFound(err) {
		return reconcileResult{}, nil
	}
	if err != nil {
		return reconcileResult{}, fmt.Errorf("read validationrun: %w", wrapAPIError(err, runGetOperation(key)))
	}
	if run.Namespace != r.config.OperatorNamespace {
		return reconcileResult{}, nil
	}
	ctx = r.withEmergencyControlFact(ctx, run)
	migrated, migrationErr := r.migrateTerminalEvidence(ctx, key, run)
	if migrationErr != nil {
		return reconcileResult{}, migrationErr
	}
	if migrated {
		return reconcileResult{Requeue: true}, nil
	}
	if run.DeletionTimestamp != nil && !hasCleanupFinalizer(run) {
		return reconcileResult{}, nil
	}
	if run.DeletionTimestamp == nil && !hasCleanupFinalizer(run) {
		if err := r.ensureCleanupFinalizer(ctx, key); err != nil {
			return reconcileResult{}, err
		}
	}
	if run.DeletionTimestamp != nil {
		switch run.Status.Phase {
		case validationv1alpha1.PhaseCompleted:
			return r.completeDeletion(ctx, key, run)
		case validationv1alpha1.PhaseManualRecoveryRequired:
			return r.reconcileManualRecovery(ctx, key, run)
		}
	}
	if run.Status.Phase == "" {
		if err := r.writeDecision(ctx, key, TransitionFacts{}, nil); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{Requeue: true}, nil
	}
	if run.Status.Phase == validationv1alpha1.PhaseCompleted {
		return reconcileResult{}, nil
	}
	if !knownPhase(run.Status.Phase) {
		if err := r.writeDecision(ctx, key, TransitionFacts{}, nil); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{}, nil
	}

	deadlinePassed := false
	if run.DeletionTimestamp == nil {
		var deadlineErr error
		deadlinePassed, deadlineErr = runDeadlinePassed(run, r.clock())
		if deadlineErr != nil {
			return reconcileResult{}, r.writeValidationFailure(ctx, key, deadlineErr, ConditionTargetsVerified)
		}
	}
	cleanupAlreadyProven := false
	if run.Status.Phase == validationv1alpha1.PhaseCleanupVerified {
		cleanupAlreadyProven = cleanupProofDurable(&run.Status)
	}
	if (run.DeletionTimestamp != nil || run.Spec.Cancel || deadlinePassed) && run.Status.Phase != validationv1alpha1.PhaseCleaning && run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired && !cleanupAlreadyProven {
		if err := r.writeDecision(ctx, key, TransitionFacts{CleanupComplete: cleanupAlreadyProven}, nil); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{Requeue: true}, nil
	}

	switch run.Status.Phase {
	case validationv1alpha1.PhaseAccepted:
		return r.reconcileAccepted(ctx, key, run)
	case validationv1alpha1.PhaseAwaitingApproval:
		return r.reconcileAwaitingApproval(ctx, key, run)
	case validationv1alpha1.PhasePreparing:
		return r.reconcilePreparing(ctx, key, run)
	case validationv1alpha1.PhaseExecuting:
		return r.reconcileExecuting(ctx, key, run)
	case validationv1alpha1.PhaseObserving:
		return r.reconcileObserving(ctx, key, run)
	case validationv1alpha1.PhaseCleaning:
		return r.reconcileCleaning(ctx, key, run)
	case validationv1alpha1.PhaseCleanupVerified:
		return r.reconcileCleanupVerified(ctx, key, run)
	case validationv1alpha1.PhaseManualRecoveryRequired:
		return r.reconcileManualRecovery(ctx, key, run)
	default:
		return reconcileResult{}, nil
	}
}

func knownPhase(phase validationv1alpha1.RunPhase) bool {
	switch phase {
	case validationv1alpha1.PhaseAccepted,
		validationv1alpha1.PhaseAwaitingApproval,
		validationv1alpha1.PhasePreparing,
		validationv1alpha1.PhaseExecuting,
		validationv1alpha1.PhaseObserving,
		validationv1alpha1.PhaseCleaning,
		validationv1alpha1.PhaseCleanupVerified,
		validationv1alpha1.PhaseCompleted,
		validationv1alpha1.PhaseManualRecoveryRequired:
		return true
	default:
		return false
	}
}

func runDeadlinePassed(run *validationv1alpha1.ValidationRun, now time.Time) (bool, error) {
	deadline, err := time.Parse(time.RFC3339, string(run.Spec.Deadline))
	if err != nil {
		return false, invalidValidation("DeadlineMalformed", "The run deadline is not a valid RFC 3339 timestamp.")
	}
	return !now.Before(deadline), nil
}

// writeDecision is the single decision-application path: the machine evaluates inside the
// status update against facts derived from the fresh object, so a conflict retry never applies
// a decision computed from a stale phase or spec. Callers supply only the facts the object
// cannot carry itself — the evidence they durably established this reconcile. Phase, suspend,
// cancel and deadline facts always come from the fresh object.
func (r *Reconciler) writeDecision(ctx context.Context, key client.ObjectKey, established TransitionFacts, effects func(fresh *validationv1alpha1.ValidationRun, patch *RunStatusPatch)) error {
	var errorEffects func(fresh *validationv1alpha1.ValidationRun, patch *RunStatusPatch) error
	if effects != nil {
		errorEffects = func(fresh *validationv1alpha1.ValidationRun, patch *RunStatusPatch) error {
			effects(fresh, patch)
			return nil
		}
	}
	return r.writeDecisionE(ctx, key, established, errorEffects)
}

// writeDecisionE is writeDecision with an error-returning effects seam: an effect that finds
// the fresh object contradicting its durable evidence aborts the write instead of committing
// a decision assembled from facts that no longer hold.
func (r *Reconciler) writeDecisionE(ctx context.Context, key client.ObjectKey, established TransitionFacts, effects func(fresh *validationv1alpha1.ValidationRun, patch *RunStatusPatch) error) error {
	from := ""
	var transition Transition
	err := r.status.ApplyPatch(ctx, key, func(run *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		from = string(run.Status.Phase)
		facts := established
		facts.HasStatus = run.Status.Phase != ""
		facts.Phase = run.Status.Phase
		facts.Suspended = run.Spec.Suspend || emergencySuspendActive(ctx)
		facts.CancelRequested = run.Spec.Cancel
		facts.DeletionRequested = run.DeletionTimestamp != nil
		deadlinePassed, deadlineErr := runDeadlinePassed(run, r.clock())
		if deadlineErr != nil {
			deadlinePassed = true
		}
		facts.DeadlinePassed = deadlinePassed
		transition = EvaluateTransition(facts)
		patch := RunStatusPatch{Phase: transition.Phase, Outcome: transition.Outcome}
		if transition.Phase == validationv1alpha1.PhaseManualRecoveryRequired && run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
			reason := facts.CleanupFailureReason
			if reason == "" {
				reason = validationv1alpha1.CleanupFailureUnknownPhase
			}
			if run.Status.CleanupFailure == nil {
				patch.CleanupFailure = cleanupFailureFactFor(reason)
			}
			cleanupFailed := validationv1alpha1.OutcomeCleanupFailed
			patch.FixedCompletionOutcome = &cleanupFailed
			if run.Status.TerminalCause == "" {
				cause := validationv1alpha1.TerminalCauseExecutionFailure
				patch.TerminalCause = &cause
			}
		}
		if effects != nil {
			if err := effects(run, &patch); err != nil {
				return RunStatusPatch{}, err
			}
		}
		return patch, nil
	})
	if err != nil {
		return err
	}
	r.metrics.observeTransition(from, string(transition.Phase))
	if r.events != nil && from != string(transition.Phase) {
		r.events.Eventf(runEventReference(key), nil, "Normal", "ValidationRunPhase", "Transition", "ValidationRun phase transitioned from %s to %s.", printablePhase(from), printablePhase(string(transition.Phase)))
	}
	return nil
}

func printablePhase(phase string) string {
	if phase == "" {
		return "uninitialized"
	}
	return phase
}

func runEventReference(key client.ObjectKey) *validationv1alpha1.ValidationRun {
	return &validationv1alpha1.ValidationRun{
		TypeMeta:   metav1.TypeMeta{APIVersion: validationv1alpha1.GroupVersion.String(), Kind: "ValidationRun"},
		ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
	}
}

func (r *Reconciler) writeValidationFailure(ctx context.Context, key client.ObjectKey, failure error, conditionType string) error {
	validation := &validationFailure{}
	if !errors.As(failure, &validation) {
		return failure
	}
	now := r.clock()
	err := r.writeDecision(ctx, key, TransitionFacts{TerminalFailure: true}, func(run *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, run.Generation, conditionType, apicommon.ConditionFalse, validation.Reason, validation.Message, now)
		cause, known := validationReasonCause(validation.Reason)
		if !known {
			cause = validationv1alpha1.TerminalCauseValidationFailure
		}
		patch.TerminalCause = &cause
	})
	if err == nil && r.events != nil {
		r.events.Eventf(runEventReference(key), nil, "Warning", validation.Reason, "Validate", validation.Message)
	}
	return err
}

func (r *Reconciler) writePhaseCondition(ctx context.Context, key client.ObjectKey, condType string, status apicommon.ConditionStatus, reason, message string) error {
	now := r.clock()
	return r.status.ApplyPatch(ctx, key, func(run *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		patch := RunStatusPatch{}
		appendPatchCondition(&patch, run.Generation, condType, status, reason, message, now)
		return patch, nil
	})
}

func permissionDecision(err error) (permdeny.Decision, bool) {
	if errors.Is(err, ErrPreflightDenied) {
		message := "Permission denied: an exact access preflight is outside the approved permission matrix."
		var denial *PreflightDenial
		if errors.As(err, &denial) {
			message = preflightDenialMessage(denial.Requirement)
		}
		return permdeny.Decision{
			Blocked:       true,
			ConditionType: permdeny.ConditionType,
			Reason:        permdeny.Reason,
			Message:       message,
			RequeueAfter:  permdeny.DefaultRequeueAfter,
		}, true
	}
	operation, ok := runexec.PermissionOperationOf(err)
	if !ok {
		return permdeny.Decision{}, false
	}
	decision := permdeny.Classify(err, operation)
	return decision, decision.Blocked
}

// executorPermissionDecision applies the strict permission contract at one executor recovery
// boundary: the explicit taxonomy class is authoritative, a valid ErrorPermission carries typed
// operation evidence and uses the shared permdeny classifier's single blocked policy, and a
// permission class without evidence is a non-retryable executor contract violation. When the
// shared classifier does not confirm a genuine apiserver authorization denial the error is no
// blocked case and degrades to the normal class handling, never to a hot retry.
func executorPermissionDecision(err error) (decision permdeny.Decision, blocked, contractViolation bool) {
	if runexec.ClassOf(err) != runexec.ErrorPermission {
		return permdeny.Decision{}, false, false
	}
	operation, hasEvidence := runexec.PermissionOperationOf(err)
	if !hasEvidence {
		return permdeny.Decision{}, false, true
	}
	decision = permdeny.Classify(err, operation)
	if !decision.Blocked {
		return permdeny.Decision{}, false, false
	}
	return decision, true, false
}

func targetNamespaceNames(target validationv1alpha1.RunTarget) []string {
	names := make([]string, 0, len(target.Namespaces))
	for _, namespace := range target.Namespaces {
		names = append(names, namespace.Name)
	}
	return names
}

func (r *Reconciler) loadRecipe(ctx context.Context, run *validationv1alpha1.ValidationRun) (*validationv1alpha1.ValidationRecipe, error) {
	recipe := &validationv1alpha1.ValidationRecipe{}
	err := r.reader.Get(ctx, client.ObjectKey{Name: run.Spec.RecipeRef}, recipe)
	if apierrors.IsNotFound(err) {
		return nil, invalidValidation("RecipeUnavailable", "The pinned recipe object is absent.")
	}
	if err != nil {
		return nil, fmt.Errorf("read validationrecipe: %w", wrapAPIError(err, recipeGetOperation(run.Spec.RecipeRef)))
	}
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		return nil, err
	}
	if digest != run.Spec.RecipeDigest {
		return nil, invalidValidation("RecipeDigestMismatch", "The resolved recipe does not match the pinned digest.")
	}
	return recipe, nil
}

func (r *Reconciler) loadRunContext(ctx context.Context, run *validationv1alpha1.ValidationRun) (*validationv1alpha1.ValidationRecipe, EnvironmentFacts, error) {
	recipe, err := r.loadRecipe(ctx, run)
	if err != nil {
		return nil, EnvironmentFacts{}, err
	}
	env, err := r.environment.Resolve(ctx, targetNamespaceNames(run.Spec.Target))
	if err != nil {
		return nil, EnvironmentFacts{}, err
	}
	return recipe, env, nil
}

func recipeGetOperation(name string) permdeny.Operation {
	return permdeny.Operation{Verb: "get", Group: validationv1alpha1.Group, Resource: "validationrecipes", Name: name}
}

func runGetOperation(key client.ObjectKey) permdeny.Operation {
	return permdeny.Operation{Verb: "get", Group: validationv1alpha1.Group, Resource: "validationruns", Namespace: key.Namespace, Name: key.Name}
}

func runStatusOperation(key client.ObjectKey) permdeny.Operation {
	return permdeny.Operation{Verb: "patch", Group: validationv1alpha1.Group, Resource: "validationruns/status", Namespace: key.Namespace, Name: key.Name}
}

// terminalFailure reads the machine-owned terminal cause. Condition text is never evidence.
func terminalFailure(status validationv1alpha1.ValidationRunStatus) bool {
	return status.TerminalCause != ""
}

func completionFacts(run *validationv1alpha1.ValidationRun, deadlinePassed bool) TransitionFacts {
	return TransitionFacts{
		HasStatus:              true,
		Phase:                  run.Status.Phase,
		PostCleanupVerified:    true,
		CancelRequested:        run.Spec.Cancel,
		DeadlinePassed:         deadlinePassed,
		ApprovalExpiryObserved: approvalWaitExpired(run.Status),
		TerminalFailure:        terminalFailure(run.Status) || evidenceOutcomeFailureWeight(run.Status),
	}
}

// approvalWaitExpired is the ApprovalVerified False evidence with no terminal cause: approval
// denial writes approval-denial, so empty cause isolates the operational wait expiry.
func approvalWaitExpired(status validationv1alpha1.ValidationRunStatus) bool {
	condition, ok := getCondition(&status, ConditionApprovalVerified)
	return ok && condition.Status == apicommon.ConditionFalse && status.TerminalCause == ""
}
