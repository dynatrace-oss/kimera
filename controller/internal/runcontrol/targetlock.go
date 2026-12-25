// Package runcontrol owns the guard-infrastructure objects that serialize mutation authority.
package runcontrol

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const (
	WorkloadLockPrefix  = "kimera-tl-w-"
	NamespaceLockPrefix = "kimera-tl-ns-"
	RunIDLabel          = "kimera.dev/run-id"
	LockTargetLabel     = "kimera.dev/lock-target"

	lockFormWorkload  = "w"
	lockFormNamespace = "ns"

	targetLockAcquireAttempts = 8
)

var holderUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// TargetLock is one deterministic Lease identity required by a run target.
type TargetLock struct {
	Namespace    string
	Name         string
	Form         string
	TargetUID    string
	NamespaceUID string
}

// LockWaitReason classifies a non-error acquisition wait with static machine-owned text.
type LockWaitReason string

const (
	LockWaitNone      LockWaitReason = ""
	LockWaitContended LockWaitReason = "LockContended"
	LockWaitForeign   LockWaitReason = "LockIntegrityForeign"
	LockWaitUndecided LockWaitReason = "LockStateUndecided"
)

// LockAcquisition is the result of one all-or-nothing acquisition pass.
type LockAcquisition struct {
	Held   bool
	Reason LockWaitReason
}

// TargetLockSet computes the complete canonical lock set in sorted order.
func TargetLockSet(target validationv1alpha1.RunTarget, namespaces []operatorconfig.NamespaceIdentity) ([]TargetLock, error) {
	byName := map[string]operatorconfig.NamespaceIdentity{}
	for _, namespace := range namespaces {
		byName[namespace.Name] = namespace
	}
	locks := []TargetLock{}
	for _, namespaceTarget := range target.Namespaces {
		identity, ok := byName[namespaceTarget.Name]
		if !ok {
			return nil, fmt.Errorf("compute target lock set: namespace %q lacks managed identity", namespaceTarget.Name)
		}
		if len(namespaceTarget.Workloads) == 0 {
			locks = append(locks, TargetLock{
				Namespace: namespaceTarget.Name, Name: NamespaceLockPrefix + identity.UID,
				Form: lockFormNamespace, TargetUID: identity.UID, NamespaceUID: identity.UID,
			})
			continue
		}
		for _, workload := range namespaceTarget.Workloads {
			locks = append(locks, TargetLock{
				Namespace: namespaceTarget.Name, Name: WorkloadLockPrefix + workload.UID,
				Form: lockFormWorkload, TargetUID: workload.UID, NamespaceUID: identity.UID,
			})
		}
	}
	slices.SortFunc(locks, func(a, b TargetLock) int {
		if a.Namespace != b.Namespace {
			return strings.Compare(a.Namespace, b.Namespace)
		}
		if a.Form != b.Form {
			return strings.Compare(a.Form, b.Form)
		}
		return strings.Compare(a.TargetUID, b.TargetUID)
	})
	return locks, nil
}

// TargetLockBackoff spreads competing acquisition retries without depending on wall-clock lease expiry.
func TargetLockBackoff(runUID string) time.Duration {
	sum := sha256.Sum256([]byte(runUID))
	offset := binary.BigEndian.Uint16(sum[:2]) % 400
	return 100*time.Millisecond + time.Duration(offset)*time.Millisecond
}

// TargetLockManager performs linearizable all-or-nothing target-lock acquisition.
type TargetLockManager struct {
	reader            client.Reader
	writer            client.Client
	operatorNamespace string
	clock             func() time.Time
}

func NewTargetLockManager(reader client.Reader, writer client.Client, operatorNamespace string, clock func() time.Time) *TargetLockManager {
	if clock == nil {
		clock = time.Now
	}
	return &TargetLockManager{reader: reader, writer: writer, operatorNamespace: operatorNamespace, clock: clock}
}

type lockAttempt struct {
	held     bool
	acquired bool
	reason   LockWaitReason
}

// Acquire takes the complete set or releases every object owned by this pass before returning a wait.
func (m *TargetLockManager) Acquire(ctx context.Context, set []TargetLock, runUID string) (LockAcquisition, error) {
	acquired := []TargetLock{}
	for _, lock := range set {
		attempt, err := m.acquireOne(ctx, lock, runUID)
		if attempt.acquired {
			acquired = append(acquired, lock)
		}
		if err != nil {
			releaseErr := m.releaseOwned(ctx, acquired, runUID)
			return LockAcquisition{}, errors.Join(err, releaseErr)
		}
		if !attempt.held {
			if releaseErr := m.releaseOwned(ctx, acquired, runUID); releaseErr != nil {
				return LockAcquisition{}, fmt.Errorf("release target locks after contention: %w", releaseErr)
			}
			return LockAcquisition{Held: false, Reason: attempt.reason}, nil
		}
	}
	return LockAcquisition{Held: true}, nil
}

func (m *TargetLockManager) acquireOne(ctx context.Context, lock TargetLock, runUID string) (lockAttempt, error) {
	for range targetLockAcquireAttempts {
		created := m.buildLease(lock, runUID)
		err := m.writer.Create(ctx, created)
		if err == nil {
			return m.finishCreatedOrAdopted(ctx, lock, runUID)
		}
		if !apierrors.IsAlreadyExists(err) {
			return lockAttempt{}, fmt.Errorf("create target lock %s/%s: %w", lock.Namespace, lock.Name, kubeerr.Wrap(err, leaseOperation("create", lock.Namespace, lock.Name)))
		}

		existing := &coordinationv1.Lease{}
		err = m.reader.Get(ctx, client.ObjectKey{Namespace: lock.Namespace, Name: lock.Name}, existing)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return lockAttempt{}, fmt.Errorf("read target lock %s/%s: %w", lock.Namespace, lock.Name, kubeerr.Wrap(err, leaseOperation("get", lock.Namespace, lock.Name)))
		}
		state, err := m.evaluateHolder(ctx, existing, runUID)
		if err != nil {
			return lockAttempt{}, err
		}
		switch state {
		case holderOwn:
			return m.finishCreatedOrAdopted(ctx, lock, runUID)
		case holderLive:
			return lockAttempt{reason: LockWaitContended}, nil
		case holderMalformed:
			return lockAttempt{reason: LockWaitForeign}, nil
		case holderStale:
			if err := m.deleteLease(ctx, existing); err != nil {
				if apierrors.IsConflict(err) {
					continue
				}
				return lockAttempt{}, err
			}
		}
	}
	return lockAttempt{}, fmt.Errorf("acquire target lock %s/%s: conflict retry budget exhausted", lock.Namespace, lock.Name)
}

func (m *TargetLockManager) finishCreatedOrAdopted(ctx context.Context, lock TargetLock, runUID string) (lockAttempt, error) {
	reason, err := m.crossScopeConflict(ctx, lock, runUID)
	if err != nil {
		return lockAttempt{acquired: true}, err
	}
	if reason != LockWaitNone {
		return lockAttempt{acquired: true, reason: reason}, nil
	}
	return lockAttempt{held: true, acquired: true}, nil
}

func (m *TargetLockManager) buildLease(lock TargetLock, runUID string) *coordinationv1.Lease {
	holder := runUID
	acquired := metav1.NewMicroTime(m.clock())
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: lock.Namespace,
			Name:      lock.Name,
			Labels: map[string]string{
				RunIDLabel:      runUID,
				LockTargetLabel: lock.Form,
			},
		},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, AcquireTime: &acquired},
	}
}

type holderState int

const (
	holderOwn holderState = iota
	holderLive
	holderStale
	holderMalformed
)

func (m *TargetLockManager) evaluateHolder(ctx context.Context, lease *coordinationv1.Lease, runUID string) (holderState, error) {
	holder := ""
	if lease.Spec.HolderIdentity != nil {
		holder = *lease.Spec.HolderIdentity
	}
	if holder == runUID {
		return holderOwn, nil
	}
	if !holderUUIDPattern.MatchString(holder) {
		return holderMalformed, nil
	}
	runs := &validationv1alpha1.ValidationRunList{}
	if err := m.reader.List(ctx, runs, client.InNamespace(m.operatorNamespace)); err != nil {
		return holderMalformed, fmt.Errorf("list validationruns for lock holder evaluation: %w", kubeerr.Wrap(err, permdeny.Operation{Verb: "list", Group: validationv1alpha1.Group, Resource: "validationruns", Namespace: m.operatorNamespace}))
	}
	for _, run := range runs.Items {
		if string(run.UID) != holder {
			continue
		}
		if run.Status.Phase == validationv1alpha1.PhaseCompleted {
			return holderStale, nil
		}
		if run.DeletionTimestamp != nil && run.Status.Phase == validationv1alpha1.PhaseCleanupVerified {
			return holderStale, nil
		}
		return holderLive, nil
	}
	return holderStale, nil
}

func (m *TargetLockManager) crossScopeConflict(ctx context.Context, lock TargetLock, runUID string) (LockWaitReason, error) {
	if lock.Form == lockFormWorkload {
		key := client.ObjectKey{Namespace: lock.Namespace, Name: NamespaceLockPrefix + lock.NamespaceUID}
		namespaceLock := &coordinationv1.Lease{}
		err := m.reader.Get(ctx, key, namespaceLock)
		if apierrors.IsNotFound(err) {
			return LockWaitNone, nil
		}
		if err != nil {
			return LockWaitUndecided, fmt.Errorf("read namespace lock for cross-scope verification: %w", kubeerr.Wrap(err, leaseOperation("get", key.Namespace, key.Name)))
		}
		return m.conflictState(ctx, namespaceLock, runUID)
	}

	if lock.Form != lockFormNamespace {
		return LockWaitNone, nil
	}
	leases := &coordinationv1.LeaseList{}
	if err := m.reader.List(ctx, leases, client.InNamespace(lock.Namespace)); err != nil {
		return LockWaitUndecided, fmt.Errorf("list workload locks for cross-scope verification: %w", kubeerr.Wrap(err, leaseOperation("list", lock.Namespace, "")))
	}
	for i := range leases.Items {
		lease := &leases.Items[i]
		if !strings.HasPrefix(lease.Name, WorkloadLockPrefix) {
			continue
		}
		reason, err := m.conflictState(ctx, lease, runUID)
		if err != nil || reason != LockWaitNone {
			return reason, err
		}
	}
	return LockWaitNone, nil
}

func (m *TargetLockManager) conflictState(ctx context.Context, lease *coordinationv1.Lease, runUID string) (LockWaitReason, error) {
	state, err := m.evaluateHolder(ctx, lease, runUID)
	if err != nil {
		return LockWaitUndecided, err
	}
	switch state {
	case holderLive:
		return LockWaitContended, nil
	case holderMalformed:
		return LockWaitForeign, nil
	default:
		return LockWaitNone, nil
	}
}

// Release removes exactly the desired locks still held by runUID, newest-first and idempotently.
func (m *TargetLockManager) Release(ctx context.Context, set []TargetLock, runUID string) error {
	for index := len(set) - 1; index >= 0; index-- {
		lock := set[index]
		key := client.ObjectKey{Namespace: lock.Namespace, Name: lock.Name}
		lease := &coordinationv1.Lease{}
		err := m.reader.Get(ctx, key, lease)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read target lock during release: %w", kubeerr.Wrap(err, leaseOperation("get", key.Namespace, key.Name)))
		}
		if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != runUID {
			continue
		}
		if err := m.deleteLease(ctx, lease); err != nil {
			return fmt.Errorf("delete target lock during release: %w", err)
		}
	}
	return nil
}

func (m *TargetLockManager) releaseOwned(ctx context.Context, locks []TargetLock, runUID string) error {
	if len(locks) == 0 {
		return nil
	}
	return m.Release(ctx, locks, runUID)
}

func (m *TargetLockManager) deleteLease(ctx context.Context, lease *coordinationv1.Lease) error {
	uid := lease.UID
	resourceVersion := lease.ResourceVersion
	err := m.writer.Delete(ctx, lease, client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("delete lock lease %s/%s: %w", lease.Namespace, lease.Name, kubeerr.Wrap(err, leaseOperation("delete", lease.Namespace, lease.Name)))
	}
	return nil
}

func leaseOperation(verb, namespace, name string) permdeny.Operation {
	return permdeny.Operation{Verb: verb, Group: "coordination.k8s.io", Resource: "leases", Namespace: namespace, Name: name}
}
