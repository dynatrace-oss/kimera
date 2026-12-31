package runcontrol

import (
	"context"
	"fmt"
	"sort"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const (
	WorkloadQuarantinePrefix       = "tq-w-"
	NamespaceQuarantinePrefix      = "tq-ns-"
	QuarantineTargetLabel          = "kimera.dev/quarantine-target"
	QuarantineNamespaceUIDLabel    = "kimera.dev/quarantine-namespace-uid"
	quarantineWorkloadLabelValue   = "w"
	quarantineNamespaceLabelValue  = "ns"
	QuarantineDefaultEvidenceClass = validationv1alpha1.QuarantineFailureVerificationIncomplete
)

// TargetQuarantineManager owns deterministic quarantine evidence objects.
type TargetQuarantineManager struct {
	reader client.Reader
	writer client.Client
}

func NewTargetQuarantineManager(reader client.Reader, writer client.Client) *TargetQuarantineManager {
	return &TargetQuarantineManager{reader: reader, writer: writer}
}

func quarantineOperation(verb, name string) permdeny.Operation {
	return permdeny.Operation{Verb: verb, Group: validationv1alpha1.Group, Resource: "targetquarantines", Name: name}
}

func namespaceIdentityFor(managed []operatorconfig.NamespaceIdentity, name string) (operatorconfig.NamespaceIdentity, error) {
	for _, identity := range managed {
		if identity.Name == name {
			return identity, nil
		}
	}
	return operatorconfig.NamespaceIdentity{}, fmt.Errorf("managed namespace identity %q missing", name)
}

// QuarantineObjects builds the complete deterministic evidence set for a run target.
func QuarantineObjects(run *validationv1alpha1.ValidationRun, managed []operatorconfig.NamespaceIdentity, failureClass validationv1alpha1.QuarantineFailureClass, reason string) ([]*validationv1alpha1.TargetQuarantine, error) {
	objects := []*validationv1alpha1.TargetQuarantine{}
	runRef := validationv1alpha1.QuarantineRunRef{Name: run.Name, UID: string(run.UID)}
	for _, namespace := range run.Spec.Target.Namespaces {
		identity, err := namespaceIdentityFor(managed, namespace.Name)
		if err != nil {
			return nil, err
		}
		if len(namespace.Workloads) == 0 {
			objects = append(objects, &validationv1alpha1.TargetQuarantine{
				ObjectMeta: metav1.ObjectMeta{Name: NamespaceQuarantinePrefix + identity.UID, Labels: map[string]string{
					QuarantineTargetLabel: quarantineNamespaceLabelValue, QuarantineNamespaceUIDLabel: identity.UID,
				}},
				Spec: validationv1alpha1.TargetQuarantineSpec{
					Target:       validationv1alpha1.QuarantineTarget{Namespace: &validationv1alpha1.QuarantineNamespaceTarget{Name: namespace.Name, UID: identity.UID}},
					RunRef:       runRef,
					FailureClass: failureClass,
					Reason:       reason,
				},
			})
			continue
		}
		for _, workload := range namespace.Workloads {
			objects = append(objects, &validationv1alpha1.TargetQuarantine{
				ObjectMeta: metav1.ObjectMeta{Name: WorkloadQuarantinePrefix + workload.UID, Labels: map[string]string{
					QuarantineTargetLabel: quarantineWorkloadLabelValue, QuarantineNamespaceUIDLabel: identity.UID,
				}},
				Spec: validationv1alpha1.TargetQuarantineSpec{
					Target: validationv1alpha1.QuarantineTarget{Workload: &validationv1alpha1.QuarantineWorkloadTarget{
						Kind: workload.Kind, Name: workload.Name, UID: workload.UID, Namespace: namespace.Name, NamespaceUID: identity.UID,
					}},
					RunRef:       runRef,
					FailureClass: failureClass,
					Reason:       reason,
				},
			})
		}
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].Name < objects[j].Name })
	return objects, nil
}

// Ensure creates or verifies every object and direct-reads it before reporting success.
func (m *TargetQuarantineManager) Ensure(ctx context.Context, objects []*validationv1alpha1.TargetQuarantine) error {
	for _, desired := range objects {
		if err := m.writer.Create(ctx, desired); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create target quarantine %s: %w", desired.Name, kubeerr.Wrap(err, quarantineOperation("create", desired.Name)))
		}
		stored := &validationv1alpha1.TargetQuarantine{}
		if err := m.reader.Get(ctx, client.ObjectKey{Name: desired.Name}, stored); err != nil {
			return fmt.Errorf("read back target quarantine %s: %w", desired.Name, kubeerr.Wrap(err, quarantineOperation("get", desired.Name)))
		}
		if err := m.ensureObservedGeneration(ctx, stored); err != nil {
			return err
		}
	}
	return nil
}

func (m *TargetQuarantineManager) ensureObservedGeneration(ctx context.Context, object *validationv1alpha1.TargetQuarantine) error {
	if object.Status.ObservedGeneration == object.Generation {
		return nil
	}
	updated := object.DeepCopy()
	updated.Status.ObservedGeneration = updated.Generation
	if err := m.writer.Status().Update(ctx, updated); err != nil {
		operation := quarantineOperation("update", object.Name)
		operation.Resource = "targetquarantines/status"
		return fmt.Errorf("write target quarantine status %s: %w", object.Name, kubeerr.Wrap(err, operation))
	}
	stored := &validationv1alpha1.TargetQuarantine{}
	if err := m.reader.Get(ctx, client.ObjectKey{Name: object.Name}, stored); err != nil {
		return fmt.Errorf("read back target quarantine status %s: %w", object.Name, kubeerr.Wrap(err, quarantineOperation("get", object.Name)))
	}
	if stored.Status.ObservedGeneration != stored.Generation {
		return fmt.Errorf("verify target quarantine status %s: observedGeneration %d, generation %d", object.Name, stored.Status.ObservedGeneration, stored.Generation)
	}
	return nil
}

func (m *TargetQuarantineManager) object(ctx context.Context, name string) (*validationv1alpha1.TargetQuarantine, bool, error) {
	object := &validationv1alpha1.TargetQuarantine{}
	err := m.reader.Get(ctx, client.ObjectKey{Name: name}, object)
	if err == nil {
		return object, true, nil
	}
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("read target quarantine %s: %w", name, kubeerr.Wrap(err, quarantineOperation("get", name)))
}

func quarantineBlocks(object *validationv1alpha1.TargetQuarantine, exemptRunUID string) bool {
	return exemptRunUID == "" || object.Spec.RunRef.UID != exemptRunUID
}

// Blocks evaluates exact target overlap fail-closed. Labels are indexes, never evidence.
func (m *TargetQuarantineManager) Blocks(ctx context.Context, target validationv1alpha1.RunTarget, managed []operatorconfig.NamespaceIdentity) (bool, error) {
	return m.BlocksExceptRun(ctx, target, managed, "")
}

// BlocksExceptRun evaluates overlap while exempting only quarantine whose exact owner UID matches.
func (m *TargetQuarantineManager) BlocksExceptRun(ctx context.Context, target validationv1alpha1.RunTarget, managed []operatorconfig.NamespaceIdentity, exemptRunUID string) (bool, error) {
	var all *validationv1alpha1.TargetQuarantineList
	for _, namespace := range target.Namespaces {
		identity, err := namespaceIdentityFor(managed, namespace.Name)
		if err != nil {
			return false, err
		}
		object, found, err := m.object(ctx, NamespaceQuarantinePrefix+identity.UID)
		if err != nil {
			return false, err
		}
		if found && quarantineBlocks(object, exemptRunUID) {
			return true, nil
		}
		for _, workload := range namespace.Workloads {
			object, found, err := m.object(ctx, WorkloadQuarantinePrefix+workload.UID)
			if err != nil {
				return false, err
			}
			if found && quarantineBlocks(object, exemptRunUID) {
				return true, nil
			}
		}
		if len(namespace.Workloads) != 0 {
			continue
		}
		if all == nil {
			all = &validationv1alpha1.TargetQuarantineList{}
			if err := m.reader.List(ctx, all); err != nil {
				return false, fmt.Errorf("list target quarantines: %w", kubeerr.Wrap(err, quarantineOperation("list", "")))
			}
		}
		for index := range all.Items {
			object := &all.Items[index]
			if object.Spec.Target.Workload != nil && object.Spec.Target.Workload.NamespaceUID == identity.UID && quarantineBlocks(object, exemptRunUID) {
				return true, nil
			}
		}
	}
	return false, nil
}

// LiftOwned deletes only same-UID run evidence for the run's declared target set.
func (m *TargetQuarantineManager) LiftOwned(ctx context.Context, run *validationv1alpha1.ValidationRun, managed []operatorconfig.NamespaceIdentity) error {
	objects, err := QuarantineObjects(run, managed, QuarantineDefaultEvidenceClass, "lift shape")
	if err != nil {
		return err
	}
	for _, desired := range objects {
		stored := &validationv1alpha1.TargetQuarantine{}
		err := m.reader.Get(ctx, client.ObjectKey{Name: desired.Name}, stored)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read target quarantine %s before lift: %w", desired.Name, kubeerr.Wrap(err, quarantineOperation("get", desired.Name)))
		}
		if stored.Spec.RunRef.UID != string(run.UID) {
			continue
		}
		uid := stored.UID
		resourceVersion := stored.ResourceVersion
		if err := m.writer.Delete(ctx, stored, &client.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &resourceVersion}}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete owned target quarantine %s: %w", stored.Name, kubeerr.Wrap(err, quarantineOperation("delete", stored.Name)))
		}
	}
	return nil
}
