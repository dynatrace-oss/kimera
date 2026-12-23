package apicommon

// Timestamp is an RFC 3339 timestamp wire-identical to metav1.Time but structurally bounded.
// The bound is the mechanism for amendment A2.4: controller-gen rejects MaxLength markers on
// metav1.Time ("must apply maxlength to a textual value"), and CEL cannot measure the wire
// length of a date-time because format conversion types it as timestamp — so the bound lives
// on an owned string type instead. The format marker keeps CEL comparison semantics; the
// pattern pins the RFC 3339 shape. 32 characters covers nanosecond precision with a zone.
// +kubebuilder:validation:MaxLength=32
// +kubebuilder:validation:Format=date-time
// +kubebuilder:validation:Pattern=`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$`
type Timestamp string

// ConditionStatus is the condition truth vocabulary, identical to metav1.ConditionStatus.
type ConditionStatus string

// Condition states.
const (
	ConditionTrue    ConditionStatus = "True"
	ConditionFalse   ConditionStatus = "False"
	ConditionUnknown ConditionStatus = "Unknown"
)

// Condition is the bounded replacement for metav1.Condition. Member bounds are structural and
// reproduce the hand-authored evidence strictness exactly: type and reason at most 128
// characters, message at most 2048, reason alphanumeric, lastTransitionTime bounded. Wire
// serialization is identical to metav1.Condition. The apimeta helper library operates on
// metav1.Condition and does not apply here; reconcilers manage entries directly.
type Condition struct {
	// type is the qualified condition name in the upstream metav1 shape, tightened to 128.
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])$`
	Type string `json:"type"`
	// +kubebuilder:validation:Enum=True;False;Unknown
	Status ConditionStatus `json:"status"`
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// lastTransitionTime is the bounded RFC 3339 transition timestamp.
	LastTransitionTime Timestamp `json:"lastTransitionTime"`
	// reason is the machine-readable alphanumeric CamelCase reason.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z][A-Za-z0-9]*$`
	Reason string `json:"reason"`
	// +kubebuilder:validation:MaxLength=2048
	Message string `json:"message"`
}

// Parameter is one flat name/value pair: the bounded replacement for the open parameters map
// (amendment A2.4). The TICKET operation registry owns typed decoding of value, fail-closed.
type Parameter struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Za-z][A-Za-z0-9_.-]*$`
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=1024
	Value string `json:"value"`
}
