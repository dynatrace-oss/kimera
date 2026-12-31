package harnesskit

func filledState() *State {
	return &State{
		ClusterName: "c", KubernetesVersion: "v", KindVersion: "k", NodeImage: "n",
		UIDs: map[string]string{"a": "b"}, Images: map[string]Image{"p": {Ref: "r"}}, Phases: map[string]string{"x": "y"},
		InstallInventory: []byte(`{}`), AdmissionInventory: []byte(`[]`), AdmissionInventoryDigest: "d", ControllerWriteInventoryDigest: "d",
		OperatorDeploymentCredentialProjection: []byte(`{}`), ClientGoModuleResolution: []byte(`{}`), ClientGoWriteSurfaceDigest: "d",
		ControllerRuntimeModuleResolution: []byte(`{}`), ControllerRuntimeModuleContentDigest: "d",
		APIServerModuleResolution: []byte(`{}`), APIServerModuleContentDigest: "d", AdmissionLiveInventoryDigest: "d",
		Discovery: []byte(`{}`), OperatorImage: "i", ControllerTokenMetadata: &TokenMetadata{}, ActivationTokenMetadata: []ActivationToken{{}},
		HarnessPods: []HarnessPod{{}}, AuditEvidenceWindowStart: "t", AuditHealth: []byte(`{}`),
	}
}
