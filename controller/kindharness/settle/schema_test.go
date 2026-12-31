package settle

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestSchemaV2SummaryAndBundle(t *testing.T) {
	e := bundle("1.30", time.Second)
	e.Platform = Platform{OS: "linux", Arch: "amd64", CPUs: 8, LoadAverage: "1 2 3", DockerVersion: "29", RuntimeClass: "linux", NodeImage: "node", KindVersion: "kind"}
	summary := Summarize(e, "raw-sha", "manifest-sha", "fileset-1.30")
	if summary.RawManifestSHA256 == "" || summary.RawFileSetSHA256 != "fileset-1.30" {
		t.Fatalf("raw manifest fields = %+v", summary)
	}
	if summary.InvalidTrials != 0 || summary.CensoredTrials != 0 || !reflect.DeepEqual(summary.InactiveReads, e.InactiveReads) {
		t.Fatalf("aggregate/projection fields = %+v", summary)
	}
	encoded, err := json.Marshal(summary.Platform)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	if err := json.Unmarshal(encoded, &keys); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"hostOS", "hostArch", "dockerServerVersion", "rootless", "runtimeClass", "nodeImage", "kindVersion"}
	if len(keys) != len(wantKeys) {
		t.Fatalf("reduced platform keys = %v", keys)
	}
	for _, key := range wantKeys {
		if _, ok := keys[key]; !ok {
			t.Errorf("reduced platform missing %s in %v", key, keys)
		}
	}

	provenance := PreviousEvidence{Transition: TransitionRebaselineZero}
	tracked := NewBundle(120*time.Second, 0, provenance, map[string]MinorSummary{"1.30": summary, "1.35": summary})
	if tracked.SchemaVersion != BundleSchemaVersion || tracked.Selected != "120s" || tracked.Previous != "0s" {
		t.Fatalf("bundle identity = %+v", tracked)
	}
	if tracked.PreviousEvidence.Transition != TransitionRebaselineZero || tracked.PreviousEvidence.EvidenceReference != "" || tracked.PreviousEvidence.EvidenceSHA256 != "" {
		t.Fatalf("zero provenance = %+v", tracked.PreviousEvidence)
	}
	pins := e.Digests.Tree().Pins()
	if len(pins) != 7 || pins["settleMeasurementOracleDigest"] != e.Digests.SettleMeasurementOracle {
		t.Fatalf("pin digests = %v", pins)
	}
}
