package sandbox

import "testing"

func TestProfileRejectsFreeEntrypoint(t *testing.T) {
	cases := []Profile{
		{Class: ExecutorFixedProbe, Entrypoint: "/bin/sh", TimeoutSeconds: 30},
		{Class: ExecutorFixedProbe, Entrypoint: "sh -c id", TimeoutSeconds: 30},
		{Class: ExecutorTypedAPI, Entrypoint: "/bin/sh", TimeoutSeconds: 30},
	}
	for _, profile := range cases {
		if err := profile.Validate(); err == nil {
			t.Fatalf("profile %+v: want error, got nil", profile)
		}
	}
}

func TestProfileRejectsUnknownExecutorClass(t *testing.T) {
	for _, class := range []ExecutorClass{"restricted-argv", ""} {
		profile := Profile{Class: class, TimeoutSeconds: 30}
		if err := profile.Validate(); err == nil {
			t.Fatalf("class %q: want error, got nil", class)
		}
	}
}
