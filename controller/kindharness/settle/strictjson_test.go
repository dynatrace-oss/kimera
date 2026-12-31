package settle

import "testing"

func TestDecodeStrictJSON(t *testing.T) {
	type nested struct {
		Value int `json:"value"`
	}
	type document struct {
		Name   string `json:"name"`
		Nested nested `json:"nested"`
	}
	var decoded document
	if err := DecodeStrictJSON([]byte(`{"name":"x","nested":{"value":1}}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Name != "x" || decoded.Nested.Value != 1 {
		t.Fatalf("decoded %+v", decoded)
	}
	for name, raw := range map[string]string{
		"duplicate":      `{"name":"x","name":"y","nested":{"value":1}}`,
		"nested unknown": `{"name":"x","nested":{"value":1,"extra":2}}`,
		"missing":        `{"name":"x"}`,
		"trailing":       `{"name":"x","nested":{"value":1}} {}`,
		"null object":    `{"name":"x","nested":null}`,
	} {
		var out document
		if err := DecodeStrictJSON([]byte(raw), &out); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
