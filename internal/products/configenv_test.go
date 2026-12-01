package products

import (
	"encoding/json"
	"reflect"
	"testing"
)

// config_env takes one variable name (the original form) or a list.
func TestConfigEnvAcceptsStringOrList(t *testing.T) {
	for in, want := range map[string]EnvVars{
		`{"config_env":"CLAUDE_CONFIG_DIR"}`:         {"CLAUDE_CONFIG_DIR"},
		`{"config_env":["CODEX_HOME","OTHER_HOME"]}`: {"CODEX_HOME", "OTHER_HOME"},
		`{"config_env":""}`:                          nil,
		`{}`:                                         nil,
	} {
		var p Product
		if err := json.Unmarshal([]byte(in), &p); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if !reflect.DeepEqual(p.ConfigEnv, want) {
			t.Errorf("%s: got %#v, want %#v", in, p.ConfigEnv, want)
		}
	}
	var p Product
	if err := json.Unmarshal([]byte(`{"config_env":42}`), &p); err == nil {
		t.Error("a number was accepted as config_env")
	}
}

// The first variable in the list that is set wins.
func TestConfigEnvLookupPrecedence(t *testing.T) {
	t.Setenv("ADFIR_T_A", "")
	t.Setenv("ADFIR_T_B", "/b")
	t.Setenv("ADFIR_T_C", "/c")
	if got := (EnvVars{"ADFIR_T_A", "ADFIR_T_B", "ADFIR_T_C"}).Lookup(); got != "/b" {
		t.Fatalf("Lookup = %q, want /b", got)
	}
	if got := (EnvVars(nil)).Lookup(); got != "" {
		t.Fatalf("empty Lookup = %q", got)
	}
}

func TestEmbeddedConfigEnvStillLoads(t *testing.T) {
	for id, v := range map[string]string{"claude-code": "CLAUDE_CONFIG_DIR", "codex-cli": "CODEX_HOME"} {
		p, err := ByID(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.ConfigEnv) == 0 || p.ConfigEnv[0] != v {
			t.Errorf("%s config_env = %v, want %s first", id, p.ConfigEnv, v)
		}
	}
}
