package compose

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// TC-1030-01: only a config sourced from `environment:` is listed, mapped to
// the variable it names; file and content configs are absent.
func TestConfigs_EnvSourcesOnly_TC_1030_01(t *testing.T) {
	got, err := Configs([]byte(`configs:
  rasputin_ca:
    environment: RASPUTIN_PLATFORM_CA_PEM
  other:
    file: ./x
  inline:
    content: "x"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"rasputin_ca": "RASPUTIN_PLATFORM_CA_PEM"}
	if !reflect.DeepEqual(got.EnvSources, want) {
		t.Errorf("EnvSources = %v, want %v", got.EnvSources, want)
	}
}

// TC-1030-02: the short form and a long form with no mode carry no mode; the
// YAML ints 0444 and 0o444 and the string "0444" all read as 0o444; the
// mounts are sorted by (Service, Config) on every run.
func TestConfigs_ServiceMounts_TC_1030_02(t *testing.T) {
	const yml = `services:
  b:
    configs:
      - source: e_string
        mode: "0444"
      - d_none_long
      - source: c_none
  a:
    configs:
      - source: b_octal
        mode: 0444
      - source: a_octal_o
        mode: 0o444
`
	mode := 0o444
	want := []tileschema.ConfigMount{
		{Service: "a", Config: "a_octal_o", Mode: &mode},
		{Service: "a", Config: "b_octal", Mode: &mode},
		{Service: "b", Config: "c_none"},
		{Service: "b", Config: "d_none_long"},
		{Service: "b", Config: "e_string", Mode: &mode},
	}
	for i := 0; i < 20; i++ {
		got, err := Configs([]byte(yml))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got.Mounts, want) {
			t.Fatalf("run %d: Mounts = %s, want %s", i, mountsString(got.Mounts), mountsString(want))
		}
	}
}

func mountsString(ms []tileschema.ConfigMount) string {
	var parts []string
	for _, m := range ms {
		p := m.Service + "/" + m.Config
		if m.Mode != nil {
			p += fmt.Sprintf("@%#o", *m.Mode)
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " ")
}

// TC-1030-03: every shape Compose would read differently, or refuse, is a
// parse error with an empty result, naming the service and entry where there
// is one (F-1030-07).
func TestConfigs_FailsClosed_TC_1030_03(t *testing.T) {
	svc := func(entry string) string { return "services:\n  app:\n    configs:\n      - " + entry + "\n" }
	for _, tc := range []struct {
		name, yml  string
		forService bool
	}{
		{"invalid YAML", "services: [\n  app: {\n", false},
		{"no source", svc("{target: /x}"), true},
		{"mode abc", svc(`{source: ca, mode: "abc"}`), true},
		{"string 0o444", svc(`{source: ca, mode: "0o444"}`), true},
		{"bool mode", svc(`{source: ca, mode: true}`), true},
		{"float mode", svc(`{source: ca, mode: 4.4}`), true},
		{"list entry", svc(`[ca]`), true},
		{"list environment", "configs:\n  ca:\n    environment: [A, B]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Configs([]byte(tc.yml))
			if err == nil {
				t.Fatal("want a parse error")
			}
			if !reflect.DeepEqual(got, tileschema.ComposeConfigs{}) {
				t.Errorf("want an empty result, got %+v", got)
			}
			if !strings.HasPrefix(err.Error(), "parse compose configs:") {
				t.Errorf("error %q does not start with \"parse compose configs:\"", err)
			}
			if tc.forService && (!strings.Contains(err.Error(), `service "app"`) || !strings.Contains(err.Error(), "entry 0")) {
				t.Errorf("error %q does not name the service and entry", err)
			}
		})
	}
}
