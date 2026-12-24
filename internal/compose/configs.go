package compose

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"gopkg.in/yaml.v3"
)

// Configs: the compose facts tileschema.ValidateSSOCAConfig judges.
//
// An app that signs people in through the cluster has to trust the
// controlplane CA, which reaches it as a compose config sourced from the
// RASPUTIN_PLATFORM_CA_PEM platform value (app-sso.md §3.2). The reader holds
// no YAML parser (ADR-0006 Decision 4), so the rule runs on the publisher only,
// like ValidateWebPortBind, and this is the publisher's narrow view of the two
// keys it needs: the top-level `configs:` map and each service's `configs:`
// list. Like Extract and Volumes, it reports parse errors and no verdict.

// stackConfigs is the third narrow view of a compose file. Entries stay `any`
// so the shapes Compose accepts, and the ones it refuses, are told apart here
// rather than by a struct decode that would silently drop a wrong shape.
type stackConfigs struct {
	Configs  map[string]any `yaml:"configs"`
	Services map[string]struct {
		Configs []any `yaml:"configs"`
	} `yaml:"services"`
}

// Configs reads the configs a compose stack declares and mounts. A config
// sourced from `file:` or `content:` is not listed in EnvSources; only one
// sourced from `environment:` is. Mounts are sorted by service, then config.
//
// It fails closed: an entry whose shape or mode Compose would not read the
// same way is a parse error, so the CA check never passes on a guess.
func Configs(yml []byte) (tileschema.ComposeConfigs, error) {
	var f stackConfigs
	if err := yaml.Unmarshal(yml, &f); err != nil {
		return tileschema.ComposeConfigs{}, fmt.Errorf("parse compose configs: %w", err)
	}

	out := tileschema.ComposeConfigs{EnvSources: map[string]string{}}
	for name, body := range f.Configs {
		m, ok := body.(map[string]any)
		if !ok {
			continue // a null or scalar body names no environment source
		}
		env, present := m["environment"]
		if !present {
			continue
		}
		s, ok := env.(string)
		if !ok {
			return tileschema.ComposeConfigs{}, fmt.Errorf("parse compose configs: top-level config %q has an environment that is not a variable name", name)
		}
		out.EnvSources[name] = s
	}

	for svc, s := range f.Services {
		for i, entry := range s.Configs {
			m, err := configMount(svc, entry)
			if err != nil {
				return tileschema.ComposeConfigs{}, fmt.Errorf("parse compose configs: service %q configs entry %d: %w", svc, i, err)
			}
			out.Mounts = append(out.Mounts, m)
		}
	}
	sort.Slice(out.Mounts, func(i, j int) bool {
		a, b := out.Mounts[i], out.Mounts[j]
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		return a.Config < b.Config
	})
	return out, nil
}

// configMount reads one entry of a service's `configs:` list: the short form
// names the config, the long form carries a string source and an optional
// mode.
func configMount(svc string, entry any) (tileschema.ConfigMount, error) {
	switch t := entry.(type) {
	case string:
		return tileschema.ConfigMount{Service: svc, Config: strings.TrimSpace(t)}, nil
	case map[string]any:
		src, ok := t["source"].(string)
		if !ok || strings.TrimSpace(src) == "" {
			return tileschema.ConfigMount{}, fmt.Errorf("the long form needs a string source")
		}
		m := tileschema.ConfigMount{Service: svc, Config: strings.TrimSpace(src)}
		if raw, present := t["mode"]; present {
			mode, err := configMode(raw)
			if err != nil {
				return tileschema.ConfigMount{}, fmt.Errorf("source %q: %w", src, err)
			}
			m.Mode = &mode
		}
		return m, nil
	}
	return tileschema.ConfigMount{}, fmt.Errorf("an entry is either a config name or a mapping with a source")
}

// configMode reads a mode exactly as Compose does (F-1030-07). A YAML int is
// taken as decoded, so 0444 and 0o444 are both 292. A string goes through
// strconv.ParseInt(s, 8, 64), as compose-go's FileMode does, which accepts
// "0444" and refuses "0o444". Any other type is refused.
func configMode(raw any) (int, error) {
	switch v := raw.(type) {
	case int:
		return v, nil
	case string:
		n, err := strconv.ParseInt(v, 8, 64)
		if err != nil {
			return 0, fmt.Errorf("mode %q is not an octal number", v)
		}
		return int(n), nil
	}
	return 0, fmt.Errorf("mode %v is not an octal number", raw)
}
