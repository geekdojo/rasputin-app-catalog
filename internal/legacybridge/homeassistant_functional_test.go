//go:build functional

package legacybridge

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// The Home Assistant config seed's sign-in step (geekdojo/geekdojo-brain#1030),
// run as the agent runs it, in the pinned image, on real volumes.

var homeAssistant = bridgeTile{tile: "home-assistant", app: "home-assistant"}

const haSeedService = "home-assistant-config-seed"

// haNotFound is the one warning check_config gives while the add-on is not
// installed.
const haNotFound = "Integration error: auth_oidc - Integration 'auth_oidc' not found."

func newHAStack(t *testing.T) *stack {
	t.Helper()
	return newStack(t, homeAssistant)
}

func (s *stack) haVolume() string { return s.project + "_homeassistant-config" }

func (s *stack) haImage() string {
	return parseCompose(s.t, s.head).Services["home-assistant"].Image
}

// haRun runs a command in the pinned image with the stack's config volume at
// /config and no network. env is NAME=value pairs for the container.
func (s *stack) haRun(env []string, entrypoint string, args ...string) (string, error) {
	cmdArgs := []string{"run", "--rm", "--network", "none", "-v", s.haVolume() + ":/config"}
	for _, e := range env {
		cmdArgs = append(cmdArgs, "-e", e)
	}
	cmdArgs = append(cmdArgs, "--entrypoint", entrypoint, s.haImage())
	out, err := exec.Command("docker", append(cmdArgs, args...)...).CombinedOutput()
	return string(out), err
}

// haSh runs a shell script on the volume, failing the test if it fails.
func (s *stack) haSh(script string) string {
	s.t.Helper()
	out, err := s.haRun(nil, "sh", "-c", script)
	if err != nil {
		s.t.Fatalf("on the config volume: %v: %s", err, out)
	}
	return out
}

func (s *stack) haConfig() string { s.t.Helper(); return s.haSh("cat /config/configuration.yaml") }

func (s *stack) haHasFile(path string) bool {
	_, err := s.haRun(nil, "test", "-f", path)
	return err == nil
}

// haSnapshot is every path on the volume with the SHA-256 of each file, so two
// snapshots are equal only when the volume is byte-identical.
func (s *stack) haSnapshot() string {
	s.t.Helper()
	return s.haSh("cd /config && find . | sort && find . -type f | sort | xargs sha256sum")
}

// runSeed applies compose and runs its seed service alone, as `up` runs it
// before Home Assistant, and asserts it exits 0.
func (s *stack) runSeed(compose string) {
	s.t.Helper()
	s.write(compose)
	if out, err := s.compose(true, "up", "-d", "--no-deps", haSeedService); err != nil {
		s.t.Fatalf("up the seed: %v: %s", err, out)
	}
	out, err := exec.Command("docker", "wait", s.containerID(haSeedService)).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "0" {
		s.t.Fatalf("the seed exited %s (%v): %s", out, err, s.logs(haSeedService))
	}
}

func (s *stack) runHeadSeed() { s.t.Helper(); s.runSeed(s.head) }

func (s *stack) runV38Seed() {
	s.t.Helper()
	s.runSeed(withoutPorts(s.t, renderAsDeployed(readV38(s.t, "home-assistant"))))
}

// haPlatformEnv is the two values the shipped compose gives Home Assistant.
func haPlatformEnv() []string {
	return []string{
		"RASPUTIN_PLATFORM_CLIENT_ID=app-test",
		"RASPUTIN_PLATFORM_DISCOVERY_URL=" + testIssuer + "/.well-known/openid-configuration",
	}
}

// checkConfig runs Home Assistant's own check_config on the volume and
// asserts it is valid, with no warning but the add-on not being installed.
func (s *stack) checkConfig(env []string) {
	s.t.Helper()
	out, err := s.haRun(env, "python", "-m", "homeassistant", "--script", "check_config", "-c", "/config", "--json")
	var r struct {
		TotalErrors int                 `json:"total_errors"`
		Errors      map[string]any      `json:"errors"`
		Warnings    map[string][]string `json:"warnings"`
	}
	if err != nil || json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &r) != nil {
		s.t.Fatalf("check_config: %v: %s", err, out)
	}
	if r.TotalErrors != 0 || len(r.Errors) != 0 {
		s.t.Errorf("check_config reports errors: %v", r.Errors)
	}
	for _, ws := range r.Warnings {
		for _, w := range ws {
			if w != haNotFound {
				s.t.Errorf("check_config warns %q", w)
			}
		}
	}
}

// TC-1030-26: a new install. The seed writes v38's configuration.yaml with the
// sign-in block appended once, and a second run changes nothing.
func TestHomeAssistantSeedNewInstall_TC_1030_26(t *testing.T) {
	t.Parallel()
	s := newHAStack(t)
	script := haSeed(t, s.head)
	want := seedDefaultConfig(t, haSeed(t, readV38(t, "home-assistant"))) + seedSignInBlock(t, script)

	s.runHeadSeed()
	if got := s.haConfig(); got != want {
		t.Errorf("configuration.yaml after the first run:\n%s\nwant:\n%s", got, want)
	}
	for _, f := range []string{"/config/.storage/http", seedMarker} {
		if !s.haHasFile(f) {
			t.Errorf("%s is missing", f)
		}
	}
	first := s.haSnapshot()

	s.runHeadSeed()
	if s.haSnapshot() != first {
		t.Error("the second run changed the volume")
	}
	if strings.Count(s.haConfig(), "\nauth_oidc:") != 1 {
		t.Error("the block is not in configuration.yaml exactly once")
	}
	s.checkConfig(haPlatformEnv())
}

// ownerLine is an edit the owner made to configuration.yaml.
const ownerLine = "logger:\n  default: info\n"

// TC-1030-27: an upgrade from v38. The owner's bytes stay an unchanged prefix,
// with or without a final newline; a file that already configures auth_oidc
// is left alone.
func TestHomeAssistantSeedUpgrade_TC_1030_27(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, edit string
		appends    bool
	}{
		{"owner-line", "printf '%s' '" + ownerLine + "' >> /config/configuration.yaml", true},
		{"no-final-newline", "printf '%s' '" + ownerLine + "' >> /config/configuration.yaml && " +
			"c=\"$(cat /config/configuration.yaml)\" && printf '%s' \"$c\" > /config/configuration.yaml", true},
		{"has-auth-oidc", "printf '%s' 'auth_oidc:\n  client_id: mine\n' >> /config/configuration.yaml", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newHAStack(t)
			s.runV38Seed()
			s.haSh(tc.edit)
			owner, http, before := s.haConfig(), s.haSh("cat /config/.storage/http"), s.haSnapshot()

			s.runHeadSeed()
			if !tc.appends {
				if s.haSnapshot() != before {
					t.Error("the seed changed a volume whose configuration.yaml already configures auth_oidc")
				}
				s.checkConfig(haPlatformEnv())
				return
			}
			if got, want := s.haConfig(), owner+seedSignInBlock(t, haSeed(t, s.head)); got != want {
				t.Errorf("configuration.yaml:\n%q\nwant the owner's bytes, then the block:\n%q", got, want)
			}
			if !s.haHasFile(seedMarker) {
				t.Errorf("%s is missing", seedMarker)
			}
			if s.haSh("cat /config/.storage/http") != http {
				t.Error(".storage/http changed")
			}
			s.checkConfig(haPlatformEnv())
		})
	}
}

// TC-1030-28: a block the owner removed stays removed, and the seeded file
// still loads with the platform values unset, as under the v38 compose.
func TestHomeAssistantSeedRemovedAndReverted_TC_1030_28(t *testing.T) {
	t.Parallel()
	t.Run("removed-stays-removed", func(t *testing.T) {
		t.Parallel()
		s := newHAStack(t)
		s.runHeadSeed()
		block := seedSignInBlock(t, haSeed(t, s.head))
		cfg := s.haConfig()
		if !strings.HasSuffix(cfg, block) {
			t.Fatal("the seeded file does not end with the block")
		}
		s.haSh(fmt.Sprintf("truncate -s %d /config/configuration.yaml", len(cfg)-len(block)))
		if s.haConfig() != strings.TrimSuffix(cfg, block) {
			t.Fatal("could not remove the block")
		}
		before := s.haSnapshot()
		s.runHeadSeed()
		if s.haSnapshot() != before {
			t.Error("the seed re-added the block, or changed the volume, after the owner removed it")
		}
	})
	t.Run("revert-to-v38", func(t *testing.T) {
		t.Parallel()
		s := newHAStack(t)
		s.runHeadSeed()
		s.checkConfig(nil)
		out, err := s.haRun(nil, "python", "-c",
			"import json; from homeassistant.util.yaml import load_yaml; c = load_yaml('/config/configuration.yaml')['auth_oidc']; "+
				"print(json.dumps([c['client_id'], c['discovery_url']]))")
		if err != nil || strings.TrimSpace(out) != `["unset", "unset"]` {
			t.Errorf("with the values unset, client_id and discovery_url load as %s (%v), want both \"unset\"", out, err)
		}
	})
}
