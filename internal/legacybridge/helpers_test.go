package legacybridge

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const tilesDir = "../../tiles"

// tokenRE matches a platform secret token in a compose. tileschema owns the
// full grammar; the tiles under test use only the simple form.
var tokenRE = regexp.MustCompile(`\$\{secret:([a-z0-9-]+)\}`)

// readCompose returns the shipped compose of a tile, as bytes on disk.
func readCompose(t *testing.T, tile string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tilesDir, tile, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read the %s compose: %v", tile, err)
	}
	return string(b)
}

// composeFile is the part of a compose these tests read.
type composeFile struct {
	Services map[string]service `yaml:"services"`
}

type service struct {
	Image       string            `yaml:"image"`
	Restart     string            `yaml:"restart"`
	DependsOn   yaml.Node         `yaml:"depends_on"`
	Environment map[string]string `yaml:"environment"`
	Command     []string          `yaml:"command"`
	Entrypoint  []string          `yaml:"entrypoint"`
	Volumes     []string          `yaml:"volumes"`
}

func parseCompose(t *testing.T, text string) composeFile {
	t.Helper()
	var c composeFile
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		t.Fatalf("parse compose: %v", err)
	}
	return c
}

// dependsOn returns each dependency of a service and its condition, reading
// both the list form (condition service_started) and the map form.
func (s service) dependsOn(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	switch s.DependsOn.Kind {
	case 0:
	case yaml.SequenceNode:
		for _, n := range s.DependsOn.Content {
			out[n.Value] = "service_started"
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(s.DependsOn.Content); i += 2 {
			var v struct {
				Condition string `yaml:"condition"`
			}
			if err := s.DependsOn.Content[i+1].Decode(&v); err != nil {
				t.Fatalf("decode depends_on: %v", err)
			}
			out[s.DependsOn.Content[i].Value] = v.Condition
		}
	default:
		t.Fatalf("depends_on has an unexpected shape")
	}
	return out
}

// secretEnvName is the Compose variable the control plane puts in place of a
// token: proto.SecretEnvName in rasputin-control-plane.
func secretEnvName(name string) string {
	return "RASPUTIN_SECRET_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// secretNames lists the distinct token names in a compose, in order of first
// appearance.
func secretNames(text string) []string {
	var names []string
	seen := map[string]bool{}
	for _, m := range tokenRE.FindAllStringSubmatch(text, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			names = append(names, m[1])
		}
	}
	return names
}

// renderAsDeployed replaces each token with its interpolation reference, as
// the control plane does before the compose reaches an agent.
func renderAsDeployed(text string) string {
	return tokenRE.ReplaceAllStringFunc(text, func(tok string) string {
		return "${" + secretEnvName(tokenRE.FindStringSubmatch(tok)[1]) + "}"
	})
}

// renderLegacy builds the compose a tile shipped before it used the platform's
// secrets: each token is the published literal for its name, and the bridge
// service is gone. The images are the current pins, so the legacy stack moves
// with Renovate's bumps instead of pinning an old image this test would then
// have to pull. Every name in the compose must have a literal.
func renderLegacy(t *testing.T, text, bridge string, literals map[string]string) string {
	t.Helper()
	text = tokenRE.ReplaceAllStringFunc(text, func(tok string) string {
		name := tokenRE.FindStringSubmatch(tok)[1]
		v, ok := literals[name]
		if !ok {
			t.Fatalf("no legacy literal for secret %q", name)
		}
		return v
	})
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("parse compose: %v", err)
	}
	services := doc["services"].(map[string]any)
	delete(services, bridge)
	for _, s := range services {
		svc := s.(map[string]any)
		if deps, ok := svc["depends_on"].(map[string]any); ok {
			delete(deps, bridge)
		}
	}
	return marshal(t, doc)
}

// withoutPorts drops every published port, so a test stack never collides
// with another stack or with anything on the host. The bridge never uses one.
func withoutPorts(t *testing.T, text string) string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("parse compose: %v", err)
	}
	for _, s := range doc["services"].(map[string]any) {
		delete(s.(map[string]any), "ports")
	}
	return marshal(t, doc)
}

func marshal(t *testing.T, doc map[string]any) string {
	t.Helper()
	b, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal compose: %v", err)
	}
	return string(b)
}

// v38SHA256 pins each frozen catalog v38 compose under testdata to the bytes
// tiles/<tile>/docker-compose.yml had at 3b212fbf. They are files rather than
// `git show`, because CI checks out at depth 1.
var v38SHA256 = map[string]string{
	"vaultwarden":    "0edaee4501c71f84ebaf0a9bf22481a9cca87a71af7c604f4a2039fba7598f2d",
	"immich":         "cb8dda9996c162ffa273f7da352fe174252a261d54e7addf7fee76db5722e1f1",
	"home-assistant": "d6fdc78abfccb7cee0279c4f3a19d8ba0855774231f908b43ab14940f0182fad",
}

// readV38 returns the compose catalog v38 shipped for tile, failing unless
// its bytes are the frozen ones.
func readV38(t *testing.T, tile string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", tile+"-v38.yml"))
	if err != nil {
		t.Fatalf("read the v38 %s compose: %v", tile, err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != v38SHA256[tile] {
		t.Fatalf("testdata/%s-v38.yml has SHA-256 %s, want %s: it is no longer the catalog v38 compose", tile, got, v38SHA256[tile])
	}
	return string(b)
}

// imageVersionRE matches an image line: the repository, then its tag and
// digest. A registry's port is not a tag, because a "/" follows it.
var imageVersionRE = regexp.MustCompile(`(?m)^([ ]+image: [^@\s]*?)(:[^:/@\s]+)?(@sha256:[0-9a-f]+)?$`)

// withoutImageVersions drops the tag and digest from every image line of a
// compose and keeps the repository. A comparison with a frozen compose then
// survives Renovate's bumps and still fails when a service runs another image.
func withoutImageVersions(text string) string {
	return imageVersionRE.ReplaceAllString(text, "$1")
}

// haSeed is the home-assistant config seed's shell script in a compose.
func haSeed(t *testing.T, text string) string {
	t.Helper()
	ep := parseCompose(t, text).Services["home-assistant-config-seed"].Entrypoint
	if len(ep) != 3 || ep[0] != "/bin/sh" || ep[1] != "-c" {
		t.Fatalf("the seed entrypoint is %q, want /bin/sh -c <script>", ep)
	}
	return ep[2]
}

// heredoc returns the text a quoted heredoc opened by opener writes: its lines
// up to the closing YAML, each with its newline.
func heredoc(t *testing.T, script, opener string) string {
	t.Helper()
	_, rest, ok := strings.Cut(script, opener+" <<'YAML'\n")
	if !ok {
		t.Fatalf("the seed has no %q heredoc", opener)
	}
	body, _, ok := strings.Cut(rest, "\nYAML\n")
	if !ok {
		t.Fatalf("the %q heredoc is not closed", opener)
	}
	return body + "\n"
}

// seedDefaultConfig is the configuration.yaml a seed writes on an empty volume.
func seedDefaultConfig(t *testing.T, script string) string {
	return heredoc(t, script, "cat > /config/configuration.yaml")
}

// seedSignInBlock is the text the seed appends to configuration.yaml.
func seedSignInBlock(t *testing.T, script string) string {
	return heredoc(t, script, "cat >> /config/configuration.yaml")
}

// seedMarker is the file that records the sign-in block was appended once.
const seedMarker = "/config/.storage/rasputin_sign_in_seeded"
