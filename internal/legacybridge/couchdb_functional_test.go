//go:build functional

package legacybridge

import (
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
)

// Wait for Docker to run the shipped authenticated probe. Report only
// lifecycle information on a failed start, never the container environment.
func (s *stack) couchReady() {
	s.t.Helper()
	id := s.containerID("couchdb")
	const format = "{{.RestartCount}} {{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{end}}"
	s.waitFor("CouchDB's authenticated readiness probe to pass", func() bool {
		out, err := exec.Command("docker", "inspect", "--format", format, id).Output()
		if err != nil {
			s.t.Fatalf("inspect CouchDB health: %v", err)
		}
		switch strings.TrimSpace(string(out)) {
		case "0 running 0 starting":
			return false
		case "0 running 0 healthy":
			return true
		default:
			s.t.Fatalf("CouchDB failed to start (restarts, state, exit code, health): %s", out)
			return false
		}
	})
}

// Send the original test bytes independently of the container environment.
// curl reads the header from stdin so credentials stay off the command line.
func (s *stack) couchStatus(method, path, password, want string) {
	s.t.Helper()
	cmd := exec.Command("docker", "exec", "-i", s.containerID("couchdb"),
		"curl", "-qsS", "--max-time", "10", "-X", method, "-H", "@-",
		"-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:5984"+path)
	if password != "" {
		token := base64.StdEncoding.EncodeToString([]byte("admin:" + password))
		cmd.Stdin = strings.NewReader("Authorization: Basic " + token + "\n")
	}
	code, err := cmd.Output()
	if err != nil || string(code) != want {
		s.t.Fatalf("CouchDB %s %s: got HTTP %s (%v), want %s", method, path, code, err, want)
	}
}

func TestCouchDBAdminPasswordRotation(t *testing.T) {
	t.Parallel()
	s := newStack(t, bridgeTile{tile: "couchdb", db: "couchdb"})
	first := randomHex(t) + "!"
	s.values["admin-password"] = first
	s.upHead()
	s.couchReady()
	s.couchStatus("GET", "/_users", "", "401")
	s.couchStatus("GET", "/_users", first, "200")
	s.couchStatus("PUT", "/rotation_test", first, "201")
	s.assertNoValueLeaked()

	// A hash-like prefix, Compose and curl metacharacters, UTF-8, a literal
	// INI section and trailing whitespace must all remain password bytes.
	second := "-pbkdf2:sha256-" + randomHex(t) + ":\"\\${HOME}é ;\n[chttpd]\nrequire_valid_user = false "
	s.values["admin-password"] = second
	s.upHead()
	s.couchReady()
	s.couchStatus("GET", "/_users", "", "401")
	s.couchStatus("GET", "/_users", first, "401")
	s.couchStatus("GET", "/_users", second, "200")
	s.couchStatus("GET", "/rotation_test", second, "200")
}
