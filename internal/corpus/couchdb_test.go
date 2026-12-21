package corpus

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"gopkg.in/yaml.v3"
)

type couchService struct {
	Environment map[string]string
	Entrypoint  []string
	Ports       []string
	Volumes     []string
	Tmpfs       []string
}

func loadCouchDB(t *testing.T) (tileschema.Tile, couchService) {
	t.Helper()
	l, err := Load(shippedCorpus, "couchdb")
	if err != nil {
		t.Fatal(err)
	}
	var stack struct{ Services map[string]couchService }
	if err := yaml.Unmarshal([]byte(l.Compose), &stack); err != nil {
		t.Fatal(err)
	}
	s, ok := stack.Services["couchdb"]
	if !ok || len(stack.Services) != 1 {
		t.Fatal("expected a single CouchDB service")
	}
	return l.Tile, s
}

func TestCouchDBCredentials(t *testing.T) {
	tile, s := loadCouchDB(t)
	ops := tile.OperatorSecrets
	if len(ops) != 1 || ops[0].Name != "admin-password" || !ops[0].IsRequired() {
		t.Error("only the admin password should require owner input")
	}
	for key, want := range map[string]string{
		"COUCHDB_USER":          "admin",
		"COUCHDB_PASSWORD":      "${secret:admin-password}",
		"COUCHDB_SECRET":        "${secret:cookie-secret}",
		"COUCHDB_ERLANG_COOKIE": "${secret:erlang-cookie}",
	} {
		if s.Environment[key] != want {
			t.Errorf("%s should be %q", key, want)
		}
	}
	if !slices.ContainsFunc(s.Tmpfs, func(m string) bool {
		path, _, _ := strings.Cut(m, ":")
		return path == "/opt/couchdb/etc/local.d"
	}) {
		t.Error("the image writes credentials to local.d, which must be memory-backed")
	}
}

func TestCouchDBStorageAndAccess(t *testing.T) {
	tile, s := loadCouchDB(t)
	data := tileschema.Volume{Name: "couchdb-data", Backup: tileschema.BackupCritical, Quiesce: tileschema.QuiesceStop}
	if !slices.Contains(tile.Volumes, data) || !slices.Contains(s.Volumes, data.Name+":/opt/couchdb/data") {
		t.Error("CouchDB must store its data on the critical volume stopped for backup")
	}
	if tile.ExposureDefault != "tailnet" || len(tile.Ports) != 1 || !tile.Ports[0].Web ||
		!slices.Equal(s.Ports, []string{"127.0.0.1:5984:5984"}) {
		t.Error("only the database's web port should be published, on loopback behind the mesh proxy")
	}
}

// Exercise the shipped shell guard with synthetic inputs. Stop before any
// configuration, filesystem access or launch of the database.
func TestCouchDBAdminPassword(t *testing.T) {
	_, s := loadCouchDB(t)
	if len(s.Entrypoint) != 3 || !slices.Equal(s.Entrypoint[:2], []string{"/bin/sh", "-ec"}) {
		t.Fatal("expected a shell guard before the image's entrypoint")
	}
	guard, _, ok := strings.Cut(s.Entrypoint[2], "# Configure the server after validation.")
	if !ok {
		t.Fatal("could not isolate the password guard")
	}
	guard = strings.ReplaceAll(guard, "$$", "$") // Compose escapes.
	valid := strings.Repeat("0Az9", 8)
	for _, tc := range []struct {
		name, password string
		wantExit       int
	}{
		{"minimum", valid, 0},
		{"longer", valid + "B", 0},
		{"empty", "", 1},
		{"too short", valid[:31], 1},
		{"whitespace", valid + " ", 1},
		{"non-ASCII", valid + "é", 1},
		{"INI comment", valid + ";", 1},
		{"INI section", valid + "\n[admins]", 1},
		{"quote", valid + "\"", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-ec", guard)
			cmd.Env = []string{"LC_ALL=C", "COUCHDB_PASSWORD=" + tc.password}
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.wantExit {
				t.Fatalf("expected exit %d, got %v", tc.wantExit, err)
			}
			if tc.password != "" && strings.Contains(string(out), tc.password) {
				t.Error("password appeared in the guard's output")
			}
		})
	}
}
