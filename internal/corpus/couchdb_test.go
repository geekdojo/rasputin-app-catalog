package corpus

import (
	"os"
	"os/exec"
	"path/filepath"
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
	Healthcheck struct{ Test []string }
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

// Exercise the actual initialization logic with a temporary data volume and a
// deterministic stand-in for the kernel UUID source. Stop before configuring
// or starting the server.
func TestCouchDBServerIdentity(t *testing.T) {
	_, s := loadCouchDB(t)
	_, init, ok := strings.Cut(s.Entrypoint[2], "# Configure the server after validation.")
	if !ok {
		t.Fatal("missing identity initialization")
	}
	init, _, ok = strings.Cut(init, "cat > /opt/couchdb/etc/local.d/")
	if !ok {
		t.Fatal("missing configuration boundary")
	}
	init = strings.NewReplacer("$$", "$", "/opt/couchdb/data", "data", "/proc/sys/kernel/random/uuid", "kernel-uuid").Replace(init)
	const generated = "01234567-89ab-4def-8012-3456789abcde\n"
	const first = "0123456789ab4def80123456789abcde"
	const restored = "abcdef0123456789abcdef0123456789"
	for _, tc := range []struct {
		name, uuid, want string
		populated, link  bool
	}{
		{"first start", "", first, false, false},
		{"restored", restored + "\n", restored, true, false},
		{"partial restore", "", "", true, false},
		{"invalid hex", strings.Repeat("x", 32) + "\n", "", true, false},
		{"wrong length", "deadbeef\n", "", false, false},
		{"extra line", first + "\n\n", "", false, false},
		{"dangling symlink", "", "", false, true},
		{"symlink", restored + "\n", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := filepath.Join(dir, "data")
			if err := os.Mkdir(data, 0700); err != nil {
				t.Fatal(err)
			}
			write := func(path, content string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(filepath.Join(dir, "kernel-uuid"), generated)
			if tc.populated {
				write(filepath.Join(data, ".shards"), "existing data")
			}
			id := filepath.Join(data, ".server-uuid")
			target := id
			if tc.link {
				target = filepath.Join(dir, "outside")
				if err := os.Symlink(target, id); err != nil {
					t.Fatal(err)
				}
			}
			if tc.uuid != "" {
				write(target, tc.uuid)
			}
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-ec", init+"\nprintf '%s' \"$server_id\"")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if tc.want != "" {
				if err != nil || string(out) != tc.want {
					t.Fatalf("expected %s, got %q (%v)", tc.want, out, err)
				}
				got, err := os.ReadFile(id)
				if err != nil || string(got) != tc.want+"\n" {
					t.Fatalf("unexpected identity on disk %q (%v)", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(string(out), "identity") {
				t.Fatalf("expected identity refusal, got %q (%v)", out, err)
			}
			if tc.link {
				if dest, err := os.Readlink(id); err != nil || dest != target {
					t.Fatal("changed a symbolic link")
				}
			} else if tc.uuid == "" {
				if _, err := os.Lstat(id); !os.IsNotExist(err) {
					t.Fatal("created an identity for an existing volume")
				}
			}
		})
	}
}

func TestCouchDBReadiness(t *testing.T) {
	_, s := loadCouchDB(t)
	probe := s.Healthcheck.Test
	if len(probe) != 2 || probe[0] != "CMD-SHELL" {
		t.Fatal("expected a shell readiness probe")
	}
	// No network. Verify that only a successful authenticated database read
	// passes, and that the synthetic credential reaches curl only on stdin.
	const stub = `curl() {
  case "$*" in *"$COUCHDB_PASSWORD"*) exit 2 ;; esac
  case "$*" in *"--config - "*"http://127.0.0.1:5984/_users") ;; *) exit 3 ;; esac
  IFS= read -r line || exit 4
  [ "$line" = "user = \"admin:$COUCHDB_PASSWORD\"" ] || exit 5
  printf '%s' "$CODE"
  return "$RC"
}
`
	for _, tc := range []struct {
		code, rc string
		ready    bool
	}{
		{"200", "0", true}, {"401", "0", false}, {"302", "0", false}, {"404", "22", false}, {"200", "28", false},
	} {
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-ec", stub+strings.ReplaceAll(probe[1], "$$", "$"))
		cmd.Env = []string{"COUCHDB_USER=admin", "COUCHDB_PASSWORD=" + strings.Repeat("Abc0", 8), "CODE=" + tc.code, "RC=" + tc.rc}
		if err := cmd.Run(); (err == nil) != tc.ready {
			t.Errorf("HTTP %s curl exit %s: expected ready=%v, got %v", tc.code, tc.rc, tc.ready, err)
		}
	}
}
