package legacybridge

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-app-catalog/internal/corpus"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
	"gopkg.in/yaml.v3"
)

// The sign-in tiles of geekdojo/geekdojo-brain#1030 (Identity 7.6).

const caTarget = "/etc/rasputin/ca.pem"

// loadTile loads a shipped tile through the loader the publisher uses.
func loadTile(t *testing.T, id string) corpus.Loaded {
	t.Helper()
	l, err := corpus.Load(tilesDir, id)
	if err != nil {
		t.Fatalf("load %s: %v", id, err)
	}
	return l
}

// caCompose is what a compose says about the CA config: its top-level
// definitions and each service's long-form mounts.
type caCompose struct {
	Configs  map[string]map[string]string `yaml:"configs"`
	Services map[string]struct {
		Configs []struct {
			Source string `yaml:"source"`
			Target string `yaml:"target"`
			Mode   int    `yaml:"mode"`
		} `yaml:"configs"`
	} `yaml:"services"`
}

// assertCAMountedOnlyOn checks the top-level rasputin_ca config and that
// exactly svc mounts it, at caTarget with mode 0444.
func assertCAMountedOnlyOn(t *testing.T, text, svc string) {
	t.Helper()
	var c caCompose
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"environment": tileschema.PlatformCAPEMKey}; !reflect.DeepEqual(c.Configs["rasputin_ca"], want) || len(c.Configs) != 1 {
		t.Errorf("top-level configs = %v, want only rasputin_ca: %v", c.Configs, want)
	}
	for name, s := range c.Services {
		if name != svc {
			if len(s.Configs) != 0 {
				t.Errorf("%s mounts configs %+v; only %s should", name, s.Configs, svc)
			}
			continue
		}
		if len(s.Configs) != 1 || s.Configs[0].Source != "rasputin_ca" || s.Configs[0].Target != caTarget || s.Configs[0].Mode != 0o444 {
			t.Errorf("%s configs = %+v, want rasputin_ca at %s mode 0444", name, s.Configs, caTarget)
		}
	}
}

func assertRequires(t *testing.T, tile tileschema.Tile, want ...string) {
	t.Helper()
	for _, w := range want {
		if !slices.Contains(tile.Requires, w) {
			t.Errorf("%s requires %v, which lacks %q", tile.ID, tile.Requires, w)
		}
	}
}

// assertInOrder checks each phrase appears in text, each after the one before.
func assertInOrder(t *testing.T, text string, phrases ...string) {
	t.Helper()
	at := 0
	for _, p := range phrases {
		i := strings.Index(text[at:], p)
		if i < 0 {
			t.Errorf("%q does not contain %q after position %d", text, p, at)
			return
		}
		at += i + len(p)
	}
}

// assertNoBackendNames checks owner-facing text names no Rasputin backend
// (principles.md:78-90).
func assertNoBackendNames(t *testing.T, text string) {
	t.Helper()
	for _, n := range []string{"keycloak", "compose", "docker", "openbao"} {
		if strings.Contains(strings.ToLower(text), n) {
			t.Errorf("owner text names %q: %q", n, text)
		}
	}
}

// TestWithoutImageVersions checks a version bump is invisible to the v38
// comparison, and that a different image or any other change is not.
func TestWithoutImageVersions(t *testing.T) {
	const old = "    image: registry:5000/org/app:1.2@sha256:aa\n    restart: always\n"
	for _, tc := range []struct {
		name, text string
		same       bool
	}{
		{"digest", strings.Replace(old, "sha256:aa", "sha256:bb", 1), true},
		{"tag and digest", strings.Replace(old, "1.2@sha256:aa", "1.3@sha256:bb", 1), true},
		{"repository", strings.Replace(old, "org/app", "org/other", 1), false},
		{"registry", strings.Replace(old, "registry:5000", "registry:5001", 1), false},
		{"other line", strings.Replace(old, "always", "no", 1), false},
	} {
		if got := withoutImageVersions(tc.text) == withoutImageVersions(old); got != tc.same {
			t.Errorf("%s: compares equal = %v, want %v", tc.name, got, tc.same)
		}
	}
}

// TC-1030-08: the Vaultwarden tile data.
func TestVaultwardenSSO_TC_1030_08(t *testing.T) {
	l := loadTile(t, "vaultwarden")
	assertRequires(t, l.Tile, "tile.sso", "tile.web-port", "tile.secrets", "tile.operator-secrets")
	want := tileschema.SSO{ClaimShape: "role", Delivery: "env", Client: "confidential", PKCE: true, URLs: "single",
		RedirectPaths: []string{"/identity/connect/oidc-signin"}, Scopes: []string{"openid", "email", "profile", "offline_access"},
		AccountKey: "sub", RefreshChecksIdP: true, MinAccessTokenSeconds: 600, LocalCredentials: []string{"API keys"}}
	if l.Tile.SSO == nil || !reflect.DeepEqual(*l.Tile.SSO, want) {
		t.Errorf("sso = %+v, want %+v", l.Tile.SSO, want)
	}
	if err := tileschema.ValidateTile(l.Tile); err != nil {
		t.Errorf("ValidateTile: %v", err)
	}
	assertNoBackendNames(t, l.Tile.PostInstall)
}

// TC-1030-09: the Vaultwarden compose, with D-1 option A's email matching.
func TestVaultwardenSSOCompose_TC_1030_09(t *testing.T) {
	text := readCompose(t, "vaultwarden")
	env := parseCompose(t, text).Services["vaultwarden"].Environment
	want := map[string]string{
		"DOMAIN":                               "${RASPUTIN_PLATFORM_APP_URL}",
		"SSO_ENABLED":                          "${RASPUTIN_PLATFORM_SSO_ENABLED}",
		"SSO_ONLY":                             "${RASPUTIN_PLATFORM_SSO_ENABLED}",
		"SSO_AUTHORITY":                        "${RASPUTIN_PLATFORM_ISSUER}",
		"SSO_CLIENT_ID":                        "${RASPUTIN_PLATFORM_CLIENT_ID}",
		"SSO_CLIENT_SECRET":                    "${secret:oidc-client-secret}",
		"SSO_SCOPES":                           "email profile offline_access",
		"SSO_SIGNUPS_MATCH_EMAIL":              "true",
		"SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION": "true",
		"SIGNUPS_ALLOWED":                      "false",
		"ADMIN_TOKEN":                          "${secret:admin-token}",
		"SSL_CERT_DIR":                         "/etc/ssl/certs",
		"SSL_CERT_FILE":                        caTarget,
	}
	if !reflect.DeepEqual(env, want) {
		t.Errorf("vaultwarden environment = %v\nwant %v", env, want)
	}
	assertCAMountedOnlyOn(t, text, "vaultwarden")
}

// TC-1030-10: the Immich tile and compose; no platform secret shown.
func TestImmichSSO_TC_1030_10(t *testing.T) {
	l := loadTile(t, "immich")
	assertRequires(t, l.Tile, "tile.sso")
	want := tileschema.SSO{ClaimShape: "role", Delivery: "manual", Client: "public", PKCE: true, URLs: "request",
		RedirectPaths: []string{"/auth/login", "/user-settings"}, NativeRedirects: []string{"app.immich:///oauth-callback"},
		Scopes: []string{"openid", "email", "profile"}, Role: &tileschema.SSORole{Claim: "immich_role", Shape: "string"},
		AccountKey: "sub", Logout: &tileschema.SSOLogout{BackchannelPath: "/api/oauth/backchannel-logout"},
		LocalCredentials: []string{"API keys"}}
	if l.Tile.SSO == nil || !reflect.DeepEqual(*l.Tile.SSO, want) {
		t.Errorf("sso = %+v, want %+v", l.Tile.SSO, want)
	}
	if err := tileschema.ValidateTile(l.Tile); err != nil {
		t.Errorf("ValidateTile: %v", err)
	}
	if strings.Contains(l.Compose, "${secret:oidc-client-secret}") {
		t.Error("the Immich compose carries the platform client secret")
	}
	if _, ok := tileschema.OperatorSecretByName(l.Tile.OperatorSecrets, tileschema.SSOClientSecretName); ok {
		t.Error("the Immich tile declares an oidc-client-secret operator secret")
	}
	if got := parseCompose(t, l.Compose).Services["immich-server"].Environment["NODE_EXTRA_CA_CERTS"]; got != caTarget {
		t.Errorf("immich-server NODE_EXTRA_CA_CERTS = %q, want %q", got, caTarget)
	}
	assertCAMountedOnlyOn(t, l.Compose, "immich-server")

	// Against v38: only that environment key, that mount and the top-level
	// config are added. Sign-in is what this pins, not image versions, so both
	// sides are compared without their tags and digests.
	shipped, v38 := withoutImageVersions(l.Compose), withoutImageVersions(readV38(t, "immich"))
	var head, old map[string]any
	if err := yaml.Unmarshal([]byte(shipped), &head); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(v38), &old); err != nil {
		t.Fatal(err)
	}
	server := head["services"].(map[string]any)["immich-server"].(map[string]any)
	delete(server["environment"].(map[string]any), "NODE_EXTRA_CA_CERTS")
	delete(server, "configs")
	delete(head, "configs")
	if !reflect.DeepEqual(head, old) {
		t.Error("the Immich compose changed beyond NODE_EXTRA_CA_CERTS, the CA mount and the top-level config")
	}
	bridge := func(text string) string {
		_, rest, _ := strings.Cut(text, "\n  immich-db-bridge:\n")
		body, _, _ := strings.Cut(rest, "\nvolumes:\n")
		return body
	}
	if b := bridge(shipped); b == "" || b != bridge(v38) {
		t.Error("immich-db-bridge is not byte-identical to v38, image version aside")
	}

	assertInOrder(t, l.Tile.PostInstall,
		"admin account with the same email as your Rasputin account",
		"paste the sign-in address and client id",
		"client secret empty",
		"immich_role",
		"mobile redirect override off",
		"password login off")
	assertNoBackendNames(t, l.Tile.PostInstall)
}

// TC-1030-11: the Home Assistant tile, compose, seeded block and postInstall.
func TestHomeAssistantSSO_TC_1030_11(t *testing.T) {
	l := loadTile(t, "home-assistant")
	assertRequires(t, l.Tile, "tile.sso")
	want := tileschema.SSO{ClaimShape: "role", Delivery: "manual", Client: "public", PKCE: true, URLs: "request",
		RedirectPaths: []string{"/auth/oidc/callback"}, Scopes: []string{"openid", "profile"},
		Role: &tileschema.SSORole{Claim: "roles", Shape: "list"}, AccountKey: "sub",
		LocalCredentials: []string{"Home Assistant passwords", "long-lived access tokens"}}
	if l.Tile.SSO == nil || !reflect.DeepEqual(*l.Tile.SSO, want) {
		t.Fatalf("sso = %+v, want %+v", l.Tile.SSO, want)
	}
	if err := tileschema.ValidateTile(l.Tile); err != nil {
		t.Errorf("ValidateTile: %v", err)
	}
	assertCAMountedOnlyOn(t, l.Compose, "home-assistant")
	env := parseCompose(t, l.Compose).Services["home-assistant"].Environment
	for _, k := range []string{tileschema.PlatformClientIDKey, tileschema.PlatformDiscoveryURLKey} {
		if env[k] != "${"+k+"}" {
			t.Errorf("home-assistant %s = %q, want ${%s}", k, env[k], k)
		}
	}

	// The two original steps are v38's, byte for byte; the new one follows.
	script, old := haSeed(t, l.Compose), haSeed(t, readV38(t, "home-assistant"))
	if !strings.HasPrefix(script, old) {
		t.Error("the seed's first two steps are not byte-identical to v38's")
	}

	block := seedSignInBlock(t, script)
	if strings.Contains(block, "$") {
		t.Error("the appended block contains a $, which Compose would interpolate")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(block), &doc); err != nil {
		t.Fatalf("the appended block is not YAML: %v", err)
	}
	var cfg struct {
		AuthOIDC struct {
			ClientID     yaml.Node `yaml:"client_id"`
			DiscoveryURL yaml.Node `yaml:"discovery_url"`
			Features     map[string]any
			Claims       map[string]string
			Roles        map[string]string
			Network      map[string]string
			Rest         map[string]any `yaml:",inline"`
		} `yaml:"auth_oidc"`
	}
	if err := doc.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	a := cfg.AuthOIDC
	for _, tc := range []struct {
		n    yaml.Node
		name string
	}{{a.ClientID, tileschema.PlatformClientIDKey}, {a.DiscoveryURL, tileschema.PlatformDiscoveryURLKey}} {
		fields := strings.Fields(tc.n.Value)
		if tc.n.Tag != "!env_var" || len(fields) != 2 || fields[0] != tc.name {
			t.Errorf("want !env_var %s <default>, got %s %q", tc.name, tc.n.Tag, tc.n.Value)
		}
	}
	if a.Network["tls_ca_path"] != caTarget {
		t.Errorf("network.tls_ca_path = %q, want the mount target %s", a.Network["tls_ca_path"], caTarget)
	}
	if a.Features["include_groups_scope"] != false || a.Features["force_https"] != true {
		t.Errorf("features = %v, want include_groups_scope false and force_https true", a.Features)
	}
	if _, ok := a.Features["automatic_user_linking"]; ok {
		t.Error("the block sets automatic_user_linking")
	}
	if a.Claims["groups"] != l.Tile.SSO.Role.Claim {
		t.Errorf("claims.groups = %q, want sso.role.claim %q", a.Claims["groups"], l.Tile.SSO.Role.Claim)
	}
	if !reflect.DeepEqual(a.Roles, map[string]string{"user": "user", "admin": "admin"}) {
		t.Errorf("roles = %v, want {user: user, admin: admin}", a.Roles)
	}
	if len(a.Rest) != 0 {
		t.Errorf("the block sets other keys: %v", a.Rest)
	}

	// The marker, written only after the append.
	_, after, ok := strings.Cut(script, seedSignInBlock(t, script)+"YAML\n")
	if !ok || !strings.Contains(after, ": > "+seedMarker+"\n") {
		t.Errorf("the seed does not write %s after the append", seedMarker)
	}

	pi := l.Tile.PostInstall
	for _, bad := range []string{"auth_oidc", "client_id", "discovery_url", "!env_var", "{", "\n", "RASPUTIN_PLATFORM_"} {
		if strings.Contains(pi, bad) {
			t.Errorf("postInstall holds %q, YAML or a value to copy (F-1030-06)", bad)
		}
	}
	for _, want := range []string{
		`"OpenID Connect/SSO Authentication"`, "Marketplace", "restart Home Assistant",
		"the sign-in address and client id shown in this app's drawer are already in place", "nothing needs pasting", // F-1030-11
		"Signing in with Rasputin creates a new Home Assistant user", "onboarding account stays a separate user", // F-1030-13
		"signs in with its password",
	} {
		if !strings.Contains(pi, want) {
			t.Errorf("postInstall lacks %q: %q", want, pi)
		}
	}
	assertNoBackendNames(t, pi)
}

// TC-1030-12: one claim shape per app (Bryce 2026-12-21).
func TestSSOTilesDeclareOneClaimShape_TC_1030_12(t *testing.T) {
	for _, id := range []string{"vaultwarden", "immich", "home-assistant"} {
		s := loadTile(t, id).Tile.SSO
		if s == nil || s.ClaimShape != tileschema.SSOClaimShapeRole || s.GroupsShape() {
			t.Errorf("%s: sso = %+v, want claimShape role", id, s)
		}
	}
	tile := loadTile(t, "immich").Tile
	s := *tile.SSO
	s.ClaimShape = tileschema.SSOClaimShapeGroups
	tile.SSO = &s
	err := tileschema.ValidateTile(tile)
	if err == nil || !strings.Contains(err.Error(), "never both") {
		t.Errorf("an Immich copy declaring groups with its role kept: got %v, want the \"never both\" refusal", err)
	}
}

// TC-1030-13: the pin the sign-in tiles need. VERSION is checked by
// TestBuildBundle_SSOCheckLeavesOtherTilesAlone_TC_1030_06.
func TestTileschemaPin_TC_1030_13(t *testing.T) {
	b, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\n\tgithub.com/geekdojo/rasputin-control-plane/tileschema v1.9.0\n") {
		t.Error("go.mod does not require tileschema v1.9.0")
	}
}
