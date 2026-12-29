package corpus

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// ssoTileJSON is a valid sign-in tile: a public client with manual delivery,
// which needs no secret.
const ssoTileJSON = `{"id":"%s","name":"S","tagline":"t","description":"d",
      "collection":"essentials","arch":"both","exposureDefault":"lan-only",
      "ramFloorMB":256,"requires":["tile.web-port","tile.sso"],
      "ports":[{"name":"web","container":80,"published":8080,"web":true}],
      "sso":{"claimShape":"role","delivery":"manual","client":"public","pkce":true,
        "urls":"request","redirectPaths":["/cb"],"accountKey":"sub"}}`

// caStack is validStack with the CA config declared and the given configs
// list on the app service ("" for none).
func caStack(serviceConfigs string) string {
	return validStack + serviceConfigs + "configs:\n  rasputin_ca:\n    environment: " + tileschema.PlatformCAPEMKey + "\n"
}

// TC-1030-04: an sso tile whose compose has no CA config is refused by the
// publish path, naming the tile and the platform value, with no bundle.
func TestBuildBundle_RefusesSSOTileWithoutCA_TC_1030_04(t *testing.T) {
	root := t.TempDir()
	writeTile(t, root, "signin", fmt.Sprintf(ssoTileJSON, "signin"), validStack)

	b, err := BuildBundle(root, 1, "2026-08-20T00:00:00Z", "")
	if err == nil {
		t.Fatal("an sso tile without the CA config must not publish")
	}
	for _, want := range []string{`tile "signin"`, tileschema.PlatformCAPEMKey} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not mention %q: %v", want, err)
		}
	}
	if b.Tiles != nil {
		t.Errorf("a refused build returned %d tiles to publish", len(b.Tiles))
	}
}

// TC-1030-05: the CA mounted writable, declared but mounted nowhere, or with
// a mode that does not parse, is refused, each with its own message.
func TestBuildBundle_RefusesABadCAMount_TC_1030_05(t *testing.T) {
	for _, tc := range []struct {
		name, configs, want string
	}{
		{"writable", "    configs:\n      - source: rasputin_ca\n        mode: 0644\n", "0644"},
		{"unmounted", "", "mounted into no service"},
		{"unparseable", "    configs:\n      - source: rasputin_ca\n        mode: \"abc\"\n", `tile "signin": parse compose configs:`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTile(t, root, "signin", fmt.Sprintf(ssoTileJSON, "signin"), caStack(tc.configs))
			b, err := BuildBundle(root, 1, "2026-08-20T00:00:00Z", "")
			if err == nil {
				t.Fatal("want a refusal")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal does not mention %q: %v", tc.want, err)
			}
			if tc.name == "unparseable" && !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("refusal does not start with %q: %v", tc.want, err)
			}
			if b.Tiles != nil {
				t.Errorf("a refused build returned %d tiles to publish", len(b.Tiles))
			}
		})
	}

	// And the same tile publishes once the CA is mounted read-only, so the
	// refusals above are for the mount and nothing else.
	root := t.TempDir()
	writeTile(t, root, "signin", fmt.Sprintf(ssoTileJSON, "signin"),
		caStack("    configs:\n      - source: rasputin_ca\n        target: /etc/rasputin/ca.pem\n        mode: 0444\n"))
	if _, err := BuildBundle(root, 1, "2026-08-20T00:00:00Z", ""); err != nil {
		t.Fatalf("an sso tile with the CA mounted read-only must publish: %v", err)
	}
}

// TC-1030-06: a tile without sign-in and without configs publishes unchanged,
// and the shipped corpus publishes as the version in VERSION: 39,
// the first with sign-in, or later. The CI version job makes each change raise it.
// TestBuildBundle_IsDeterministic covers the byte-identical rebuild.
func TestBuildBundle_SSOCheckLeavesOtherTilesAlone_TC_1030_06(t *testing.T) {
	root := t.TempDir()
	writeTile(t, root, "plain", fmt.Sprintf(literalTileJSON, "plain"), validStack)
	b, err := BuildBundle(root, 1, "2026-08-20T00:00:00Z", "")
	if err != nil {
		t.Fatalf("a tile without sign-in must publish: %v", err)
	}
	if len(b.Tiles) != 1 || b.Tiles[0].Compose != validStack {
		t.Errorf("the tile did not publish unchanged: %+v", b.Tiles)
	}

	raw, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	version, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || version < 39 {
		t.Fatalf("VERSION = %q, want 39 or later", raw)
	}
	got, err := tileschema.ParseBundle(encodeCorpus(t, shippedCorpus, version))
	if err != nil {
		t.Fatalf("the shipped corpus does not publish: %v", err)
	}
	if got.Version != version {
		t.Errorf("published version %d, want VERSION's %d", got.Version, version)
	}
}
