package main

import (
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-app-catalog/internal/compose"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// ssoTile is a valid sign-in tile: a public client with manual delivery.
func ssoTile(id string) tileschema.Tile {
	t := baseTile(id)
	t.Requires = []string{tileschema.CapabilityWebPort, tileschema.CapabilitySSO}
	t.SSO = &tileschema.SSO{ClaimShape: tileschema.SSOClaimShapeRole, Delivery: "manual", Client: "public",
		PKCE: true, URLs: "request", RedirectPaths: []string{"/cb"}, AccountKey: "sub"}
	return t
}

const ssoStack = `services:
  app:
    image: ghcr.io/example/app@` + testDigest + `
    ports:
      - "127.0.0.1:8080:80"
`

// TC-1030-07: tilelint gives the publish path's CA refusal word for word, and
// a configs parse error as its own problem.
func TestLint_SSOTileWithoutCA_TC_1030_07(t *testing.T) {
	root := t.TempDir()
	tile := ssoTile("signin")
	writeTile(t, root, "signin", tile, ssoStack)

	configs, err := compose.Configs([]byte(ssoStack))
	if err != nil {
		t.Fatal(err)
	}
	tile.ComposeYAML = ssoStack
	want := tileschema.ValidateSSOCAConfig(tile, configs)
	if want == nil {
		t.Fatal("fixture must fail the CA check")
	}
	problems, _, _ := checkTile(root, "signin", false)
	if len(problems) != 1 || problems[0] != want.Error() {
		t.Fatalf("problems = %q, want exactly %q", problems, want.Error())
	}

	writeTile(t, root, "badmode", ssoTile("badmode"), ssoStack+
		"    configs:\n      - source: rasputin_ca\n        mode: \"abc\"\nconfigs:\n  rasputin_ca:\n    environment: RASPUTIN_PLATFORM_CA_PEM\n")
	problems, _, _ = checkTile(root, "badmode", false)
	if len(problems) != 1 || !strings.HasPrefix(problems[0], "parse compose configs:") {
		t.Fatalf("problems = %q, want one starting \"parse compose configs:\"", problems)
	}
}
