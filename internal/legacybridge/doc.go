// Package legacybridge holds the tests of the one-shot bridge services in the
// romm and immich tiles (romm-db-bridge, immich-db-bridge). It has no code of
// its own: the bridges are shell inside the tile composes.
// It also holds the karakeep test that its database lives in its volume, and
// the vaultwarden tests that sign-ups are closed and the first account comes
// through the admin page invite (#552).
//
// Both databases apply their password only when they first create their data
// directory, so an install upgraded from a catalog version that shipped
// published passwords keeps them. On every deploy the bridge checks whether the
// app's account already logs in with the platform's value; if not, it logs in
// with the published legacy value and changes the passwords to the platform's.
//
// Two kinds of test live here:
//
//   - Unit tests, run by `go test ./...` on every pull request. They check the
//     compose text: which values are tokens, where the legacy values may
//     appear, the bridge's shape, and the R4 row in EXCEPTIONS.md.
//
//   - Functional tests, behind the `functional` build tag. They read the real
//     tile composes, replace each token with the Compose interpolation
//     reference the control plane sends, and drive `docker compose` against
//     the pinned images: fresh install, upgrade from the published passwords,
//     re-deploy, compose stop/start with a pre-upgrade copy of the database
//     restored, revert to the previous compose and recovery by upgrading
//     again, a database on unknown passwords, and a database that never
//     answers. A karakeep test checks its database lands in its volume and
//     survives a container recreate (#885). The vaultwarden tests bring up a
//     fresh install, with and without the owner's admin token, and an upgrade
//     from the catalog v32 compose with an account and an item in it, and an
//     upgrade from the frozen catalog v38 compose (testdata), after which the
//     old refresh token is refused and the account logs in afresh.
//     Every compose call carries the platform values with sign-in off and a
//     test CA, and the sign-in tiles' CA mount is checked in the container.
//     The Home Assistant tests run the shipped config seed on an empty volume,
//     on v38 volumes with owner edits and on a volume whose sign-in block was
//     removed, then Home Assistant's own check_config.
//     The CouchDB test installs with a short punctuated password, rotates
//     to one containing special characters and verifies the shipped probe,
//     rejection of anonymous and old credentials, and database persistence.
//     The tests require a running Docker daemon and the registries. Run
//     them from the repository root with
//
//     go test -tags functional ./internal/legacybridge/
//
//     CI runs them in the lint workflow's arch job on main, weekly and on
//     candidate commits pushed to a PR labeled needs-bench.
//
// What they do not prove: the control plane's resolve, store and push of the
// values, the agent's handling of the bridge's exit, and the karakeep keys.
package legacybridge
