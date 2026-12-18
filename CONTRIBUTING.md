# Contributing

Fleet is pre-release, and its relay is being rewritten (see `README.md`), so large changes are best discussed in an
issue first.

- **Checks:** a pull request must pass CI: the Go agent (`go vet`, `go test`), the relay and dashboard tests and
  build, offload's tests, the Swift type-check, and the secret scan.
- **Tests with the change:** new behaviour comes with tests at the layer it changes. Changes that cross the relay
  and the agent are covered by `agent/internal/offload/seam_test.go`, which runs both.
- **offload:** after changing `offload/`, commit it, then set `OffloadTree` in
  `agent/internal/offload/fleetsteps.go` to `git rev-parse HEAD:offload`; the tests check that they match.
- **Dashboard:** Vue 3 with `<script setup>`, Tailwind utilities, and colours from CSS custom properties
  (`var(--color-…)`), never palette names or hex values.
- **Secrets:** never commit one. Made-up test values that look like secrets go in `.gitleaks.toml`, by exact place.
- **Security problems:** see `SECURITY.md`.

By contributing you agree that your contribution is licensed under the Apache License 2.0 (`LICENSE`).
