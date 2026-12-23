# SigmaOS-grep Wiki

Welcome to the SigmaOS-grep documentation.

Pattern search: grep/egrep/fgrep/rgrep with -i -n -v -r -l -c -w -x -A -B -C -F.

## Pages

- [grep_Wiki](grep_Wiki.md)

## Quick links

- [README](../README.md) — quick-start and usage
- [COMPONENT.toml](../COMPONENT.toml) — SigmaOS component metadata
- [STATUS.md](../STATUS.md) — component status and agent notes

## Debian-Track Readiness (Debian/Mint-style stability)

`sigmaos-grep` must remain a faithful pattern-search tool for Debian-track systems:

- [ ] Signed `.deb` publish into `trixie-sigmaos` via `SigmaOS-pkgs-deb/scripts/publish-deb.sh` (maintainer GPG key `SIGMAOS_DEB_SIGN_KEY` from CI secrets).
- [ ] Repo served over HTTPS at `SIGMAOS_DEB_REPO_URL`; referenced when building the Debian live image.
- [ ] Installed-system verification on clean trixie: `apt install sigmaos-grep`; `piuparts` install/upgrade and `autopkgtest` smoke green in CI.
- [ ] grep behavior matches Debian `grep` (flags, exit codes, regex semantics) on Debian point releases.

## Maintenance & R&D (Debian-like stability)

- Track Debian `grep` stable releases and backport safe search semantics compatible with SigmaOS identity.
- Maintain a compatibility matrix: every grep flag/option vs. Debian reference behavior, with exit-code fidelity notes.
- Regression watch: run grep tests on every Debian point release in CI; record results in `wiki/Regression-matrix.md`.
- Research: reproducible grep binary builds for bit-identical output across rebuilds.
