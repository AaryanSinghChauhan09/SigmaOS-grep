# SigmaOS-grep Component Wiki

Pattern search: grep/egrep/fgrep/rgrep with -i -n -v -r -l -c -w -x -A -B -C -F

## Overview

SigmaOS-grep is a SigmaOS component. **Language:** rust · **Tier:** 3 · **Stability:** beta

**Provides:** `sigmaos-grep`, `sigmaos-egrep`, `sigmaos-fgrep`, `sigmaos-rgrep`

**Depends on:** (none)

**License:** GPL-3.0-or-later · **Maturity:** Implemented

**Test evidence:** cargo test

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** runtime integration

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

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
