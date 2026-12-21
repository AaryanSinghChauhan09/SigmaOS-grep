# SigmaOS-grep

Pattern search for SigmaOS — a single-binary `grep`-class tool with
regex matching, context controls, and recursive directory search.

- **Category:** Base / POSIX tools
- **Language:** Rust
- **Provides:** `sigmaos-grep`

## CLI

```
sigmaos-grep [options] PATTERN [FILE|DIR]...
  (no files: read stdin)

  -i           ignore case          -v   invert match
  -n           line numbers         -o   only matching
  -l           files with matches   -c   count only
  -w           whole word           -x   whole line
  -F           fixed string         -r/-R recursive
  -A N         after-context        -B N before-context  -C N both
  -h           no filename          --hidden include dotfiles
```

Unknown options exit 2 with usage on stderr; `--help`/`-h` prints usage
to stdout. With no file arguments the pattern is applied to stdin.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Part of the SigmaOS multi-repository component ecosystem.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-coreutils](https://github.com/AaryanSinghChauhan09/SigmaOS-coreutils) — core text/file tools
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
