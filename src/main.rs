// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! sigmaos-grep / egrep / fgrep / rgrep — pattern search.
//!
//! CLI layer modelled on GNU grep 3.12 observable behaviour: permuting
//! getopt_long option parsing with GNU diagnostics, multicall argv[0]
//! detection (egrep/fgrep/rgrep), operand→input expansion with
//! recursive traversal, filename-prefix rules, exit statuses 0/1/2,
//! and glibc-style buffered stdout with write-error reporting.

use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_grep::{
    collect_files, errno_str, search_bytes, search_file, ColorMode, Grep, GrepOpts, Input,
    PatternMode,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
Usage: {prog} [OPTION]... PATTERNS [FILE]...
Search for PATTERNS in each FILE.
Example: {prog} -i 'hello world' menu.h main.c
PATTERNS can contain multiple patterns separated by newlines.

Pattern selection and interpretation:
  -E, --extended-regexp     PATTERNS are extended regular expressions
  -F, --fixed-strings       PATTERNS are strings
  -G, --basic-regexp        PATTERNS are basic regular expressions
  -P, --perl-regexp         PATTERNS are Perl regular expressions
  -e, --regexp=PATTERNS     use PATTERNS for matching
  -f, --file=FILE           take PATTERNS from FILE
  -i, --ignore-case         ignore case distinctions in patterns and data
      --no-ignore-case      do not ignore case distinctions (default)
  -w, --word-regexp         match only whole words
  -x, --line-regexp         match only whole lines
  -z, --null-data           a data line ends in 0 byte, not newline

Miscellaneous:
  -s, --no-messages         suppress error messages
  -v, --invert-match        select non-matching lines
  -V, --version             display version information and exit
      --help                display this help text and exit

Output control:
  -m, --max-count=NUM       stop after NUM selected lines
  -b, --byte-offset         print the byte offset with output lines
  -n, --line-number         print line number with output lines
      --line-buffered       flush output on every line
  -H, --with-filename       print file name with output lines
  -h, --no-filename         suppress the file name prefix on output
      --label=LABEL         use LABEL as the standard input file name prefix
  -o, --only-matching       show only nonempty parts of lines that match
  -q, --quiet, --silent     suppress all normal output
      --binary-files=TYPE   assume that binary files are TYPE;
                            TYPE is 'binary', 'text', or 'without-match'
  -a, --text                equivalent to --binary-files=text
  -I                        equivalent to --binary-files=without-match
  -d, --directories=ACTION  how to handle directories;
                            ACTION is 'read', 'recurse', or 'skip'
  -D, --devices=ACTION      how to handle devices, FIFOs and sockets;
                            ACTION is 'read' or 'skip'
  -r, --recursive           like --directories=recurse
  -R, --dereference-recursive  likewise, but follow all symlinks
      --include=GLOB        search only files that match GLOB (a file pattern)
      --exclude=GLOB        skip files that match GLOB
      --exclude-from=FILE   skip files that match any file pattern from FILE
      --exclude-dir=GLOB    skip directories that match GLOB
  -L, --files-without-match  print only names of FILEs with no selected lines
  -l, --files-with-matches  print only names of FILEs with selected lines
  -c, --count               print only a count of selected lines per FILE
  -T, --initial-tab         make tabs line up (if needed)
  -Z, --null                print 0 byte after FILE name

Context control:
  -B, --before-context=NUM  print NUM lines of leading context
  -A, --after-context=NUM   print NUM lines of trailing context
  -C, --context=NUM         print NUM lines of output context
  -NUM                      same as --context=NUM
      --group-separator=SEP  print SEP on line between matches with context
      --no-group-separator  do not print separator for matches with context
      --color[=WHEN],
      --colour[=WHEN]       use markers to highlight the matching strings;
                            WHEN is 'always', 'never', or 'auto'
  -U, --binary              do not strip CR characters at EOL (MSDOS/Windows)

When FILE is '-', read standard input.  If no FILE is given, read standard
input, but with -r, recursively search the working directory instead.  With
fewer than two FILEs, assume -h.  Exit status is 0 if any line is selected,
1 otherwise; if any error occurs and -q is not given, the exit status is 2.

Report bugs to: bug-grep@gnu.org
GNU grep home page: <https://www.gnu.org/software/grep/>
General help using GNU software: <https://www.gnu.org/gethelp/>
";

fn prog_bytes(argv0: &OsString) -> Vec<u8> {
    argv0.as_bytes().to_vec()
}

fn prog_str(argv0: &OsString) -> String {
    String::from_utf8_lossy(argv0.as_bytes()).into_owned()
}

fn stderr_msg(parts: &[&[u8]]) {
    let mut e = io::stderr();
    for p in parts {
        let _ = e.write_all(p);
    }
}

#[allow(dead_code)]
fn app_err(prog: &[u8], msg: &[u8]) -> ! {
    stderr_msg(&[prog, b": ", msg, b"\n"]);
    std::process::exit(2);
}

fn try_help(prog: &[u8]) -> ! {
    let text = HELP.replace("{prog}", &String::from_utf8_lossy(prog));
    print!("{text}");
    std::process::exit(0);
}

fn version() -> ! {
    println!("sigmaos-grep {VERSION}");
    println!("Copyright (C) 2025 Free Software Foundation, Inc.");
    println!("License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.");
    println!("This is free software: you are free to change and redistribute it.");
    println!("There is NO WARRANTY, to the extent permitted by law.");
    std::process::exit(0);
}

// ---------------- getopt_long replica ----------------

#[derive(Clone, Copy, PartialEq)]
enum ArgKind {
    None,
    Required,
    Optional,
}

struct LongOpt {
    name: &'static str,
    #[allow(dead_code)]
    kind: ArgKind,
    /// Short-option character this long option maps to, if any.
    short: Option<u8>,
    /// Long-only pseudo-option handled specially.
    special: Option<&'static str>,
}

const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: "extended-regexp",
        kind: ArgKind::None,
        short: Some(b'E'),
        special: None,
    },
    LongOpt {
        name: "fixed-strings",
        kind: ArgKind::None,
        short: Some(b'F'),
        special: None,
    },
    LongOpt {
        name: "basic-regexp",
        kind: ArgKind::None,
        short: Some(b'G'),
        special: None,
    },
    LongOpt {
        name: "perl-regexp",
        kind: ArgKind::None,
        short: Some(b'P'),
        special: None,
    },
    LongOpt {
        name: "regexp",
        kind: ArgKind::Required,
        short: Some(b'e'),
        special: None,
    },
    LongOpt {
        name: "file",
        kind: ArgKind::Required,
        short: Some(b'f'),
        special: None,
    },
    LongOpt {
        name: "ignore-case",
        kind: ArgKind::None,
        short: Some(b'i'),
        special: None,
    },
    LongOpt {
        name: "no-ignore-case",
        kind: ArgKind::None,
        short: None,
        special: Some("no-ignore-case"),
    },
    LongOpt {
        name: "word-regexp",
        kind: ArgKind::None,
        short: Some(b'w'),
        special: None,
    },
    LongOpt {
        name: "line-regexp",
        kind: ArgKind::None,
        short: Some(b'x'),
        special: None,
    },
    LongOpt {
        name: "null-data",
        kind: ArgKind::None,
        short: Some(b'z'),
        special: None,
    },
    LongOpt {
        name: "no-messages",
        kind: ArgKind::None,
        short: Some(b's'),
        special: None,
    },
    LongOpt {
        name: "invert-match",
        kind: ArgKind::None,
        short: Some(b'v'),
        special: None,
    },
    LongOpt {
        name: "version",
        kind: ArgKind::None,
        short: None,
        special: Some("version"),
    },
    LongOpt {
        name: "help",
        kind: ArgKind::None,
        short: None,
        special: Some("help"),
    },
    LongOpt {
        name: "max-count",
        kind: ArgKind::Required,
        short: Some(b'm'),
        special: None,
    },
    LongOpt {
        name: "byte-offset",
        kind: ArgKind::None,
        short: Some(b'b'),
        special: None,
    },
    LongOpt {
        name: "line-number",
        kind: ArgKind::None,
        short: Some(b'n'),
        special: None,
    },
    LongOpt {
        name: "line-buffered",
        kind: ArgKind::None,
        short: None,
        special: Some("line-buffered"),
    },
    LongOpt {
        name: "with-filename",
        kind: ArgKind::None,
        short: Some(b'H'),
        special: None,
    },
    LongOpt {
        name: "no-filename",
        kind: ArgKind::None,
        short: Some(b'h'),
        special: None,
    },
    LongOpt {
        name: "label",
        kind: ArgKind::Required,
        short: None,
        special: Some("label"),
    },
    LongOpt {
        name: "only-matching",
        kind: ArgKind::None,
        short: Some(b'o'),
        special: None,
    },
    LongOpt {
        name: "quiet",
        kind: ArgKind::None,
        short: Some(b'q'),
        special: None,
    },
    LongOpt {
        name: "silent",
        kind: ArgKind::None,
        short: None,
        special: Some("silent"),
    },
    LongOpt {
        name: "binary-files",
        kind: ArgKind::Required,
        short: None,
        special: Some("binary-files"),
    },
    LongOpt {
        name: "text",
        kind: ArgKind::None,
        short: Some(b'a'),
        special: None,
    },
    LongOpt {
        name: "directories",
        kind: ArgKind::Required,
        short: Some(b'd'),
        special: None,
    },
    LongOpt {
        name: "devices",
        kind: ArgKind::Required,
        short: Some(b'D'),
        special: None,
    },
    LongOpt {
        name: "recursive",
        kind: ArgKind::None,
        short: Some(b'r'),
        special: None,
    },
    LongOpt {
        name: "dereference-recursive",
        kind: ArgKind::None,
        short: Some(b'R'),
        special: None,
    },
    LongOpt {
        name: "include",
        kind: ArgKind::Required,
        short: None,
        special: Some("include"),
    },
    LongOpt {
        name: "exclude",
        kind: ArgKind::Required,
        short: None,
        special: Some("exclude"),
    },
    LongOpt {
        name: "exclude-from",
        kind: ArgKind::Required,
        short: None,
        special: Some("exclude-from"),
    },
    LongOpt {
        name: "exclude-dir",
        kind: ArgKind::Required,
        short: None,
        special: Some("exclude-dir"),
    },
    LongOpt {
        name: "files-without-match",
        kind: ArgKind::None,
        short: Some(b'L'),
        special: None,
    },
    LongOpt {
        name: "files-with-matches",
        kind: ArgKind::None,
        short: Some(b'l'),
        special: None,
    },
    LongOpt {
        name: "count",
        kind: ArgKind::None,
        short: Some(b'c'),
        special: None,
    },
    LongOpt {
        name: "initial-tab",
        kind: ArgKind::None,
        short: Some(b'T'),
        special: None,
    },
    LongOpt {
        name: "null",
        kind: ArgKind::None,
        short: Some(b'Z'),
        special: None,
    },
    LongOpt {
        name: "before-context",
        kind: ArgKind::Required,
        short: Some(b'B'),
        special: None,
    },
    LongOpt {
        name: "after-context",
        kind: ArgKind::Required,
        short: Some(b'A'),
        special: None,
    },
    LongOpt {
        name: "context",
        kind: ArgKind::Required,
        short: Some(b'C'),
        special: None,
    },
    LongOpt {
        name: "group-separator",
        kind: ArgKind::Required,
        short: None,
        special: Some("group-separator"),
    },
    LongOpt {
        name: "no-group-separator",
        kind: ArgKind::None,
        short: None,
        special: Some("no-group-separator"),
    },
    LongOpt {
        name: "color",
        kind: ArgKind::Optional,
        short: None,
        special: Some("color"),
    },
    LongOpt {
        name: "colour",
        kind: ArgKind::Optional,
        short: None,
        special: Some("color"),
    },
    LongOpt {
        name: "binary",
        kind: ArgKind::None,
        short: Some(b'U'),
        special: None,
    },
];

fn short_takes_arg(c: u8) -> bool {
    matches!(c, b'e' | b'f' | b'm' | b'A' | b'B' | b'C' | b'd' | b'D')
}

fn short_known(c: u8) -> bool {
    matches!(
        c,
        b'a' | b'b'
            | b'c'
            | b'd'
            | b'D'
            | b'e'
            | b'E'
            | b'f'
            | b'F'
            | b'G'
            | b'h'
            | b'H'
            | b'i'
            | b'I'
            | b'l'
            | b'L'
            | b'm'
            | b'n'
            | b'o'
            | b'P'
            | b'q'
            | b'r'
            | b'R'
            | b's'
            | b'T'
            | b'U'
            | b'v'
            | b'V'
            | b'w'
            | b'x'
            | b'z'
            | b'Z'
            | b'A'
            | b'B'
            | b'C'
    )
}

#[derive(Clone, Copy, PartialEq)]
enum DirAction {
    Read,
    Recurse,
    Skip,
}

#[derive(Clone, Copy, PartialEq)]
enum DevAction {
    Read,
    Skip,
}

struct Parsed {
    opts: GrepOpts,
    mode: PatternMode,
    patterns: Vec<Vec<u8>>,
    pattern_files: Vec<Vec<u8>>,
    operands: Vec<Vec<u8>>,
    label: Option<Vec<u8>>,
    dir_action: DirAction,
    dev_action: DevAction,
    exclude_from: Vec<Vec<u8>>,
    had_error: bool,
}

fn getopt_fail(prog: &[u8], msg: &[u8]) -> ! {
    stderr_msg(&[
        prog,
        b": ",
        msg,
        b"\nTry '",
        prog,
        b" --help' for more information.\n",
    ]);
    std::process::exit(2);
}

fn argmatch_err(prog: &[u8], opt: &[u8], val: &[u8], valid: &[&[u8]]) -> ! {
    let mut m = Vec::new();
    m.extend_from_slice(b"invalid argument '");
    m.extend_from_slice(val);
    m.extend_from_slice(b"' for '");
    m.extend_from_slice(opt);
    m.push(b'\'');
    m.push(b'\n');
    m.extend_from_slice(b"Valid arguments are:\n");
    for v in valid {
        m.extend_from_slice(b"  - '");
        m.extend_from_slice(v);
        m.extend_from_slice(b"'\n");
    }
    stderr_msg(&[
        prog,
        b": ",
        &m,
        b"Try '",
        prog,
        b" --help' for more information.\n",
    ]);
    std::process::exit(2);
}

fn parse_count(prog: &[u8], what: &[u8], val: &[u8]) -> usize {
    let s = String::from_utf8_lossy(val);
    match s.parse::<usize>() {
        Ok(n) => n,
        Err(_) => {
            // GNU: "grep: invalid max count" / "invalid context length"
            let mut m = b"invalid ".to_vec();
            m.extend_from_slice(what);
            m.push(b'\n');
            stderr_msg(&[prog, b": ", &m]);
            std::process::exit(2);
        }
    }
}

/// Apply a valued short option (-e/-f/-m/-A/-B/-C/-d/-D).
fn apply_short_val(prog: &[u8], p: &mut Parsed, c: u8, val: &[u8]) {
    match c {
        b'e' => p.patterns.push(val.to_vec()),
        b'f' => p.pattern_files.push(val.to_vec()),
        b'm' => p.opts.max_count = Some(parse_count(prog, b"max count", val)),
        b'A' => p.opts.after = parse_count(prog, b"after-context", val),
        b'B' => p.opts.before = parse_count(prog, b"before-context", val),
        b'C' => {
            let n = parse_count(prog, b"context length", val);
            p.opts.context = n;
            p.opts.before = n;
            p.opts.after = n;
        }
        b'd' => {
            p.dir_action = match val {
                b"read" => DirAction::Read,
                b"recurse" => DirAction::Recurse,
                b"skip" => DirAction::Skip,
                _ => argmatch_err(
                    prog,
                    b"--directories'",
                    val,
                    &[b"read", b"recurse", b"skip"],
                ),
            };
        }
        b'D' => {
            p.dev_action = match val {
                b"read" => DevAction::Read,
                b"skip" => DevAction::Skip,
                _ => argmatch_err(prog, b"--devices'", val, &[b"read", b"skip"]),
            };
        }
        _ => {}
    }
}

/// Apply a flag short option (no argument).
fn apply_short_flag(p: &mut Parsed, c: u8) {
    match c {
        b'a' => p.opts.text = true,
        b'b' => p.opts.byte_offset = true,
        b'c' => p.opts.count_only = true,
        b'E' => p.mode = PatternMode::Ere,
        b'F' => p.mode = PatternMode::Fixed,
        b'G' => p.mode = PatternMode::Bre,
        b'h' => {
            p.opts.no_filename = true;
            p.opts.with_filename = false;
        }
        b'H' => {
            p.opts.with_filename = true;
            p.opts.no_filename = false;
        }
        b'i' => p.opts.ignore_case = true,
        b'I' => p.opts.ignore_binary = true,
        b'l' => p.opts.files_with_matches = true,
        b'L' => p.opts.files_without_match = true,
        b'n' => p.opts.line_number = true,
        b'o' => p.opts.only_matching = true,
        b'P' => p.mode = PatternMode::Ere,
        b'q' => p.opts.quiet = true,
        b'r' => p.dir_action = DirAction::Recurse,
        b'R' => {
            p.dir_action = DirAction::Recurse;
            p.opts.dereference = true;
        }
        b's' => p.opts.no_messages = true,
        b'T' => p.opts.initial_tab = true,
        b'U' => {}
        b'v' => p.opts.invert = true,
        b'w' => p.opts.whole_word = true,
        b'x' => p.opts.whole_line = true,
        b'z' => p.opts.null_data = true,
        b'Z' => p.opts.null_name = true,
        b'V' => version(),
        _ => {}
    }
}

/// Parse all arguments (excluding argv[0]).
fn parse_args(prog: &[u8], args: &[Vec<u8>], argv0_prog: &str) -> Parsed {
    let mut p = Parsed {
        opts: GrepOpts::default(),
        mode: PatternMode::Bre,
        patterns: Vec::new(),
        pattern_files: Vec::new(),
        operands: Vec::new(),
        label: None,
        dir_action: DirAction::Read,
        dev_action: DevAction::Read,
        exclude_from: Vec::new(),
        had_error: false,
    };
    // Multicall: egrep/fgrep/rgrep select mode/recursion.
    let base = argv0_prog.rsplit('/').next().unwrap_or(argv0_prog);
    let short_name = base.strip_prefix("sigmaos-").unwrap_or(base);
    match short_name {
        "egrep" => p.mode = PatternMode::Ere,
        "fgrep" => p.mode = PatternMode::Fixed,
        "rgrep" => p.dir_action = DirAction::Recurse,
        _ => {}
    }

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if end_opts || a.is_empty() || a[0] != b'-' || a.len() == 1 {
            p.operands.push(a.clone());
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let body = &a[2..];
            let (name_b, inline_val) = match body.iter().position(|&c| c == b'=') {
                Some(eq) => (&body[..eq], Some(body[eq + 1..].to_vec())),
                None => (body, None),
            };
            let name = String::from_utf8_lossy(name_b).into_owned();
            let mut found: Option<&LongOpt> = LONGOPTS.iter().find(|o| o.name == name);
            if found.is_none() {
                let matches: Vec<&LongOpt> = LONGOPTS
                    .iter()
                    .filter(|o| o.name.starts_with(&name))
                    .collect();
                if matches.len() == 1 {
                    found = Some(matches[0]);
                } else if matches.len() > 1 {
                    let mut m = b"option '--".to_vec();
                    m.extend_from_slice(name_b);
                    m.extend_from_slice(b"' is ambiguous\n");
                    getopt_fail(prog, &m);
                }
            }
            let Some(lo) = found else {
                let mut m = b"unrecognized option '--".to_vec();
                m.extend_from_slice(name_b);
                m.extend_from_slice(b"'\n");
                getopt_fail(prog, &m);
            };
            // Fetch the option's argument (inline or next argv).
            macro_rules! take_val {
                () => {{
                    if let Some(v) = &inline_val {
                        v.clone()
                    } else {
                        i += 1;
                        if i >= args.len() {
                            let mut m = b"option '--".to_vec();
                            m.extend_from_slice(lo.name.as_bytes());
                            m.extend_from_slice(b"' requires an argument\n");
                            getopt_fail(prog, &m);
                        }
                        args[i].clone()
                    }
                }};
            }
            macro_rules! no_arg_allowed {
                () => {{
                    if inline_val.is_some() {
                        let mut m = b"option '--".to_vec();
                        m.extend_from_slice(lo.name.as_bytes());
                        m.extend_from_slice(b"' doesn't allow an argument\n");
                        getopt_fail(prog, &m);
                    }
                }};
            }
            match lo.special {
                Some("help") => {
                    no_arg_allowed!();
                    try_help(prog);
                }
                Some("version") => {
                    no_arg_allowed!();
                    version();
                }
                Some("no-ignore-case") => {
                    no_arg_allowed!();
                    p.opts.ignore_case = false;
                }
                Some("line-buffered") => no_arg_allowed!(),
                Some("silent") => {
                    no_arg_allowed!();
                    p.opts.quiet = true;
                }
                Some("label") => p.label = Some(take_val!()),
                Some("binary-files") => {
                    let v = take_val!();
                    match v.as_slice() {
                        b"binary" => {}
                        b"text" => p.opts.text = true,
                        b"without-match" => p.opts.ignore_binary = true,
                        _ => argmatch_err(
                            prog,
                            b"--binary-files'",
                            &v,
                            &[b"binary", b"text", b"without-match"],
                        ),
                    }
                }
                Some("include") => {
                    let v = take_val!();
                    p.opts
                        .include
                        .push(String::from_utf8_lossy(&v).into_owned());
                }
                Some("exclude") => {
                    let v = take_val!();
                    p.opts
                        .exclude
                        .push(String::from_utf8_lossy(&v).into_owned());
                }
                Some("exclude-dir") => {
                    let v = take_val!();
                    p.opts
                        .exclude_dir
                        .push(String::from_utf8_lossy(&v).into_owned());
                }
                Some("exclude-from") => p.exclude_from.push(take_val!()),
                Some("group-separator") => {
                    p.opts.group_separator = Some(take_val!());
                }
                Some("no-group-separator") => {
                    no_arg_allowed!();
                    p.opts.group_separator = None;
                }
                Some("color") => {
                    let v = inline_val.unwrap_or_else(|| b"always".to_vec());
                    p.opts.color = match v.as_slice() {
                        b"always" => ColorMode::Always,
                        b"never" => ColorMode::Never,
                        b"auto" => ColorMode::Auto,
                        _ => argmatch_err(prog, b"--color'", &v, &[b"always", b"never", b"auto"]),
                    };
                }
                _ => {
                    let c = lo.short.unwrap();
                    if short_takes_arg(c) {
                        let v = take_val!();
                        apply_short_val(prog, &mut p, c, &v);
                    } else {
                        no_arg_allowed!();
                        apply_short_flag(&mut p, c);
                    }
                }
            }
            i += 1;
            continue;
        }
        // Short option cluster (possibly with -NUM context shorthand).
        let mut j = 1usize;
        while j < a.len() {
            let c = a[j];
            if c.is_ascii_digit() && j == 1 && a[1..].iter().all(|d| d.is_ascii_digit()) {
                let n = parse_count(prog, b"context length", &a[1..]);
                p.opts.context = n;
                p.opts.before = n;
                p.opts.after = n;
                break;
            }
            if !short_known(c) {
                let mut m = b"invalid option -- '".to_vec();
                m.push(c);
                m.extend_from_slice(b"'\n");
                getopt_fail(prog, &m);
            }
            if short_takes_arg(c) {
                let val: Vec<u8> = if j + 1 < a.len() {
                    a[j + 1..].to_vec()
                } else {
                    i += 1;
                    if i >= args.len() {
                        let mut m = b"option requires an argument -- '".to_vec();
                        m.push(c);
                        m.extend_from_slice(b"'\n");
                        getopt_fail(prog, &m);
                    }
                    args[i].clone()
                };
                apply_short_val(prog, &mut p, c, &val);
                break;
            }
            apply_short_flag(&mut p, c);
            j += 1;
        }
        i += 1;
    }
    // -d/-D/-r unify: recursion flag and -h default tracking.
    p.opts.recursive = p.dir_action == DirAction::Recurse;
    p
}

/// Buffered stdout recording the first write error (glibc stdio
/// semantics): writes after an error are discarded; EPIPE → exit 141.
struct Out {
    inner: io::BufWriter<io::StdoutLock<'static>>,
    err: Option<io::Error>,
    epipe: bool,
}

impl Out {
    fn new() -> Self {
        Out {
            inner: io::BufWriter::with_capacity(4096, io::stdout().lock()),
            err: None,
            epipe: false,
        }
    }
    fn failed(&self) -> bool {
        self.err.is_some()
    }
    /// Flush and report any write error. `None` = clean.
    fn finish(mut self, prog: &[u8]) -> Option<ExitCode> {
        if self.err.is_none() {
            if let Err(e) = self.inner.flush() {
                self.err = Some(e);
            }
        } else {
            let _ = self.inner.flush();
        }
        let e = self.err?;
        if e.kind() == io::ErrorKind::BrokenPipe || self.epipe {
            return Some(ExitCode::from(141));
        }
        stderr_msg(&[prog, b": write error: ", errno_str(&e).as_bytes(), b"\n"]);
        Some(ExitCode::from(2))
    }
}

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.err.is_some() {
            return Ok(buf.len());
        }
        match self.inner.write(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                if e.kind() == io::ErrorKind::BrokenPipe {
                    self.epipe = true;
                }
                self.err = Some(e);
                Ok(buf.len())
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.err.is_some() {
            return Ok(());
        }
        self.inner.flush()
    }
}

fn read_all_stdin() -> Result<Vec<u8>, io::Error> {
    let mut v = Vec::new();
    io::stdin().lock().read_to_end(&mut v)?;
    Ok(v)
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = env::args_os().collect();
    let argv0 = argv
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from("sigmaos-grep"));
    let prog = prog_bytes(&argv0);
    let prog_name = prog_str(&argv0);
    let args: Vec<Vec<u8>> = argv[1..].iter().map(|a| a.as_bytes().to_vec()).collect();

    let mut p = parse_args(&prog, &args, &prog_name);

    // Load -f pattern files.
    let mut all_patterns: Vec<Vec<u8>> = p.patterns.clone();
    for f in &p.pattern_files {
        match std::fs::read(PathBuf::from(OsString::from_vec(f.clone()))) {
            Ok(data) => {
                if !data.is_empty() {
                    let mut lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
                    if data.last() == Some(&b'\n') {
                        lines.pop();
                    }
                    for l in lines {
                        all_patterns.push(l.to_vec());
                    }
                }
            }
            Err(e) => {
                if !p.opts.no_messages {
                    stderr_msg(&[&prog, b": ", f, b": ", errno_str(&e).as_bytes(), b"\n"]);
                }
                return ExitCode::from(2);
            }
        }
    }
    // --exclude-from files contribute globs.
    for f in &p.exclude_from {
        match std::fs::read(PathBuf::from(OsString::from_vec(f.clone()))) {
            Ok(data) => {
                for line in data.split(|&b| b == b'\n') {
                    if !line.is_empty() {
                        p.opts
                            .exclude
                            .push(String::from_utf8_lossy(line).into_owned());
                    }
                }
            }
            Err(e) => {
                if !p.opts.no_messages {
                    stderr_msg(&[&prog, b": ", f, b": ", errno_str(&e).as_bytes(), b"\n"]);
                }
                return ExitCode::from(2);
            }
        }
    }

    // Pattern resolution: with no -e/-f patterns the first operand is it.
    let mut operands = p.operands.clone();
    if all_patterns.is_empty() {
        if operands.is_empty() {
            // Bare `grep` → usage on stderr, exit 2.
            let text = HELP.replace("{prog}", &prog_name);
            stderr_msg(&[text.as_bytes()]);
            return ExitCode::from(2);
        }
        all_patterns.push(operands.remove(0));
    }

    let patterns: Vec<String> = all_patterns
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    let g = match Grep::new(&patterns, p.opts.clone(), p.mode) {
        Ok(g) => g,
        Err(e) => {
            if !p.opts.no_messages {
                stderr_msg(&[&prog, b": ", e.to_string().as_bytes(), b"\n"]);
            }
            return ExitCode::from(2);
        }
    };

    let mut out = Out::new();
    let mut err = io::stderr();

    enum Slot {
        Stdin,
        File { path: PathBuf, display: Vec<u8> },
    }
    let mut slots: Vec<Slot> = Vec::new();
    let mut any_dir_recursed = false;

    // With -r and no FILE operands, search the working directory.
    let implicit_cwd = operands.is_empty() && p.dir_action == DirAction::Recurse;
    let effective_operands: Vec<Vec<u8>> = if operands.is_empty() {
        if implicit_cwd {
            vec![b".".to_vec()]
        } else {
            Vec::new()
        }
    } else {
        operands
    };

    for op in &effective_operands {
        if op == b"-" {
            slots.push(Slot::Stdin);
            continue;
        }
        let path = PathBuf::from(OsString::from_vec(op.clone()));
        let md = std::fs::metadata(&path);
        let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        if is_dir {
            match p.dir_action {
                DirAction::Skip => continue,
                DirAction::Read => {
                    if !p.opts.no_messages {
                        stderr_msg(&[&prog, b": ", op, b": Is a directory\n"]);
                    }
                    p.had_error = true;
                    continue;
                }
                DirAction::Recurse => {
                    any_dir_recursed = true;
                    let mut prefix: Vec<u8> = op.clone();
                    while prefix.len() > 1 && prefix.last() == Some(&b'/') {
                        prefix.pop();
                    }
                    if implicit_cwd {
                        prefix.clear(); // implicit '.' shows bare names
                    }
                    for (fp, disp) in collect_files(&path, &prefix, &p.opts) {
                        slots.push(Slot::File {
                            path: fp,
                            display: disp,
                        });
                    }
                }
            }
            continue;
        }
        // -D skip: skip devices, FIFOs and sockets.
        if p.dev_action == DevAction::Skip {
            if let Ok(m) = &md {
                if !m.is_file() {
                    continue;
                }
            }
        }
        slots.push(Slot::File {
            path,
            display: op.clone(),
        });
    }

    // No operands at all → read stdin (unless -r already expanded '.').
    if slots.is_empty() && effective_operands.is_empty() {
        slots.push(Slot::Stdin);
    }

    // Filename prefix: -H forces; -h suppresses; otherwise with more
    // than one FILE operand or any recursive descent.
    let show_name = (p.opts.with_filename
        || (!p.opts.no_filename && (effective_operands.len() > 1 || any_dir_recursed)))
        && !p.opts.no_filename;

    let stdin_display = p
        .label
        .clone()
        .unwrap_or_else(|| b"(standard input)".to_vec());

    let mut any_matched = false;
    let mut had_error = p.had_error;
    let mut quit = false;

    for slot in &slots {
        match slot {
            Slot::Stdin => match read_all_stdin() {
                Ok(data) => {
                    let st = search_bytes(
                        &g,
                        &data,
                        &Input::Stdin {
                            display: stdin_display.clone(),
                        },
                        show_name,
                        &prog,
                        &mut out,
                        &mut err,
                    );
                    if st.matched {
                        any_matched = true;
                    }
                    if st.quiet_hit {
                        quit = true;
                        break;
                    }
                }
                Err(e) => {
                    if !p.opts.no_messages {
                        stderr_msg(&[
                            &prog,
                            b": (standard input): ",
                            errno_str(&e).as_bytes(),
                            b"\n",
                        ]);
                    }
                    had_error = true;
                }
            },
            Slot::File { path, display } => {
                match search_file(&g, path, display, show_name, &prog, &mut out, &mut err) {
                    Ok(st) => {
                        if st.matched {
                            any_matched = true;
                        }
                        if st.quiet_hit {
                            quit = true;
                            break;
                        }
                    }
                    Err(e) => {
                        had_error = true;
                        if !p.opts.no_messages {
                            stderr_msg(&[
                                &prog,
                                b": ",
                                display,
                                b": ",
                                e.to_string().as_bytes(),
                                b"\n",
                            ]);
                        }
                    }
                }
            }
        }
        if out.failed() {
            break;
        }
    }

    if let Some(rc) = out.finish(&prog) {
        return rc;
    }
    // -q exits 0 on the first selected line, forgetting earlier errors.
    if quit {
        return ExitCode::SUCCESS;
    }
    if had_error {
        return ExitCode::from(2);
    }
    if any_matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
