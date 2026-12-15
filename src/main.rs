// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! sigmaos-grep / egrep / fgrep / rgrep — pattern search.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_grep::{collect_files, grep_files, Grep, GrepOpts};

const USAGE: &str = "usage: sigmaos-grep [options] PATTERN [FILE|DIR]...\n\
         \x20 (no files: read stdin)\n\
         \x20 options:\n\
         \x20  -i  ignore case        -v  invert match\n\
         \x20  -n  line numbers       -o  only matching\n\
         \x20  -l  files with matches -c  count only\n\
         \x20  -w  whole word         -x  whole line\n\
         \x20  -F  fixed string      -r/-R  recursive\n\
         \x20  -A N after-ctx        -B N before-ctx  -C N both\n\
         \x20  -h  no filename       --hidden  include dotfiles";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn parse_ctx(args: &[String], i: &mut usize, which: &str) -> Option<usize> {
    let a = args[*i].as_str();
    let inline = match which {
        "-A" => a.strip_prefix("-A"),
        "-B" => a.strip_prefix("-B"),
        _ => a.strip_prefix("-C"),
    };
    if let Some(v) = inline {
        if !v.is_empty() {
            return v.parse().ok();
        }
    }
    *i += 1;
    args.get(*i).and_then(|s| s.parse().ok())
}

fn main() -> ExitCode {
    let argv: Vec<String> = env::args().skip(1).collect();
    // argv[0]-style multicall: this binary is sigmaos-grep; egrep/fgrep
    // arrive via symlinks.
    let prog = PathBuf::from(&argv[0])
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sigmaos-grep".into());
    let mut opts = GrepOpts::default();
    if prog == "sigmaos-egrep" {
        opts.ignore_case = false; // egrep = extended regex; our regex is already extended
    }
    if prog == "sigmaos-fgrep" {
        opts.fixed_string = true;
    }

    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        match a {
            "-h" | "--help" => help(),
            "-i" | "--ignore-case" => opts.ignore_case = true,
            "-v" | "--invert-match" => opts.invert = true,
            "-n" | "--line-number" => opts.line_number = true,
            "-o" | "--only-matching" => opts.only_matching = true,
            "-l" | "--files-with-matches" => opts.files_with_matches = true,
            "-L" | "--files-without-match" => {}
            "-c" | "--count" => opts.count_only = true,
            "-w" | "--word-regexp" => opts.whole_word = true,
            "-x" | "--line-regexp" => opts.whole_line = true,
            "-F" | "--fixed-strings" => opts.fixed_string = true,
            "-r" | "-R" | "--recursive" | "--dereference-recursive" => {}
            "--hidden" => {}
            "-e" => {
                i += 1;
                if let Some(p) = argv.get(i) {
                    positional.push(format!("\u{1}{p}")); // marker: pattern
                }
            }
            _ if a.starts_with("-A") => {
                if let Some(n) = parse_ctx(&argv, &mut i, "-A") {
                    opts.after = n;
                }
            }
            _ if a.starts_with("-B") => {
                if let Some(n) = parse_ctx(&argv, &mut i, "-B") {
                    opts.before = n;
                }
            }
            _ if a.starts_with("-C") => {
                if let Some(n) = parse_ctx(&argv, &mut i, "-C") {
                    opts.context = n;
                }
            }
            _ if a.starts_with('-') && a.len() > 1 => {
                // bundled short flags like -in
                for c in a[1..].chars() {
                    match c {
                        'i' => opts.ignore_case = true,
                        'v' => opts.invert = true,
                        'n' => opts.line_number = true,
                        'o' => opts.only_matching = true,
                        'l' => opts.files_with_matches = true,
                        'c' => opts.count_only = true,
                        'w' => opts.whole_word = true,
                        'x' => opts.whole_line = true,
                        'F' => opts.fixed_string = true,
                        'r' | 'R' => {}
                        'h' => {}
                        _ => {
                            eprintln!("sigmaos-grep: unknown option -{c}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }

    // first positional is pattern unless it was pushed via -e marker
    let mut pattern: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    for p in positional {
        if pattern.is_none() && p.starts_with('\u{1}') {
            pattern = Some(p[1..].to_string());
        } else if pattern.is_none() {
            pattern = Some(p);
        } else {
            rest.push(p);
        }
    }
    let Some(pattern) = pattern else {
        usage();
    };

    let g = match Grep::new(&pattern, opts) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("sigmaos-grep: {e}");
            return ExitCode::FAILURE;
        }
    };

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    if rest.is_empty() {
        // stdin mode
        let stdin = io::stdin();
        match g.search_reader(stdin.lock(), "(standard input)") {
            Ok(lines) => {
                for l in &lines {
                    let _ = writeln!(out, "{l}");
                }
            }
            Err(e) => {
                eprintln!("sigmaos-grep: {e}");
                return ExitCode::FAILURE;
            }
        }
        let _ = out.flush();
        return ExitCode::SUCCESS;
    }

    // file/dir mode
    let mut files = Vec::new();
    for r in &rest {
        let p = PathBuf::from(r);
        files.extend(collect_files(&p, true, false));
    }
    files.sort();
    files.dedup();
    match grep_files(&g, &files, &mut out) {
        Ok(_) => {
            let _ = out.flush();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sigmaos-grep: {e}");
            ExitCode::FAILURE
        }
    }
}
