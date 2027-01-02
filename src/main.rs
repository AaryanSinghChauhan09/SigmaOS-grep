// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! sigmaos-grep / egrep / fgrep / rgrep — pattern search.

use std::env;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_grep::{collect_files, search_bytes, search_file, Grep, GrepOpts, Input, PatternMode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "usage: sigmaos-grep [options] PATTERN [FILE|DIR]...\n\
         \x20 (no files: read stdin)\n\
         \x20 options:\n\
         \x20  -E  extended regex     -F  fixed string\n\
         \x20  -i  ignore case        -v  invert match\n\
         \x20  -n  line numbers       -o  only matching\n\
         \x20  -l  files with matches -L  files without match\n\
         \x20  -c  count only         -w  whole word\n\
         \x20  -x  whole line         -r/-R  recursive\n\
         \x20  -A N after-ctx        -B N before-ctx  -C N both\n\
         \x20  -q  quiet              -s  no messages\n\
         \x20  -H  with filename      -h  no filename\n\
         \x20  --help  show help      --version  show version";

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
    let mut raw_args = env::args();
    let argv0 = raw_args.next().unwrap_or_else(|| "sigmaos-grep".into());
    let argv: Vec<String> = raw_args.collect();

    let prog = PathBuf::from(&argv0)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sigmaos-grep".into());

    let mut opts = GrepOpts::default();
    let mut mode = match prog.as_str() {
        "sigmaos-egrep" | "egrep" => PatternMode::Ere,
        "sigmaos-fgrep" | "fgrep" => PatternMode::Fixed,
        _ => PatternMode::Bre,
    };
    if prog == "sigmaos-rgrep" || prog == "rgrep" {
        opts.recursive = true;
    }

    let mut positional: Vec<String> = Vec::new();
    let mut patterns: Vec<String> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        match a {
            "--help" => help(),
            "-V" | "--version" => {
                println!("sigmaos-grep {VERSION}");
                return ExitCode::SUCCESS;
            }
            "-E" | "--extended-regexp" => mode = PatternMode::Ere,
            "-F" | "--fixed-strings" => mode = PatternMode::Fixed,
            "-G" | "--basic-regexp" => mode = PatternMode::Bre,
            "-i" | "--ignore-case" => opts.ignore_case = true,
            "-v" | "--invert-match" => opts.invert = true,
            "-n" | "--line-number" => opts.line_number = true,
            "-o" | "--only-matching" => opts.only_matching = true,
            "-l" | "--files-with-matches" => opts.files_with_matches = true,
            "-L" | "--files-without-match" => opts.files_without_match = true,
            "-c" | "--count" => opts.count_only = true,
            "-w" | "--word-regexp" => opts.whole_word = true,
            "-x" | "--line-regexp" => opts.whole_line = true,
            "-q" | "--quiet" | "--silent" => opts.quiet = true,
            "-s" | "--no-messages" => opts.no_messages = true,
            "-H" | "--with-filename" => opts.with_filename = true,
            "-h" | "--no-filename" => opts.no_filename = true,
            "-r" | "--recursive" => opts.recursive = true,
            "-R" | "--dereference-recursive" => {
                opts.recursive = true;
                opts.dereference = true;
            }
            "-e" => {
                i += 1;
                if let Some(p) = argv.get(i) {
                    patterns.push(p.clone());
                } else {
                    usage();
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
                for c in a[1..].chars() {
                    match c {
                        'E' => mode = PatternMode::Ere,
                        'F' => mode = PatternMode::Fixed,
                        'G' => mode = PatternMode::Bre,
                        'i' => opts.ignore_case = true,
                        'v' => opts.invert = true,
                        'n' => opts.line_number = true,
                        'o' => opts.only_matching = true,
                        'l' => opts.files_with_matches = true,
                        'L' => opts.files_without_match = true,
                        'c' => opts.count_only = true,
                        'w' => opts.whole_word = true,
                        'x' => opts.whole_line = true,
                        'q' => opts.quiet = true,
                        's' => opts.no_messages = true,
                        'H' => opts.with_filename = true,
                        'h' => opts.no_filename = true,
                        'r' => opts.recursive = true,
                        'R' => {
                            opts.recursive = true;
                            opts.dereference = true;
                        }
                        _ => {
                            eprintln!("{prog}: unknown option -{c}");
                            return ExitCode::from(2);
                        }
                    }
                }
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }

    let rest = if patterns.is_empty() {
        let Some(first) = positional.first() else {
            usage();
        };
        patterns.push(first.clone());
        &positional[1..]
    } else {
        &positional[..]
    };

    let g = match Grep::new(&patterns, opts.clone(), mode) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{prog}: {e}");
            return ExitCode::from(2);
        }
    };

    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut err = io::BufWriter::new(stderr.lock());

    if rest.is_empty() {
        let mut buf = Vec::new();
        if let Err(e) = io::stdin().lock().read_to_end(&mut buf) {
            if !opts.no_messages {
                let _ = writeln!(err, "{prog}: {e}");
            }
            return ExitCode::from(2);
        }
        let show_name = opts.with_filename && !opts.no_filename;
        let st = search_bytes(
            &g,
            &buf,
            &Input::Stdin {
                display: b"(standard input)".to_vec(),
            },
            show_name,
            prog.as_bytes(),
            &mut out,
            &mut err,
        );
        let _ = out.flush();
        let _ = err.flush();
        return if st.matched {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let mut targets: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for r in rest {
        let p = PathBuf::from(r);
        if p.is_dir() && opts.recursive {
            targets.extend(collect_files(&p, &opts));
        } else {
            targets.push((p, r.as_bytes().to_vec()));
        }
    }
    let show_name =
        (targets.len() > 1 || opts.with_filename || opts.recursive) && !opts.no_filename;
    let mut any_matched = false;
    let mut had_error = false;
    for (path, display) in targets {
        match search_file(
            &g,
            &path,
            &display,
            show_name,
            prog.as_bytes(),
            &mut out,
            &mut err,
        ) {
            Ok(st) => {
                if st.matched {
                    any_matched = true;
                    if opts.quiet {
                        break;
                    }
                }
            }
            Err(e) => {
                had_error = true;
                if !opts.no_messages {
                    let _ = writeln!(err, "{prog}: {}: {e}", path.display());
                }
            }
        }
    }
    let _ = out.flush();
    let _ = err.flush();
    if any_matched && (!had_error || opts.quiet) {
        ExitCode::SUCCESS
    } else if had_error {
        ExitCode::from(2)
    } else {
        ExitCode::FAILURE
    }
}
