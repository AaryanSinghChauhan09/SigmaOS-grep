// SPDX-License-Identifier: GPL-3.0-or-later
//! grep — pattern search over files and streams.
//!
//! Byte-oriented implementation modelled on GNU grep observable
//! behaviour: line selection, context grouping with `--` separators,
//! binary-file detection, `-c`/`-l`/`-L`/`-o`/`-m`/`-q` output modes,
//! recursive traversal rules, and exit statuses 0/1/2.
//!
//! Pattern dialect note: matching uses the `regex` crate's bytes engine
//! (ERE-like syntax). GNU BRE constructs (`\(`, `\{`, `\+`, `\?`, `\|`,
//! backreferences) are translated for the default `-G` mode where
//! expressible; constructs with no regex-crate equivalent (backrefs)
//! remain a documented divergence.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use regex::bytes::{Regex, RegexBuilder};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// How to treat binary files (files containing NUL bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum BinaryMode {
    /// Normal: report "binary file matches" on match.
    #[default]
    Normal,
    /// `-a`/`--text`/`--binary-files=text`: treat as text.
    Text,
    /// `-I`/`--binary-files=without-match`: never match.
    Ignore,
}

/// Search options.
#[derive(Clone, Debug, Default)]
pub struct GrepOpts {
    /// `-i`/`--ignore-case`: case-insensitive matching.
    pub ignore_case: bool,
    /// `-v`/`--invert-match`: select non-matching lines.
    pub invert: bool,
    /// `-n`/`--line-number`: prefix output lines with 1-based line numbers.
    pub line_number: bool,
    /// `-o`/`--only-matching`: print only matched spans.
    pub only_matching: bool,
    /// `-l`/`--files-with-matches`: print only filenames with matches.
    pub files_with_matches: bool,
    /// `-L`/`--files-without-match`: print only filenames without matches.
    pub files_without_match: bool,
    /// `-c`/`--count`: print only a count of selected lines per file.
    pub count_only: bool,
    /// `-w`/`--word-regexp`: match whole words only.
    pub whole_word: bool,
    /// `-x`/`--line-regexp`: match whole lines only.
    pub whole_line: bool,
    /// `-A`/`--after-context`: lines of trailing context.
    pub after: usize,
    /// `-B`/`--before-context`: lines of leading context.
    pub before: usize,
    /// `-C`/`--context`: lines of surrounding context.
    pub context: usize,
    /// `-m`/`--max-count`: stop after this many selected lines per file.
    pub max_count: Option<usize>,
    /// `-q`/`--quiet`: suppress all normal output.
    pub quiet: bool,
    /// `-s`/`--no-messages`: suppress error messages.
    pub no_messages: bool,
    /// `-H`/`--with-filename`: always print the filename.
    pub with_filename: bool,
    /// `-h`/`--no-filename`: never print the filename.
    pub no_filename: bool,
    /// `-a`/`--text`.
    pub text: bool,
    /// `-I`/`--binary-files=without-match` style ignore.
    pub ignore_binary: bool,
    /// `-r`/`--recursive` or `-R`/`--dereference-recursive`.
    pub recursive: bool,
    /// `-R`: follow symlinks encountered during traversal.
    pub dereference: bool,
    /// `--include=GLOB` basename filters (empty = all).
    pub include: Vec<String>,
    /// `--exclude=GLOB` basename filters.
    pub exclude: Vec<String>,
    /// `--exclude-dir=GLOB` directory-name filters.
    pub exclude_dir: Vec<String>,
}

/// Errors raised by pattern compilation or I/O.
#[derive(Debug)]
pub enum GrepError {
    /// Pattern compilation failed.
    Regex(regex::Error),
    /// An I/O error with its `strerror` text.
    Io(String),
}

impl std::fmt::Display for GrepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrepError::Regex(e) => write!(f, "{e}"),
            GrepError::Io(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for GrepError {}

/// Extract C `strerror` text from an I/O error.
pub fn errno_str(e: &io::Error) -> String {
    let s = e.to_string();
    if let Some(idx) = s.rfind(" (os error ") {
        if s.ends_with(')') {
            return s[..idx].to_string();
        }
    }
    s
}

/// Translate a GNU BRE pattern into regex-crate syntax.
///
/// Handles `\( \) \{ \} \+ \? \|` operators, literal `^`/`$`/`*` in
/// non-special positions, bracket expressions, and the GNU `\<` `\>`
/// word anchors (approximated by `\b`). Backreferences `\1`-`\9` have
/// no regex-crate equivalent and are left as invalid escapes so the
/// compile fails loudly rather than silently mismatching.
fn bre_to_regex(pat: &str) -> String {
    let b = pat.as_bytes();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0usize;
    let mut prev_special = true; // start-of-pattern / after '(' or '|'
    while i < b.len() {
        let c = b[i];
        match c {
            b'\\' if i + 1 < b.len() => {
                let n = b[i + 1];
                match n {
                    b'(' => {
                        out.push('(');
                        prev_special = true;
                    }
                    b')' => {
                        out.push(')');
                        prev_special = false;
                    }
                    b'{' => {
                        out.push('{');
                        prev_special = false;
                    }
                    b'}' => {
                        out.push('}');
                        prev_special = false;
                    }
                    b'+' => {
                        out.push('+');
                        prev_special = false;
                    }
                    b'?' => {
                        out.push('?');
                        prev_special = false;
                    }
                    b'|' => {
                        out.push('|');
                        prev_special = true;
                    }
                    b'<' | b'>' => {
                        // GNU word-boundary anchors ≈ \b here.
                        out.push_str("\\b");
                        prev_special = false;
                    }
                    b'1'..=b'9' => {
                        // Backreference: no regex-crate equivalent.
                        out.push('\\');
                        out.push(n as char);
                        prev_special = false;
                    }
                    _ => {
                        // Escaped literal: pass through the escape so
                        // regex metachars stay literal.
                        out.push('\\');
                        out.push(n as char);
                        prev_special = false;
                    }
                }
                i += 2;
            }
            b'[' => {
                // Bracket expression: copy verbatim until ']'.
                out.push('[');
                i += 1;
                if i < b.len() && b[i] == b'^' {
                    out.push('^');
                    i += 1;
                }
                if i < b.len() && b[i] == b']' {
                    out.push(']');
                    i += 1;
                }
                while i < b.len() && b[i] != b']' {
                    out.push(b[i] as char);
                    i += 1;
                }
                if i < b.len() {
                    out.push(']');
                    i += 1;
                }
                prev_special = false;
            }
            b'*' => {
                if prev_special {
                    // Leading '*' is literal in BRE.
                    out.push_str("\\*");
                } else {
                    out.push('*');
                }
                prev_special = false;
                i += 1;
            }
            b'^' => {
                if prev_special {
                    out.push('^');
                } else {
                    out.push_str("\\^");
                }
                // '^' does not end a "special" position for '*'.
                prev_special = false;
                i += 1;
            }
            b'$' => {
                // '$' anchors only at end of pattern or immediately
                // before a '\)', '\}' or '\|' escape.
                let at_end = i + 1 == b.len()
                    || (i + 2 < b.len()
                        && b[i + 1] == b'\\'
                        && matches!(b[i + 2], b')' | b'}' | b'|'));
                if at_end {
                    out.push('$');
                } else {
                    out.push_str("\\$");
                }
                prev_special = false;
                i += 1;
            }
            _ => {
                // Ordinary char (or regex metachar that is literal in
                // BRE: '(', ')', '{', '}', '+', '?', '|').
                if matches!(c, b'(' | b')' | b'{' | b'}' | b'+' | b'?' | b'|') {
                    out.push('\\');
                }
                out.push(c as char);
                prev_special = c == b'(';
                i += 1;
            }
        }
    }
    out
}

/// A compiled searcher.
pub struct Grep {
    re: Regex,
    opts: GrepOpts,
    /// Whether -o may print matches (false when -v inverts).
    print_matches: bool,
}

impl Grep {
    /// Compile `patterns` (already split per -e/-f) with `opts`.
    /// `mode` selects BRE (`-G` default), ERE (`-E`/`-P`), or fixed
    /// strings (`-F`).
    pub fn new(patterns: &[String], opts: GrepOpts, mode: PatternMode) -> Result<Self, GrepError> {
        let mut parts: Vec<String> = Vec::new();
        for p in patterns {
            let translated = match mode {
                PatternMode::Fixed => regex::escape(p),
                PatternMode::Ere => p.clone(),
                PatternMode::Bre => bre_to_regex(p),
            };
            parts.push(format!("(?:{translated})"));
        }
        let mut pat = parts.join("|");
        if opts.whole_word {
            pat = format!(r"\b(?:{pat})\b");
        }
        if opts.whole_line {
            pat = format!(r"^(?:{pat})$");
        }
        let re = RegexBuilder::new(&pat)
            .case_insensitive(opts.ignore_case)
            .unicode(false)
            .build()
            .map_err(GrepError::Regex)?;
        let print_matches = opts.only_matching && !opts.invert;
        Ok(Self {
            re,
            opts,
            print_matches,
        })
    }

    /// Raw regex match (pre-inversion).
    fn raw_match(&self, line: &[u8]) -> bool {
        self.re.is_match(line)
    }

    /// Selected = raw match XOR invert.
    pub fn is_match(&self, line: &[u8]) -> bool {
        self.raw_match(line) != self.opts.invert
    }

    /// Matching spans in a line (for -o; only meaningful pre-inversion).
    pub fn matches<'a>(&self, line: &'a [u8]) -> Vec<&'a [u8]> {
        self.re.find_iter(line).map(|m| m.as_bytes()).collect()
    }
}

/// Pattern syntax mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternMode {
    /// `-G`/default: GNU basic regular expressions.
    Bre,
    /// `-E`/`-P`: extended (Perl approximated as ERE).
    Ere,
    /// `-F`/`-G` fixed strings / fgrep.
    Fixed,
}

/// Per-file search outcome used for exit-status accounting.
#[derive(Default)]
pub struct FileStats {
    /// Any line was selected in this file.
    pub matched: bool,
    /// A file-level error occurred (message already emitted or suppressed).
    pub error: bool,
    /// Output was suppressed by -q after a match.
    pub quiet_hit: bool,
}

/// Result of searching one input "file" (real file or stdin buffer).
pub enum Input<'a> {
    /// A named file path (display name may differ from path).
    File {
        /// Filesystem path to read.
        path: &'a Path,
        /// Display name for output prefixes.
        display: Vec<u8>,
    },
    /// stdin content already read.
    Stdin {
        /// Display name for stdin output prefixes.
        display: Vec<u8>,
    },
}

fn glob_match(pat: &str, name: &str) -> bool {
    // fnmatch-style glob: *, ?, [...]
    fn inner(p: &[u8], n: &[u8]) -> bool {
        if p.is_empty() {
            return n.is_empty();
        }
        match p[0] {
            b'*' => {
                // collapse consecutive '*'
                let mut i = 0;
                while i < p.len() && p[i] == b'*' {
                    i += 1;
                }
                (0..=n.len()).any(|k| inner(&p[i..], &n[k..]))
            }
            b'?' => !n.is_empty() && inner(&p[1..], &n[1..]),
            b'[' => {
                if n.is_empty() {
                    return false;
                }
                let mut j = 1;
                let mut neg = false;
                if j < p.len() && (p[j] == b'!' || p[j] == b'^') {
                    neg = true;
                    j += 1;
                }
                let mut matched = false;
                let mut first = true;
                while j < p.len() && (first || p[j] != b']') {
                    first = false;
                    if j + 2 < p.len() && p[j + 1] == b'-' && p[j + 2] != b']' {
                        if p[j] <= n[0] && n[0] <= p[j + 2] {
                            matched = true;
                        }
                        j += 3;
                    } else {
                        if p[j] == n[0] {
                            matched = true;
                        }
                        j += 1;
                    }
                }
                if j >= p.len() {
                    return false; // unterminated '['
                }
                if matched != neg {
                    inner(&p[j + 1..], &n[1..])
                } else {
                    false
                }
            }
            b'\\' if p.len() > 1 => !n.is_empty() && p[1] == n[0] && inner(&p[2..], &n[1..]),
            c => !n.is_empty() && c == n[0] && inner(&p[1..], &n[1..]),
        }
    }
    inner(pat.as_bytes(), name.as_bytes())
}

/// Does `name` pass the --include/--exclude filters?
fn name_allowed(opts: &GrepOpts, is_dir: bool, name: &[u8]) -> bool {
    let n = String::from_utf8_lossy(name).into_owned();
    if is_dir {
        for g in &opts.exclude_dir {
            if glob_match(g, &n) {
                return false;
            }
        }
        return true;
    }
    for g in &opts.exclude {
        if glob_match(g, &n) {
            return false;
        }
    }
    if !opts.include.is_empty() {
        return opts.include.iter().any(|g| glob_match(g, &n));
    }
    true
}

/// Read a whole input into memory.
fn read_input(path: &Path) -> Result<Vec<u8>, String> {
    let mut v = Vec::new();
    fs::File::open(path)
        .and_then(|mut f| f.read_to_end(&mut v))
        .map_err(|e| errno_str(&e))?;
    Ok(v)
}

/// Emit one output line through the caller's writer.
#[allow(clippy::too_many_arguments)]
fn emit_line(
    out: &mut dyn Write,
    prefix: Option<&[u8]>,
    line_no: Option<usize>,
    sep: u8,
    text: &[u8],
    opts: &GrepOpts,
) -> io::Result<()> {
    let mut first = true;
    if let Some(p) = prefix {
        out.write_all(p)?;
        out.write_all(&[sep])?;
        first = false;
    }
    let _ = first;
    if let Some(n) = line_no {
        if opts.line_number {
            out.write_all(n.to_string().as_bytes())?;
            out.write_all(&[sep])?;
        }
    }
    out.write_all(text)?;
    out.write_all(b"\n")
}

/// Format prefix parts for a file: `FILE` or `(standard input)`.
fn display_name<'a>(input: &'a Input<'a>) -> &'a [u8] {
    match input {
        Input::File { display, .. } => display,
        Input::Stdin { display } => display,
    }
}

/// Search one input's bytes. Returns stats; writes formatted output.
///
/// `show_name` decides whether the filename prefix is printed.
#[allow(clippy::too_many_arguments)]
pub fn search_bytes(
    g: &Grep,
    data: &[u8],
    input: &Input,
    show_name: bool,
    prog: &[u8],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> FileStats {
    let mut st = FileStats::default();
    let opts = &g.opts;

    // Binary detection: NUL byte anywhere (unless text mode).
    let binary = data.contains(&0) && !opts.text;
    if binary && opts.ignore_binary {
        return st;
    }

    // Split into lines on '\n'; keep '\r' and any other bytes.
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines.push(&data[start..i]);
            start = i + 1;
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }

    let selected: Vec<bool> = lines.iter().map(|l| g.is_match(l)).collect();
    let any_selected = selected.iter().any(|&s| s);
    st.matched = any_selected;

    if !any_selected {
        // -L still needs to know "no selection"; handled by caller.
        return st;
    }

    if opts.quiet {
        st.quiet_hit = true;
        return st;
    }

    // Effective selected count respecting -m.
    let max = opts.max_count.unwrap_or(usize::MAX);
    let mut sel_count = 0usize;
    let mut eff_selected = vec![false; lines.len()];
    for (i, &s) in selected.iter().enumerate() {
        if s {
            if sel_count >= max {
                break;
            }
            sel_count += 1;
            eff_selected[i] = true;
        }
    }
    if sel_count == 0 {
        st.matched = false;
        return st;
    }

    let name = display_name(input);
    let prefix: Option<&[u8]> = if show_name { Some(name) } else { None };

    // File-level output modes.
    if opts.count_only {
        if show_name {
            let mut msg = name.to_vec();
            msg.push(b':');
            msg.extend_from_slice(sel_count.to_string().as_bytes());
            let _ = out.write_all(&msg);
            let _ = out.write_all(b"\n");
        } else {
            let _ = out.write_all(sel_count.to_string().as_bytes());
            let _ = out.write_all(b"\n");
        }
        return st;
    }
    if opts.files_with_matches {
        if let Some(p) = prefix {
            let _ = out.write_all(p);
            let _ = out.write_all(b"\n");
        } else {
            let _ = out.write_all(b"\n");
        }
        return st;
    }

    if binary {
        // Binary file with a match: emit the diagnostic instead of lines
        // (suppressed by -c/-l above; -o still reports it).
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(name);
        msg.extend_from_slice(b": binary file matches\n");
        let _ = err.write_all(&msg);
        return st;
    }

    if opts.only_matching {
        if g.print_matches {
            for (i, l) in lines.iter().enumerate() {
                if !eff_selected[i] {
                    continue;
                }
                for m in g.matches(l) {
                    let _ = emit_line(
                        out,
                        prefix,
                        opts.line_number.then_some(i + 1),
                        b':',
                        m,
                        opts,
                    );
                }
            }
        }
        return st;
    }

    // Normal line output with optional context.
    let ctx = opts.context.max(opts.before).max(opts.after);
    if ctx == 0 {
        for (i, l) in lines.iter().enumerate() {
            if eff_selected[i] {
                let _ = emit_line(
                    out,
                    prefix,
                    opts.line_number.then_some(i + 1),
                    b':',
                    l,
                    opts,
                );
            }
        }
        return st;
    }

    // Build merged context groups around selected lines.
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (i, &s) in eff_selected.iter().enumerate() {
        if !s {
            continue;
        }
        let lo = i.saturating_sub(opts.before.max(ctx));
        let hi = (i + opts.after.max(ctx)).min(lines.len() - 1);
        if let Some(last) = groups.last_mut() {
            if lo <= last.1 + 1 {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        groups.push((lo, hi));
    }

    let mut first_group = true;
    for (lo, hi) in groups {
        if !first_group {
            let _ = out.write_all(b"--\n");
        }
        first_group = false;
        for i in lo..=hi {
            let sep = if eff_selected[i] { b':' } else { b'-' };
            let _ = emit_line(
                out,
                prefix,
                opts.line_number.then_some(i + 1),
                sep,
                lines[i],
                opts,
            );
        }
    }
    st
}

/// Convenience wrapper: search a named file path.
pub fn search_file(
    g: &Grep,
    path: &Path,
    display: &[u8],
    show_name: bool,
    prog: &[u8],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<FileStats, GrepError> {
    let data = read_input(path).map_err(GrepError::Io)?;
    Ok(search_bytes(
        g,
        &data,
        &Input::File {
            path,
            display: display.to_vec(),
        },
        show_name,
        prog,
        out,
        err,
    ))
}

/// Recursively collect files under `root` honouring -r/-R rules.
///
/// `recursive` enables descent; `dereference` (-R) follows symlinks
/// encountered during traversal. Command-line operands are always
/// stat-followed by the caller before this runs.
pub fn collect_files(root: &Path, opts: &GrepOpts) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    collect_into(root, opts, &mut out);
    out
}

fn collect_into(dir: &Path, opts: &GrepOpts, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name();
        let nb = name.as_encoded_bytes();
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if ft.is_dir() {
            if !name_allowed(opts, true, nb) {
                continue;
            }
            collect_into(&p, opts, out);
        } else {
            // -r does not follow symlinks found during traversal; -R does.
            let is_link = ft.is_symlink();
            if is_link && !opts.dereference {
                continue;
            }
            let is_file = if is_link {
                fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false)
            } else {
                ft.is_file()
            };
            if is_file && name_allowed(opts, false, nb) {
                out.push((p.clone(), nb.to_vec()));
            }
        }
    }
}
