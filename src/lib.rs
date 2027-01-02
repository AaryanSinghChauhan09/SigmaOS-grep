// SPDX-License-Identifier: GPL-3.0-or-later
//! grep — pattern search over files and streams.
//!
//! Byte-oriented implementation modelled on GNU grep observable
//! behaviour: line selection, context grouping with `--` separators,
//! binary-file detection, `-c`/`-l`/`-L`/`-o`/`-m`/`-q` output modes,
//! `-b`/`-n`/`-T`/`-Z`/`-z` field formatting, `--color` match
//! highlighting, recursive traversal rules, and exit statuses 0/1/2.
//!
//! Pattern dialect note: matching uses the `regex` crate's bytes engine
//! (ERE-like syntax). GNU BRE constructs (`\(`, `\{`, `\+`, `\?`, `\|`)
//! are translated for the default `-G` mode where expressible;
//! constructs with no regex-crate equivalent (backreferences) remain a
//! documented divergence.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use regex::bytes::{Regex, RegexBuilder};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

/// Colour output mode (`--color[=WHEN]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ColorMode {
    /// Never highlight (default).
    #[default]
    Never,
    /// Highlight only when stdout is a terminal.
    Auto,
    /// Always highlight.
    Always,
}

/// Search options.
#[derive(Clone, Debug)]
pub struct GrepOpts {
    /// `-i`/`--ignore-case`: case-insensitive matching.
    pub ignore_case: bool,
    /// `-v`/`--invert-match`: select non-matching lines.
    pub invert: bool,
    /// `-n`/`--line-number`: prefix each output line with 1-based line number.
    pub line_number: bool,
    /// `-b`/`--byte-offset`: print byte offset of each line.
    pub byte_offset: bool,
    /// `-o`/`--only-matching`: print only matched non-empty parts.
    pub only_matching: bool,
    /// `-l`/`--files-with-matches`: print only names of files with matches.
    pub files_with_matches: bool,
    /// `-L`/`--files-without-match`: print only names of files without matches.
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
    /// `-a`/`--text`/`--binary-files=text`.
    pub text: bool,
    /// `-I`/`--binary-files=without-match`.
    pub ignore_binary: bool,
    /// `-r`/`--recursive` or `-R`/`--dereference-recursive`.
    pub recursive: bool,
    /// `-R`: follow symlinks encountered during traversal.
    pub dereference: bool,
    /// `-z`/`--null-data`: NUL is the line delimiter.
    pub null_data: bool,
    /// `-Z`/`--null`: NUL after filenames instead of ':'/'\n'.
    pub null_name: bool,
    /// `-T`/`--initial-tab`: tab before text; numeric fields padded.
    pub initial_tab: bool,
    /// `--color[=WHEN]`.
    pub color: ColorMode,
    /// Context group separator; `None` = `--no-group-separator`.
    pub group_separator: Option<Vec<u8>>,
    /// `--include=GLOB` basename filters (empty = all).
    pub include: Vec<String>,
    /// `--exclude=GLOB` basename filters.
    pub exclude: Vec<String>,
    /// `--exclude-dir=GLOB` directory-name filters.
    pub exclude_dir: Vec<String>,
}

impl Default for GrepOpts {
    fn default() -> Self {
        GrepOpts {
            ignore_case: false,
            invert: false,
            line_number: false,
            byte_offset: false,
            only_matching: false,
            files_with_matches: false,
            files_without_match: false,
            count_only: false,
            whole_word: false,
            whole_line: false,
            after: 0,
            before: 0,
            context: 0,
            max_count: None,
            quiet: false,
            no_messages: false,
            with_filename: false,
            no_filename: false,
            text: false,
            ignore_binary: false,
            recursive: false,
            dereference: false,
            null_data: false,
            null_name: false,
            initial_tab: false,
            color: ColorMode::Never,
            group_separator: Some(b"--".to_vec()),
            include: Vec::new(),
            exclude: Vec::new(),
            exclude_dir: Vec::new(),
        }
    }
}

/// Pattern compilation or I/O error.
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

    /// Non-empty matching spans in a line (for -o; pre-inversion).
    pub fn matches<'a>(&self, line: &'a [u8]) -> Vec<&'a [u8]> {
        self.re
            .find_iter(line)
            .filter(|m| m.start() != m.end())
            .map(|m| m.as_bytes())
            .collect()
    }

    /// Non-empty match spans with positions (for --color).
    fn match_spans(&self, line: &[u8]) -> Vec<(usize, usize)> {
        self.re
            .find_iter(line)
            .filter(|m| m.start() != m.end())
            .map(|m| (m.start(), m.end()))
            .collect()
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

/// An input "file" (real file or stdin buffer).
pub enum Input<'a> {
    /// A named file path plus its display name.
    File {
        /// Filesystem path to read.
        path: &'a Path,
        /// Display name for output headers.
        display: Vec<u8>,
    },
    /// stdin content already read.
    Stdin {
        /// Display label for standard input.
        display: Vec<u8>,
    },
}

fn glob_match(pat: &str, name: &str) -> bool {
    // fnmatch-style glob: *, ?, [...], backslash escapes.
    fn inner(p: &[u8], n: &[u8]) -> bool {
        if p.is_empty() {
            return n.is_empty();
        }
        match p[0] {
            b'*' => {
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
        return !opts.exclude_dir.iter().any(|g| glob_match(g, &n));
    }
    if opts.exclude.iter().any(|g| glob_match(g, &n)) {
        return false;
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

fn display_name<'a>(input: &'a Input<'a>) -> &'a [u8] {
    match input {
        Input::File { display, .. } => display,
        Input::Stdin { display } => display,
    }
}

/// Decimal digit count (min 1) — the -T field width.
fn dec_width(n: usize) -> usize {
    n.to_string().len().max(1)
}

/// Write the match-highlight escape sequences around `text`.
fn write_colored(out: &mut dyn Write, text: &[u8]) -> io::Result<()> {
    out.write_all(b"\x1b[01;31m\x1b[K")?;
    out.write_all(text)?;
    out.write_all(b"\x1b[m\x1b[K")
}

/// Emit one output line: `[FILE<sep>][NUM<sep>][OFF<sep>]TEXT<term>`.
///
/// `sep` is `:` for selected lines, `-` for context lines. Under -T a
/// tab is inserted before the text whenever any prefix field exists and
/// numeric fields are right-aligned to `num_width`.
#[allow(clippy::too_many_arguments)]
fn emit_line(
    out: &mut dyn Write,
    g: &Grep,
    prefix: Option<&[u8]>,
    line_no: Option<usize>,
    byte_off: Option<usize>,
    sep: u8,
    text: &[u8],
    num_width: usize,
    color_active: bool,
    term: u8,
) -> io::Result<()> {
    let opts = &g.opts;
    let mut any_prefix = false;
    if let Some(p) = prefix {
        out.write_all(p)?;
        if opts.null_name {
            out.write_all(&[0])?;
        } else {
            out.write_all(&[sep])?;
        }
        any_prefix = true;
    }
    if opts.line_number {
        if let Some(n) = line_no {
            let s = n.to_string();
            if opts.initial_tab {
                for _ in s.len()..num_width {
                    out.write_all(b" ")?;
                }
            }
            out.write_all(s.as_bytes())?;
            out.write_all(&[sep])?;
            any_prefix = true;
        }
    }
    if opts.byte_offset {
        if let Some(o) = byte_off {
            let s = o.to_string();
            if opts.initial_tab {
                for _ in s.len()..num_width {
                    out.write_all(b" ")?;
                }
            }
            out.write_all(s.as_bytes())?;
            out.write_all(&[sep])?;
            any_prefix = true;
        }
    }
    if opts.initial_tab && any_prefix {
        out.write_all(b"\t")?;
    }
    if color_active && sep == b':' && !opts.invert {
        // Highlight non-empty matches within the line.
        let mut last = 0usize;
        for (s, e) in g.match_spans(text) {
            if s > last {
                out.write_all(&text[last..s])?;
            }
            write_colored(out, &text[s..e])?;
            last = e;
        }
        out.write_all(&text[last..])?;
    } else {
        out.write_all(text)?;
    }
    out.write_all(&[term])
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
    let term = if opts.null_data { 0 } else { b'\n' };

    // Binary detection: NUL byte anywhere (unless text mode).
    let binary = data.contains(&0) && !opts.text && !opts.null_data;
    if binary && opts.ignore_binary {
        return st;
    }

    // Split into lines on the delimiter; keep all other bytes.
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == term {
            lines.push(&data[start..i]);
            offsets.push(start);
            start = i + 1;
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
        offsets.push(start);
    }

    let selected: Vec<bool> = lines.iter().map(|l| g.is_match(l)).collect();
    let any_selected = selected.iter().any(|&s| s);
    st.matched = any_selected;

    if opts.quiet {
        if any_selected {
            st.quiet_hit = true;
        }
        return st;
    }

    if !any_selected {
        // -L lists files with no selected lines.
        if opts.files_without_match {
            let name = display_name(input);
            let mut msg = name.to_vec();
            msg.push(if opts.null_name { 0 } else { b'\n' });
            let _ = out.write_all(&msg);
        }
        return st;
    }

    // Effective selection respecting -m.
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
    let num_width = if opts.initial_tab {
        dec_width(data.len())
    } else {
        0
    };
    let color_active = match opts.color {
        ColorMode::Always => true,
        ColorMode::Auto => std::io::stdout().is_terminal(),
        ColorMode::Never => false,
    };

    // File-level output modes.
    if opts.count_only {
        if show_name {
            let mut msg = name.to_vec();
            msg.push(if opts.null_name { 0 } else { b':' });
            msg.extend_from_slice(sel_count.to_string().as_bytes());
            msg.push(term);
            let _ = out.write_all(&msg);
        } else {
            let _ = out.write_all(sel_count.to_string().as_bytes());
            let _ = out.write_all(&[term]);
        }
        return st;
    }
    if opts.files_with_matches {
        let mut msg = name.to_vec();
        msg.push(if opts.null_name { 0 } else { term });
        let _ = out.write_all(&msg);
        return st;
    }

    if binary {
        // Binary file with a match: diagnostic instead of line output
        // (-c/-l/-L handled above; -o still reports it).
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
                        g,
                        prefix,
                        opts.line_number.then_some(i + 1),
                        opts.byte_offset.then_some(offsets[i]),
                        b':',
                        m,
                        num_width,
                        color_active,
                        term,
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
                    g,
                    prefix,
                    opts.line_number.then_some(i + 1),
                    opts.byte_offset.then_some(offsets[i]),
                    b':',
                    l,
                    num_width,
                    color_active,
                    term,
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
            if let Some(sep) = &opts.group_separator {
                let _ = out.write_all(sep);
                let _ = out.write_all(&[term]);
            }
        }
        first_group = false;
        for i in lo..=hi {
            let sep = if eff_selected[i] { b':' } else { b'-' };
            let _ = emit_line(
                out,
                g,
                prefix,
                opts.line_number.then_some(i + 1),
                opts.byte_offset.then_some(offsets[i]),
                sep,
                lines[i],
                num_width,
                color_active && eff_selected[i],
                term,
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
/// `disp_prefix` is prepended to each entry's relative path to form the
/// display name (e.g. "sub/" or "./" or "" for the implicit cwd).
/// Returns (path, display-name) pairs in readdir order.
pub fn collect_files(root: &Path, disp_prefix: &[u8], opts: &GrepOpts) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    collect_into(root, disp_prefix, opts, &mut Vec::new(), &mut out);
    out
}

fn collect_into(
    dir: &Path,
    disp_prefix: &[u8],
    opts: &GrepOpts,
    rel: &mut Vec<u8>,
    out: &mut Vec<(PathBuf, Vec<u8>)>,
) {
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
        let is_link = ft.is_symlink();
        // Under -R, resolve symlinks encountered during traversal.
        let meta_is_dir = if is_link && opts.dereference {
            fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false)
        } else {
            false
        };
        let meta_is_file = if is_link && opts.dereference {
            fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false)
        } else {
            false
        };
        if ft.is_dir() || meta_is_dir {
            if !name_allowed(opts, true, nb) {
                continue;
            }
            let saved = rel.len();
            if !rel.is_empty() {
                rel.push(b'/');
            }
            rel.extend_from_slice(nb);
            collect_into(&p, disp_prefix, opts, rel, out);
            rel.truncate(saved);
        } else {
            // -r does not follow symlinks found during traversal; -R does.
            if is_link && !opts.dereference {
                continue;
            }
            let is_file = if is_link { meta_is_file } else { ft.is_file() };
            if is_file && name_allowed(opts, false, nb) {
                // Display = prefix + rel-path, '/'-joined, no double slash.
                let mut disp: Vec<u8> = Vec::new();
                if !disp_prefix.is_empty() {
                    disp.extend_from_slice(disp_prefix);
                    if !disp_prefix.ends_with(b"/") {
                        disp.push(b'/');
                    }
                }
                disp.extend_from_slice(rel);
                if !rel.is_empty() {
                    disp.push(b'/');
                }
                disp.extend_from_slice(nb);
                out.push((p, disp));
            }
        }
    }
}
