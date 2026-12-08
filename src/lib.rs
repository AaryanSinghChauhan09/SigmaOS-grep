// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! grep — pattern search over files and streams.

use regex::RegexBuilder;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

/// Search options shared by grep-family tools.
#[derive(Debug, Clone, Default)]
pub struct GrepOpts {
    pub ignore_case: bool,
    pub invert: bool,
    pub line_number: bool,
    pub only_matching: bool,
    pub files_with_matches: bool,
    pub count_only: bool,
    pub whole_word: bool,
    pub whole_line: bool,
    pub fixed_string: bool,
    pub after: usize,
    pub before: usize,
    pub context: usize,
}

/// A compiled searcher.
pub struct Grep {
    re: regex::Regex,
    opts: GrepOpts,
}

#[derive(Debug)]
pub enum GrepError {
    Regex(regex::Error),
    Io(io::Error),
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
impl From<io::Error> for GrepError {
    fn from(e: io::Error) -> Self {
        GrepError::Io(e)
    }
}

impl Grep {
    /// Compile `pattern` with `opts`.
    pub fn new(pattern: &str, opts: GrepOpts) -> Result<Self, GrepError> {
        let mut pat = pattern.to_string();
        if opts.fixed_string {
            pat = regex::escape(&pat);
        }
        if opts.whole_word {
            pat = format!(r"\b(?:{pat})\b");
        }
        if opts.whole_line {
            pat = format!(r"^(?:{pat})$");
        }
        let re = RegexBuilder::new(&pat)
            .case_insensitive(opts.ignore_case)
            .build()
            .map_err(GrepError::Regex)?;
        Ok(Self { re, opts })
    }

    /// Does the line match (post-inversion)?
    pub fn is_match(&self, line: &str) -> bool {
        let m = self.re.is_match(line);
        if self.opts.invert {
            !m
        } else {
            m
        }
    }

    /// Matching spans in a line (for -o).
    pub fn matches<'a>(&self, line: &'a str) -> Vec<&'a str> {
        self.re.find_iter(line).map(|m| m.as_str()).collect()
    }

    /// Search one file; returns lines in grep output format
    /// (`path:lineno:text` components joined by `:`/`-` per context).
    pub fn search_file(&self, path: &Path, prefix: bool) -> Result<Vec<String>, GrepError> {
        let f = fs::File::open(path)?;
        let mut out = Vec::new();
        let mut lines: Vec<(usize, String)> = Vec::new();
        for (i, l) in io::BufReader::new(f).lines().enumerate() {
            let l = l?;
            lines.push((i + 1, l));
        }
        self.format_lines(&lines, path, prefix, &mut out);
        Ok(out)
    }

    /// Search a stream (stdin).
    pub fn search_reader<R: BufRead>(&self, r: R, name: &str) -> Result<Vec<String>, GrepError> {
        let mut lines = Vec::new();
        for (i, l) in r.lines().enumerate() {
            lines.push((i + 1, l?));
        }
        let mut out = Vec::new();
        self.format_lines(&lines, Path::new(name), false, &mut out);
        Ok(out)
    }

    /// Format matched lines with context support.
    fn format_lines(
        &self,
        lines: &[(usize, String)],
        path: &Path,
        prefix: bool,
        out: &mut Vec<String>,
    ) {
        let ctx = self.opts.context.max(self.opts.before).max(self.opts.after);
        let mut matched: Vec<bool> = vec![false; lines.len()];
        for (i, (_, l)) in lines.iter().enumerate() {
            matched[i] = self.is_match(l);
        }
        let file_matched = matched.iter().any(|m| *m);
        if self.opts.files_with_matches {
            if file_matched {
                out.push(path.display().to_string());
            }
            return;
        }
        if self.opts.count_only {
            let n = matched.iter().filter(|m| **m).count();
            if n > 0 {
                out.push(format!("{}:{n}", path.display()));
            }
            return;
        }
        if !file_matched {
            return;
        }
        let pname = path.display().to_string();
        for (i, (n, l)) in lines.iter().enumerate() {
            if matched[i] {
                if self.opts.only_matching {
                    for m in self.matches(l) {
                        out.push(self.fmt(&pname, *n, m, prefix, ':'));
                    }
                } else {
                    out.push(self.fmt(&pname, *n, l, prefix, ':'));
                }
                // emit following context lines
                for j in i + 1..lines.len().min(i + 1 + self.opts.after.max(ctx)) {
                    if matched[j] {
                        break;
                    }
                    out.push(self.fmt(&pname, lines[j].0, &lines[j].1, prefix, '-'));
                }
            } else {
                // context before a match
                let near =
                    (i + 1..lines.len()).any(|j| matched[j] && j <= i + self.opts.before.max(ctx));
                let prev_near = i > 0 && matched[i - 1];
                if near || prev_near {
                    out.push(self.fmt(&pname, *n, l, prefix, '-'));
                }
            }
        }
    }

    fn fmt(&self, path: &str, n: usize, text: &str, prefix: bool, sep: char) -> String {
        match (prefix, self.opts.line_number) {
            (true, true) => format!("{path}{sep}{n}{sep}{text}"),
            (true, false) => format!("{path}{sep}{text}"),
            (false, true) => format!("{n}{sep}{text}"),
            (false, false) => text.to_string(),
        }
    }
}

/// Recursively gather files under `root` (skips hidden + .git by default).
pub fn collect_files(root: &Path, recursive: bool, hidden: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    fn walk(d: &Path, out: &mut Vec<PathBuf>, rec: bool, hidden: bool) {
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name();
            let ns = name.to_string_lossy();
            if !hidden && ns.starts_with('.') {
                continue;
            }
            if ns == ".git" {
                continue;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if rec {
                    walk(&p, out, rec, hidden);
                }
            } else if ft.is_file() {
                out.push(p);
            }
        }
    }
    walk(root, &mut out, recursive, hidden);
    out.sort();
    out
}

/// Convenience: grep pattern across files, printing to `w`.
pub fn grep_files(g: &Grep, files: &[PathBuf], out: &mut dyn Write) -> Result<usize, GrepError> {
    let mut hits = 0usize;
    let multi = files.len() > 1;
    for f in files {
        for line in g.search_file(f, multi)? {
            writeln!(out, "{line}")?;
            hits += 1;
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "sgrep{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::create_dir_all(&d);
        d
    }

    #[test]
    fn basic_match_aaa() {
        let g = Grep::new("foo", GrepOpts::default()).unwrap();
        assert!(g.is_match("a foo b"));
        assert!(!g.is_match("bar"));
    }

    #[test]
    fn flags_aaa() {
        let g = Grep::new(
            "FOO",
            GrepOpts {
                ignore_case: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g.is_match("xx foo yy"));
        let g2 = Grep::new(
            "foo",
            GrepOpts {
                invert: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g2.is_match("nothing"));
        assert!(!g2.is_match("has foo"));
        let g3 = Grep::new(
            "foo",
            GrepOpts {
                whole_word: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g3.is_match("a foo"));
        assert!(!g3.is_match("a foobar"));
        let g4 = Grep::new(
            "a.c",
            GrepOpts {
                fixed_string: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g4.is_match("a.c"));
        assert!(!g4.is_match("abc"));
    }

    #[test]
    fn only_matching_aaa() {
        let g = Grep::new(r"\d+", GrepOpts::default()).unwrap();
        assert_eq!(g.matches("a1b22c"), vec!["1", "22"]);
    }

    #[test]
    fn file_search_formats_aaa() {
        let d = tmpdir();
        let f = d.join("t.txt");
        fs::write(&f, "alpha\nbeta foo\ngamma foo\n").unwrap();
        let g = Grep::new(
            "foo",
            GrepOpts {
                line_number: true,
                ..Default::default()
            },
        )
        .unwrap();
        let out = g.search_file(&f, true).unwrap();
        assert_eq!(
            out,
            vec![
                "t.txt:2:beta foo".replace("t.txt", &f.display().to_string()),
                format!("{}:3:gamma foo", f.display())
            ]
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn count_and_files_with_matches_aaa() {
        let d = tmpdir();
        let f1 = d.join("a.txt");
        let f2 = d.join("b.txt");
        fs::write(&f1, "foo\nfoo\n").unwrap();
        fs::write(&f2, "bar\n").unwrap();
        let g = Grep::new(
            "foo",
            GrepOpts {
                count_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let out = g.search_file(&f1, false).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].ends_with(":2"));
        let g2 = Grep::new(
            "foo",
            GrepOpts {
                files_with_matches: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(g2.search_file(&f1, true).unwrap().len(), 1);
        assert!(g2.search_file(&f2, true).unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn collect_recursive_aaa() {
        let d = tmpdir();
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("top.txt"), "x").unwrap();
        fs::write(d.join("sub/inner.txt"), "y").unwrap();
        let flat = collect_files(&d, false, true);
        assert_eq!(flat.len(), 1);
        let rec = collect_files(&d, true, true);
        assert_eq!(rec.len(), 2);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_regex_aaa() {
        assert!(Grep::new("([", GrepOpts::default()).is_err());
    }
}
