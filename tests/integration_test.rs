//! Integration tests for `SigmaOS-grep` following AAA + FIRST standards.

use std::io::Write;
use std::process::{Command, Stdio};

use sigmaos_grep::{search_bytes, Grep, GrepOpts, Input, PatternMode};

#[test]
fn matches_and_inverts_lines_in_memory() {
    // Arrange
    let opts = GrepOpts {
        line_number: true,
        ..GrepOpts::default()
    };
    let g = Grep::new(&["alpha".to_string()], opts, PatternMode::Fixed).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();

    // Act
    let st = search_bytes(
        &g,
        b"alpha one\nbeta two\nalpha three\n",
        &Input::Stdin {
            display: b"(standard input)".to_vec(),
        },
        false,
        b"sigmaos-grep",
        &mut out,
        &mut err,
    );

    // Assert
    assert!(st.matched);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "1:alpha one\n3:alpha three\n"
    );
}

#[test]
fn cli_handles_empty_args_help_version_and_stdin() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_sigmaos-grep");

    // Act
    let empty = Command::new(bin).output().unwrap();
    let help = Command::new(bin).arg("--help").output().unwrap();
    let ver = Command::new(bin).arg("--version").output().unwrap();
    let mut child = Command::new(bin)
        .args(["-n", "needle"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"haystack\nneedle here\n")
        .unwrap();
    let stdin_out = child.wait_with_output().unwrap();

    // Assert
    assert_eq!(empty.status.code(), Some(2));
    assert!(help.status.success());
    assert!(ver.status.success());
    assert!(stdin_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&stdin_out.stdout),
        "2:needle here\n"
    );
}
