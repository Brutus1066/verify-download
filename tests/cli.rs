//! The command itself, without a network.

use std::process::{Command, Output};

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn run(args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("abc.txt"), "abc").unwrap();
    std::fs::write(dir.path().join("-x"), "abc").unwrap();
    std::fs::write(dir.path().join("bad.txt"), "abd").unwrap();
    std::fs::write(dir.path().join("SUMS"), format!("{ABC}  abc.txt\n{ABC} *bad.txt\n")).unwrap();
    Command::new(env!("CARGO_BIN_EXE_verify-download")).args(args).current_dir(dir.path()).output().unwrap()
}

fn code(args: &[&str]) -> i32 {
    run(args).status.code().unwrap()
}

#[test]
fn exit_codes() {
    let wrong = "0".repeat(64);
    assert_eq!(code(&["abc.txt", "--sha256", ABC]), 0);
    assert_eq!(code(&["abc.txt", "--sha256", &ABC.to_uppercase()]), 0);
    assert_eq!(code(&["--sha256", ABC, "--", "-x"]), 0);
    assert_eq!(code(&["abc.txt", "--sha256", &wrong]), 1);
    assert_eq!(code(&["hash", "abc.txt"]), 0);
    assert_eq!(code(&["hash", "abc.txt", "bad.txt"]), 0);
    assert_eq!(code(&["abc.txt", "--sums", "SUMS"]), 0);
    // The most serious answer decides, whatever the order.
    assert_eq!(code(&["abc.txt", "missing.txt", "--sums", "SUMS"]), 2);
    assert_eq!(code(&["abc.txt", "missing.txt", "bad.txt", "--sums", "SUMS"]), 1);
    assert_eq!(code(&["bad.txt", "missing.txt", "--sums", "SUMS"]), 1);
    for args in [
        &[][..],
        &["abc.txt"],
        &["missing.txt", "--sha256", ABC],
        &[".", "--sha256", ABC],
        &["abc.txt", "--sha256", ""],
        &["abc.txt", "--sha256", &ABC[..63]],
        &["abc.txt", "--sha256", ABC, "--repo", "a/b"],
        &["abc.txt", "--sha256", ABC, "--require-attestation"],
        &["abc.txt", "--sha256", ABC, "--tag", "v1"],
        &["abc.txt", "--sha256", ABC, "--fetch"],
        &["abc.txt", "--repo", "https://gitlab.com/a/b"],
        &["abc.txt", "--repo", "github.com/a/b/releases/tag/v1", "--tag", "v2"],
        &["abc.txt", "bad.txt", "--sha256", ABC],
        &["abc.txt", "--sums", "SUMS", "--sha256", ABC],
        &["abc.txt", "--sums", "SUMS", "--repo", "a/b"],
        &["SUMS", "--sums", "SUMS"],
        &["abc.txt", "--sums", "abc.txt"],
        &["abc.txt", "--sums", "missing"],
        &["abc.txt", "--repo", "a/b"],
        &["hash"],
        &["hash", "missing.txt"],
    ] {
        assert_eq!(code(args), 2, "{args:?}");
    }
}

#[test]
fn json_is_plain_json() {
    for args in [&["hash", "abc.txt", "--json"][..], &["abc.txt", "--sha256", ABC, "--json"]] {
        let output = run(args).stdout;
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["file"], "abc.txt");
        assert!(output.windows(64).any(|part| part == ABC.as_bytes()));
    }
}

#[test]
fn wildcards_and_lists() {
    // The shell on Linux and macOS would do this; Windows leaves it to the program.
    let args: &[&str] =
        if cfg!(windows) { &["*.txt", "--sums", "SUMS", "--json"] } else { &["abc.txt", "bad.txt", "--sums", "SUMS", "--json"] };
    let output = run(args);
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let verdicts: Vec<_> =
        value.as_array().unwrap().iter().map(|v| (v["file"].as_str().unwrap(), v["verdict"].as_str().unwrap())).collect();
    assert_eq!(verdicts, [("abc.txt", "matches_digest"), ("bad.txt", "does_not_match")]);
    assert_eq!(output.status.code(), Some(1));
}

/// Without --repo and without a note there is nothing to ask, and it says so.
#[test]
fn says_what_is_missing() {
    let output = run(&["abc.txt"]);
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("--repo OWNER/NAME") && text.contains("nothing is noted"), "{text}");
}
