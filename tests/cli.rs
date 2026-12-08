//! The command itself, without a network.

use std::process::{Command, Output};

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn run(args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("abc.txt"), "abc").unwrap();
    std::fs::write(dir.path().join("-x"), "abc").unwrap();
    Command::new(env!("CARGO_BIN_EXE_verify-download"))
        .args(args)
        .current_dir(dir.path())
        .output()
        .unwrap()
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
        &[
            "abc.txt",
            "--repo",
            "github.com/a/b/releases/tag/v1",
            "--tag",
            "v2",
        ],
        &["hash"],
        &["hash", "missing.txt"],
    ] {
        assert_eq!(code(args), 2, "{args:?}");
    }
}

#[test]
fn json_is_plain_json() {
    for args in [
        &["hash", "abc.txt", "--json"][..],
        &["abc.txt", "--sha256", ABC, "--json"],
    ] {
        let output = run(args).stdout;
        let value: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["file"], "abc.txt");
        assert!(output.windows(64).any(|part| part == ABC.as_bytes()));
    }
}
