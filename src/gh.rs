//! Signature checks, done by GitHub's own `gh` program.

use crate::github::PROVENANCE;
use crate::target::Repo;
use serde::Deserialize;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Where and from what the file was built, taken from a verified certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// Such as `refs/tags/v1.0`.
    pub source_ref: String,
    pub commit: String,
    pub workflow: String,
    pub runner: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attestation {
    Verified(Provenance),
    /// GitHub has none for these bytes.
    Missing,
    /// There is one, but nothing checked its signature.
    Unchecked(String),
    /// `gh` looked at it and did not accept it, or could not finish.
    Failed(String),
    /// We do not know whether there is one.
    Unknown(String),
}

/// Why `gh` gave no answer of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unavailable {
    NotInstalled,
    LoggedOut,
    TooOld,
    DidNotStart(String),
}

/// Reads on from "To check the signature too: ".
impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::NotInstalled => write!(
                f,
                "install GitHub's gh program (https://cli.github.com), then run gh auth login"
            ),
            Self::LoggedOut => write!(f, "run gh auth login, then check again"),
            Self::TooOld => write!(f, "update gh, then check again"),
            Self::DidNotStart(e) => write!(f, "repair gh, which did not start ({e})"),
        }
    }
}

/// Finds `gh` in PATH. Relative entries and the folders in `avoid` are
/// skipped, so a `gh` that arrived with the download is never started.
pub fn find(path: Option<&OsStr>, avoid: &[PathBuf]) -> Option<PathBuf> {
    let avoid: Vec<PathBuf> = avoid.iter().filter_map(|d| d.canonicalize().ok()).collect();
    std::env::split_paths(path?)
        .filter(|dir| dir.is_absolute())
        .filter(|dir| dir.canonicalize().is_ok_and(|dir| !avoid.contains(&dir)))
        .map(|dir| dir.join(if cfg!(windows) { "gh.exe" } else { "gh" }))
        .find(|gh| is_program(gh))
}

#[cfg(unix)]
fn is_program(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_program(path: &Path) -> bool {
    path.is_file()
}

/// `file` must be absolute, so that it cannot be taken for an option.
pub fn verify(
    gh: &Path,
    file: &Path,
    repo: &Repo,
    sha256: &str,
) -> Result<Attestation, Unavailable> {
    debug_assert!(file.is_absolute());
    let mut command = Command::new(gh);
    // Not the folder the download is in.
    if let Some(home) = gh.parent() {
        command.current_dir(home);
    }
    let output = command
        .args(["attestation", "verify"])
        .arg(file)
        .args(["--repo", &repo.to_string()])
        .args(["--hostname", "github.com"])
        .args(["--predicate-type", PROVENANCE])
        .args(["--format", "json"])
        .env_remove("GH_HOST")
        .env_remove("GH_DEBUG")
        .env_remove("GH_FORCE_TTY")
        // Forced colours would end up inside the JSON.
        .env_remove("CLICOLOR_FORCE")
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Unavailable::DidNotStart(e.to_string()))?;
    if output.status.success() {
        return Ok(read_success(&output.stdout, repo, sha256));
    }
    read_failure(
        output.status.code(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    verification_result: VerificationResult,
}

#[derive(Deserialize)]
struct VerificationResult {
    signature: Signature,
    statement: Statement,
}

#[derive(Deserialize)]
struct Signature {
    certificate: Certificate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Certificate {
    #[serde(rename = "sourceRepositoryURI")]
    source_repository_uri: String,
    source_repository_ref: String,
    source_repository_digest: String,
    #[serde(rename = "buildSignerURI")]
    build_signer_uri: String,
    #[serde(default)]
    runner_environment: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    subject: Vec<Subject>,
    predicate_type: String,
}

#[derive(Deserialize)]
struct Subject {
    #[serde(default)]
    digest: std::collections::BTreeMap<String, String>,
}

/// `gh` read the file a second time, so make sure that it vouches for the
/// bytes we saw, and for the repository we asked about.
pub fn read_success(json: &[u8], repo: &Repo, sha256: &str) -> Attestation {
    let entries: Vec<Entry> = match serde_json::from_slice(json) {
        Ok(entries) => entries,
        Err(e) => return Attestation::Failed(format!("gh gave an answer we cannot read: {e}")),
    };
    let expected = format!("https://github.com/{repo}");
    let mut builds: Vec<Provenance> = entries
        .into_iter()
        .map(|entry| entry.verification_result)
        .filter(|result| {
            let is_ours = |s: &Subject| s.digest.get("sha256").is_some_and(|hex| hex == sha256);
            result.statement.predicate_type == PROVENANCE
                && result.statement.subject.iter().any(is_ours)
                && result
                    .signature
                    .certificate
                    .source_repository_uri
                    .eq_ignore_ascii_case(&expected)
        })
        .map(|result| {
            let certificate = result.signature.certificate;
            let signer = certificate.build_signer_uri;
            let workflow = signer.split('@').next().unwrap_or("");
            Provenance {
                source_ref: certificate.source_repository_ref,
                commit: certificate.source_repository_digest,
                workflow: workflow
                    .strip_prefix(&format!("{expected}/"))
                    .unwrap_or(workflow)
                    .into(),
                runner: certificate.runner_environment,
            }
        })
        .collect();
    // The same bytes can come from several runs; a tagged one says the most.
    builds.sort_by_key(|build| !build.source_ref.starts_with("refs/tags/"));
    match builds.into_iter().next() {
        Some(build) => Attestation::Verified(build),
        None => Attestation::Failed(
            "gh's answer was about another file or repository; did the file just change?".into(),
        ),
    }
}

pub fn read_failure(code: Option<i32>, stderr: &str) -> Result<Attestation, Unavailable> {
    if code == Some(4) || stderr.contains("gh auth login") {
        return Err(Unavailable::LoggedOut);
    }
    if stderr.contains("unknown command") || stderr.contains("unknown flag") {
        return Err(Unavailable::TooOld);
    }
    let is_lookup = stderr.contains("/attestations/");
    if (stderr.contains("HTTP 404") && is_lookup) || stderr.contains("no attestations found") {
        return Ok(Attestation::Missing);
    }
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("gh gave no reason");
    let line = line.strip_prefix("Error: ").unwrap_or(line);
    Ok(Attestation::Failed(line.chars().take(300).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &[u8] = include_bytes!("../tests/data/gh-verified.json");
    const SHA256: &str = "29e6f777e10e23d56d4e700edf75e205ce2f5f2ae720e008adde9e66b6678046";

    fn repo(text: &str) -> Repo {
        Repo::parse(text).unwrap()
    }

    #[test]
    fn reads_a_real_answer() {
        let expected = Attestation::Verified(Provenance {
            source_ref: "refs/tags/v0.2.0".into(),
            commit: "3d539626142f708e45118204afd4cf46e2950a4e".into(),
            workflow: ".github/workflows/release.yml".into(),
            runner: "github-hosted".into(),
        });
        assert_eq!(
            read_success(REAL, &repo("Brutus1066/sshlift"), SHA256),
            expected
        );
        assert!(matches!(
            read_success(REAL, &repo("brutus1066/SSHLift"), SHA256),
            Attestation::Verified(_)
        ));
    }

    #[test]
    fn success_for_something_else_is_not_success() {
        fn is_failed(json: &[u8], name: &str, sha256: &str) -> bool {
            matches!(
                read_success(json, &repo(name), sha256),
                Attestation::Failed(_)
            )
        }
        assert!(is_failed(REAL, "Brutus1066/sshlift", &"0".repeat(64)));
        assert!(is_failed(REAL, "Brutus1066/sshlift2", SHA256));
        assert!(is_failed(b"[]", "Brutus1066/sshlift", SHA256));
        assert!(is_failed(b"", "Brutus1066/sshlift", SHA256));
        let other_kind = String::from_utf8_lossy(REAL).replace(PROVENANCE, "https://x.example");
        assert!(is_failed(
            other_kind.as_bytes(),
            "Brutus1066/sshlift",
            SHA256
        ));
    }

    #[test]
    fn sorts_failures() {
        assert_eq!(
            read_failure(
                Some(4),
                "To get started with GitHub CLI, please run:  gh auth login"
            ),
            Err(Unavailable::LoggedOut)
        );
        assert_eq!(
            read_failure(Some(1), "unknown command \"attestation\" for \"gh\""),
            Err(Unavailable::TooOld)
        );
        assert_eq!(
            read_failure(
                Some(1),
                "\nError: HTTP 404: Not Found (https://api.github.com/repos/a/b/attestations/sha256:0)"
            ),
            Ok(Attestation::Missing)
        );
        assert_eq!(
            read_failure(Some(1), "\nError: verifying with issuer \"sigstore.dev\"\n"),
            Ok(Attestation::Failed(
                "verifying with issuer \"sigstore.dev\"".into()
            ))
        );
        assert!(matches!(read_failure(None, ""), Ok(Attestation::Failed(_))));
    }

    #[test]
    fn another_missing_page_is_not_a_missing_attestation() {
        assert!(matches!(
            read_failure(
                Some(1),
                "Error: HTTP 404: Not Found (https://tuf.example/root)"
            ),
            Ok(Attestation::Failed(_))
        ));
    }

    /// A stand-in `gh` that succeeds only when started the right way.
    #[cfg(unix)]
    #[test]
    fn starts_gh_with_a_clean_environment() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let gh = dir.path().join("gh");
        let answer = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/gh-verified.json");
        let script = format!(
            "#!/bin/sh
[ -z \"$CLICOLOR_FORCE$GH_HOST$GH_FORCE_TTY\" ] || exit 1
             [ \"$1 $2 $3 $4 $5\" = 'attestation verify /x/-f --repo Brutus1066/sshlift' ] || exit 1
             cat '{answer}'
"
        );
        std::fs::write(&gh, script).unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: no other test in this program reads or writes these.
        unsafe {
            std::env::set_var("CLICOLOR_FORCE", "1");
            std::env::set_var("GH_HOST", "evil.example");
        }
        let result = verify(&gh, Path::new("/x/-f"), &repo("Brutus1066/sshlift"), SHA256);
        assert!(matches!(result, Ok(Attestation::Verified(_))), "{result:?}");
    }

    #[test]
    fn never_picks_a_planted_gh() {
        let dir = tempfile::tempdir().unwrap();
        let (downloads, programs) = (dir.path().join("downloads"), dir.path().join("programs"));
        for folder in [&downloads, &programs] {
            std::fs::create_dir(folder).unwrap();
            let gh = folder.join(if cfg!(windows) { "gh.exe" } else { "gh" });
            std::fs::write(&gh, "").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let path = std::env::join_paths([Path::new("."), Path::new(""), &downloads, &programs]);
        let path = path.unwrap();
        let avoid = [downloads.clone()];
        let found = find(Some(&path), &avoid).unwrap();
        assert_eq!(found.parent(), Some(programs.as_path()));
        assert_eq!(find(Some(downloads.as_os_str()), &avoid), None);
        assert_eq!(find(None, &avoid), None);
    }
}
