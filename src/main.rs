use clap::{Args, CommandFactory, Parser, Subcommand, error::ErrorKind};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use verify_download::gh::{self, Attestation, Unavailable};
use verify_download::github::{Api, ApiError};
use verify_download::hash;
use verify_download::report::{self, Report};
use verify_download::target::{Repo, Source, parse_sha256, parse_sha512, parse_source, parse_tag};
use verify_download::verdict::{Evidence, decide};

/// Check that a file you downloaded is the one its GitHub project published.
#[derive(Parser)]
#[command(
    version,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    after_help = "Examples:
  verify-download tool.zip --repo owner/tool
  verify-download tool.zip --sha256 9f86d081884c7d65...
  verify-download hash tool.zip

Exit codes: 0 it checks out, 1 it does not match, 2 error, 3 can't tell."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    check: Check,
}

#[derive(Subcommand)]
enum Command {
    /// Show a file's SHA-256, SHA-512 and BLAKE3
    Hash {
        file: PathBuf,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct Check {
    /// The file, exactly as you downloaded it
    #[arg(required = true)]
    file: Option<PathBuf>,
    /// The project: OWNER/NAME or its github.com address
    #[arg(short, long, value_parser = parse_source)]
    repo: Option<Source>,
    /// Accept only this release
    #[arg(short, long, requires = "repo", value_parser = parse_tag)]
    tag: Option<String>,
    /// Accept only a file with a verified build attestation
    #[arg(long, requires = "repo")]
    require_attestation: bool,
    /// If GitHub has no fingerprint, download the published file and compare
    #[arg(long, requires = "repo")]
    fetch: bool,
    /// Compare with this SHA-256 instead; works offline
    #[arg(long, value_name = "DIGEST", conflicts_with_all = ["repo", "tag", "require_attestation", "fetch"], value_parser = parse_sha256)]
    sha256: Option<String>,
    /// Compare with this SHA-512 instead; works offline
    #[arg(long, value_name = "DIGEST", conflicts_with_all = ["repo", "tag", "require_attestation", "fetch", "sha256"], value_parser = parse_sha512)]
    sha512: Option<String>,
    /// Machine-readable output
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Hash { file, json }) => show_hashes(&file, json),
        None => check(cli.check),
    };
    match result {
        Ok((code, text)) => {
            // A closed pipe must not change the answer in the exit code.
            let mut out = anstream::stdout().lock();
            let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
            ExitCode::from(code)
        }
        Err(text) => {
            let _ = writeln!(anstream::stderr(), "error: {}", report::clean(&text));
            ExitCode::from(2)
        }
    }
}

type Answer = Result<(u8, String), String>;

fn show_hashes(file: &Path, json: bool) -> Answer {
    let hashes = hash::all(file).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok((0, report::hashes(&name_of(file), &hashes, json)))
}

fn check(check: Check) -> Answer {
    let path = check.file.expect("clap requires it");
    let name = name_of(&path);
    let unreadable = |e| format!("{}: {e}", path.display());

    if let Some(given) = check.sha256 {
        let ours = hash::sha256(&path).map_err(unreadable)?.sha256;
        let (verdict, text) = report::digest(&name, "sha256", &ours, &given, check.json);
        return Ok((verdict.exit_code(), text));
    }
    if let Some(given) = check.sha512 {
        let ours = hash::all(&path).map_err(unreadable)?.sha512;
        let (verdict, text) = report::digest(&name, "sha512", &ours, &given, check.json);
        return Ok((verdict.exit_code(), text));
    }
    let Some(source) = check.repo else {
        Cli::command()
            .error(
                ErrorKind::MissingRequiredArgument,
                "say what to check it against: --repo OWNER/NAME, or --sha256 DIGEST",
            )
            .exit()
    };
    let tag = match (check.tag, source.tag) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "the address is for release {b}, but --tag says {a}"
            ));
        }
        (a, b) => a.or(b),
    };

    let file = hash::sha256(&path).map_err(unreadable)?;
    let api = Api::new(token());
    let repo = api.repo(&source.repo).map_err(|e| match e {
        ApiError::NotFound => format!(
            "GitHub has no public repository {}; check the spelling",
            source.repo
        ),
        e => e.to_string(),
    })?;
    let mut search = api.search(&repo, tag.as_deref(), &file, &name);
    if check.fetch {
        api.fetch_undecided(&repo, &file, &mut search);
    }
    let attestation = attestation(&api, &path, &repo, &file.sha256)?;
    let mut decision = decide(&Evidence {
        repo: &repo,
        tag: tag.as_deref(),
        file: &file,
        search: &search,
        attestation: &attestation,
        needs_attestation: check.require_attestation,
    });
    if !repo.is_same(&source.repo) {
        let moved = format!("{} is now called {repo}.", source.repo);
        decision.notes.push(moved);
    }
    let report = Report {
        name: &name,
        file: &file,
        repo: &repo,
        found: search.found.as_ref(),
        attestation: &attestation,
        decision: &decision,
    };
    let text = if check.json {
        report.json()
    } else {
        report.text()
    };
    Ok((decision.verdict.exit_code(), text))
}

fn attestation(api: &Api, path: &Path, repo: &Repo, sha256: &str) -> Result<Attestation, String> {
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    let mut avoid: Vec<PathBuf> = path.parent().map(Into::into).into_iter().collect();
    avoid.extend(std::env::current_dir());
    let result = match gh::find(std::env::var_os("PATH").as_deref(), &avoid) {
        Some(gh) => gh::verify(&gh, &path, repo, sha256),
        None => Err(Unavailable::NotInstalled),
    };
    Ok(
        result.unwrap_or_else(|why| match api.has_attestation(repo, sha256) {
            Ok(true) => Attestation::Unchecked(why.to_string()),
            Ok(false) => Attestation::Missing,
            Err(e) => Attestation::Unknown(e.to_string()),
        }),
    )
}

/// The same variables `gh` reads, in the same order.
fn token() -> Option<String> {
    ["GH_TOKEN", "GITHUB_TOKEN"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .map(|token| token.trim().to_string())
        .find(|token| !token.is_empty())
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}
