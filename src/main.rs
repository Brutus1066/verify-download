use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::cell::OnceCell;
use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use verify_download::attest::{self, Attestation};
use verify_download::github::{Api, ApiError, Catalog, Project};
use verify_download::hash;
use verify_download::keys::Keys;
use verify_download::origin::{self, Origin, Place};
use verify_download::report::{self, Report, clean};
use verify_download::sums::{self, Digest, Sums};
use verify_download::target::{Source, parse_sha256, parse_sha512, parse_source, parse_tag};
use verify_download::verdict::{Evidence, circumstances, decide};

/// Is this download really from that GitHub project?
#[derive(Parser)]
#[command(
    version,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    after_help = "Answers and exit codes:
  0  BUILT BY THIS REPO   a signed record says that the project built exactly this file
  0  MATCHES THE RELEASE  the same file as in the release
  1  DOES NOT MATCH       the release has another file under this name
  2  CAN'T TELL           nothing to compare with, not everything could be read, or an error

With several files, the most serious one decides: 1, then 2.
It does not look for malware: a project can publish that, too.

Examples:
  verify-download tool.zip
  verify-download tool.zip --repo owner/tool
  verify-download *.zip --sums SHA256SUMS.txt
  verify-download hash tool.zip"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    check: Check,
}

#[derive(Subcommand)]
enum Command {
    /// Show the SHA-256, SHA-512 and BLAKE3 of files
    Hash {
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,
        /// Print JSON instead of text. Several files give a list
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct Check {
    /// The files, exactly as you downloaded them
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,
    /// The project: OWNER/NAME or its github.com address. Without it, what your browser noted
    #[arg(short, long, value_parser = parse_source, conflicts_with = "offline")]
    repo: Option<Source>,
    /// Accept only this release
    #[arg(short, long, value_parser = parse_tag, conflicts_with = "offline")]
    tag: Option<String>,
    /// Accept only a file with a signed build record that holds
    #[arg(long, conflicts_with = "offline")]
    require_attestation: bool,
    /// If GitHub has no fingerprint, download the published file and compare
    #[arg(long, conflicts_with = "offline")]
    fetch: bool,
    /// Compare with a checksum list, such as SHA256SUMS.txt; works offline
    #[arg(long, value_name = "LIST", group = "offline")]
    sums: Option<PathBuf>,
    /// Compare with this SHA-256; works offline
    #[arg(long, value_name = "DIGEST", group = "offline", value_parser = parse_sha256)]
    sha256: Option<String>,
    /// Compare with this SHA-512; works offline
    #[arg(long, value_name = "DIGEST", group = "offline", value_parser = parse_sha512)]
    sha512: Option<String>,
    /// Print JSON instead of text. Several files give a list
    #[arg(long)]
    json: bool,
}

/// An exit code, and what to print.
type Answer = Result<(u8, String, Value), String>;

fn main() -> ExitCode {
    // Windows leaves "*.zip" to the program.
    let cli = Cli::parse_from(wild::args_os());
    match cli.command {
        Some(Command::Hash { files, json }) => print(&files, json, show_hashes),
        None => {
            let check = cli.check;
            let list = match check.sums.as_deref().map(read_sums).transpose() {
                Ok(list) => list,
                Err(why) => return fail(&why),
            };
            if (check.sha256.is_some() || check.sha512.is_some()) && check.files.len() > 1 {
                return fail("one digest is for one file; use --sums for several");
            }
            let mut github = GitHub::new();
            print(&check.files, check.json, |file| match (&list, &check.sha256, &check.sha512) {
                (Some(list), ..) => compare(file, list.find(&name_of(file))?, true),
                (_, Some(hex), _) => compare(file, &Digest::Sha256(hex.clone()), false),
                (.., Some(hex)) => compare(file, &Digest::Sha512(hex.clone()), false),
                _ => github.check(file, &check),
            })
        }
    }
}

fn fail(why: &str) -> ExitCode {
    let _ = writeln!(anstream::stderr(), "error: {}", clean(why));
    ExitCode::from(2)
}

fn print(files: &[PathBuf], as_json: bool, mut each: impl FnMut(&Path) -> Answer) -> ExitCode {
    let mut out = anstream::stdout().lock();
    let mut written: std::io::Result<()> = Ok(());
    let mut code = 0;
    let mut list = Vec::new();
    let mut is_first = true;
    for file in files {
        let (new, text, value) = each(file).unwrap_or_else(|why| {
            let why = format!("{}: {why}", file.display());
            if !as_json {
                let _ = writeln!(anstream::stderr(), "error: {}", clean(&why));
            }
            (2, String::new(), json!({ "file": name_of(file), "error": why, "exit_code": 2 }))
        });
        // 1 weighs more than 2.
        code = match (code, new) {
            (0, new) => new,
            (old, 0) => old,
            (old, new) => old.min(new),
        };
        if as_json {
            list.push(value);
        } else if !text.is_empty() {
            let gap = if is_first { "" } else { "\n" };
            is_first = false;
            written = written.and_then(|()| write!(out, "{gap}{text}")).and_then(|()| out.flush());
        }
    }
    if as_json {
        let value = if list.len() == 1 { list.remove(0) } else { Value::Array(list) };
        written = writeln!(out, "{value:#}").and_then(|()| out.flush());
    }
    match written {
        // Nobody reads on, as with "| head". The answer stands.
        Err(e) if e.kind() != ErrorKind::BrokenPipe => ExitCode::from(2),
        _ => ExitCode::from(code),
    }
}

fn show_hashes(file: &Path) -> Answer {
    let hashes = hash::all(file).map_err(|e| e.to_string())?;
    let (text, value) = report::hashes(&name_of(file), &hashes);
    Ok((0, text, value))
}

fn read_sums(path: &Path) -> Result<Sums, String> {
    const MOST: u64 = 16 * 1024 * 1024;
    let read = || {
        if std::fs::metadata(path).map_err(|e| e.to_string())?.len() > MOST {
            return Err("it is too large for a checksum list".into());
        }
        sums::read(&std::fs::read(path).map_err(|e| e.to_string())?)
    };
    read().map_err(|e| format!("{}: {e}", path.display()))
}

fn compare(file: &Path, given: &Digest, is_from_list: bool) -> Answer {
    let name = name_of(file);
    let (kind, ours, given) = match given {
        Digest::Sha256(hex) => ("sha256", hash::sha256(file).map(|h| h.sha256), hex),
        Digest::Sha512(hex) => ("sha512", hash::all(file).map(|h| h.sha512), hex),
    };
    let (verdict, text, value) = report::digest(&name, kind, &ours.map_err(|e| e.to_string())?, given, is_from_list);
    Ok((verdict.exit_code(), text, value))
}

/// Everything read so far, so that several files of one project cost few requests.
struct GitHub {
    api: Api,
    projects: Vec<(Place, Project)>,
    catalogs: HashMap<(u64, Option<String>), Catalog>,
    latest: HashMap<(u64, String), Option<String>>,
    keys: OnceCell<Keys>,
}

impl GitHub {
    fn new() -> Self {
        Self { api: Api::new(token()), projects: Vec::new(), catalogs: HashMap::new(), latest: HashMap::new(), keys: OnceCell::new() }
    }

    fn check(&mut self, path: &Path, options: &Check) -> Answer {
        let mut name = name_of(path);
        let (place, given_tag) = match &options.repo {
            Some(source) => (Place::Named(source.repo.clone()), source.tag.clone()),
            None => {
                // Asked first: without the file there is no note either.
                std::fs::metadata(path).map_err(|e| e.to_string())?;
                let (project, tag, published_name) = from_note(origin::of(path))?;
                name = published_name.unwrap_or(name);
                (project, tag)
            }
        };
        let tag = match (options.tag.clone(), given_tag) {
            (Some(a), Some(b)) if a != b => return Err(format!("the address is for release {b}, but --tag says {a}")),
            (a, b) => a.or(b),
        };

        let file = hash::sha256(path).map_err(|e| e.to_string())?;
        let project = self.project(&place)?;
        let repo = &project.repo;
        let catalog = self.catalogs.entry((project.id, tag.clone())).or_insert_with(|| Catalog::new(repo, tag.as_deref()));
        let mut search = catalog.search(&self.api, &file, &name);
        if options.fetch {
            self.api.fetch_undecided(repo, &file, &mut search);
        }
        let wanted = tag.as_deref().or(search.found.as_ref().map(|found| found.tag.as_str()));
        let listed = self.api.attestations(repo, &file.sha256);
        let attestation = attest::check(listed, &file.sha256, &project, wanted, || self.keys.get_or_init(Keys::current));

        let mut decision = decide(&Evidence {
            repo,
            tag: tag.as_deref(),
            name: &name,
            file: &file,
            search: &search,
            attestation: &attestation,
            needs_attestation: options.require_attestation,
        });
        let notes = &mut decision.notes;
        match &place {
            Place::Named(asked) if options.repo.is_some() => {
                if !project.repo.is_same(asked) {
                    notes.push(format!("{asked} is now called {repo}."));
                }
            }
            _ => notes.insert(0, format!("Your browser noted that it came from {repo}.")),
        }
        let is_built = matches!(attestation, Attestation::Verified(_));
        notes.extend(circumstances(&project, search.found.as_ref(), is_built, jiff::Timestamp::now()));
        if let Some(found) = search.found.as_ref().filter(|_| options.tag.is_none()) {
            let newer = self.latest.entry((project.id, found.tag.clone())).or_insert_with(|| catalog.newer(&self.api, found));
            if let Some(newer) = newer {
                notes.push(format!("There is a newer release: {newer}."));
            }
        }
        if let Attestation::Verified(_) = &attestation
            && let Some(why) = self.keys.get().and_then(|keys| keys.outdated.as_ref())
        {
            notes.push(format!(
                "The signature was checked with the keys built into this program, because the current ones could not be fetched: {why}."
            ));
        }
        let name = name_of(path);
        let report =
            Report { name: &name, file: &file, repo, found: search.found.as_ref(), attestation: &attestation, decision: &decision };
        Ok((decision.verdict.exit_code(), report.text(), report.json()))
    }

    fn project(&mut self, place: &Place) -> Result<Project, String> {
        if let Some((_, project)) = self.projects.iter().find(|(known, _)| known == place) {
            return Ok(project.clone());
        }
        let project = match place {
            Place::Named(repo) => self.api.project(repo).map_err(|e| match e {
                ApiError::NotFound => format!("GitHub has no public repository {repo}; check the spelling"),
                e => e.to_string(),
            }),
            Place::Id(id) => self.api.project_by_id(*id).map_err(|e| match e {
                // Taken down, very often because it was a fake.
                ApiError::NotFound => "the GitHub project it came from is gone or private now; be careful with this file".into(),
                e => e.to_string(),
            }),
        }?;
        self.projects.push((place.clone(), project.clone()));
        Ok(project)
    }
}

/// The project, the release and the published name, or why the note does not say.
fn from_note(origin: Origin) -> Result<(Place, Option<String>, Option<String>), String> {
    let help = "add --repo OWNER/NAME, the project it should be from";
    Err(match origin {
        Origin::Release { project, tag, name } => return Ok((project, tag, name)),
        Origin::SourceCode(repo) => {
            format!(
                "it is an archive that GitHub made of the source code of {repo}. GitHub publishes no fingerprint for those, so nothing can be compared"
            )
        }
        Origin::SomewhereOnGitHub => format!("your browser noted only that it came from GitHub, not from which project; {help}"),
        Origin::Elsewhere(host) => {
            format!(
                "your browser noted that it came from {host}, and only GitHub can be asked. If {host} shows a checksum, use --sha256 or --sums"
            )
        }
        Origin::Unknown => format!("nothing is noted about where it came from; {help}, or use --sha256 or --sums"),
    })
}

/// The same variables `gh` reads, in the same order. It is only sent to api.github.com.
fn token() -> Option<String> {
    ["GH_TOKEN", "GITHUB_TOKEN"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .map(|token| token.trim().to_string())
        .find(|token| !token.is_empty())
}

fn name_of(path: &Path) -> String {
    path.file_name().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}
