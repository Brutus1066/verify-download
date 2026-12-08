//! What GitHub says about a repository's releases.

use crate::hash::{self, Sha256Sum};
use crate::target::Repo;
use serde::Deserialize;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PER_PAGE: usize = 50;
const MAX_PAGES: usize = 20;
/// GitHub stores at most this many files in a release.
const MAX_ASSETS: usize = 1000;
const MAX_BODY: u64 = 64 * 1024 * 1024;
pub const PROVENANCE: &str = "https://slsa.dev/provenance/v1";

#[derive(Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Asset {
    pub id: u64,
    pub name: String,
    pub size: u64,
    /// Missing on files uploaded before GitHub recorded it.
    pub digest: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ApiError {
    NotFound,
    RateLimited { minutes: Option<u64> },
    BadToken,
    Other(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "GitHub has no such page"),
            Self::RateLimited { minutes: Some(m) } => write!(
                f,
                "GitHub's hourly request limit is used up; it resets in {m} min"
            ),
            Self::RateLimited { minutes: None } => {
                write!(f, "GitHub is refusing requests for now")
            }
            Self::BadToken => write!(f, "GitHub rejected the token in GH_TOKEN or GITHUB_TOKEN"),
            Self::Other(text) => write!(f, "{text}"),
        }
    }
}

pub struct Api {
    agent: ureq::Agent,
    base: String,
    token: Option<String>,
}

impl Api {
    pub fn new(token: Option<String>) -> Self {
        Self::build("https://api.github.com", token, true)
    }

    /// For tests: a stand-in server on this computer.
    #[doc(hidden)]
    pub fn local(base: &str) -> Self {
        Self::build(base, None, false)
    }

    fn build(base: &str, token: Option<String>, https_only: bool) -> Self {
        // Following a redirect drops the token, because ureq never forwards it.
        let config = ureq::Agent::config_builder()
            .https_only(https_only)
            .max_redirects(5)
            .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .user_agent(concat!("verify-download/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: config.into(),
            base: base.into(),
            token,
        }
    }

    fn get(&self, path: &str, accept: &str) -> Result<ureq::http::Response<ureq::Body>, ApiError> {
        let mut request = self
            .agent
            .get(format!("{}{path}", self.base))
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let response = request
            .call()
            .map_err(|e| ApiError::Other(format!("could not reach GitHub: {e}")))?;
        let header = |name: &str| response.headers().get(name)?.to_str().ok();
        match response.status().as_u16() {
            200 => Ok(response),
            404 => Err(ApiError::NotFound),
            401 => Err(ApiError::BadToken),
            status @ (403 | 429) => {
                let is_used_up = header("x-ratelimit-remaining") == Some("0");
                if !is_used_up && status == 403 && header("retry-after").is_none() {
                    return Err(ApiError::Other("GitHub refused access (403)".into()));
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let minutes = header("x-ratelimit-reset")
                    .filter(|_| is_used_up)
                    .and_then(|reset| reset.parse::<u64>().ok())
                    .map(|reset| reset.saturating_sub(now).div_ceil(60).max(1));
                Err(ApiError::RateLimited { minutes })
            }
            status => Err(ApiError::Other(format!(
                "GitHub answered with status {status}"
            ))),
        }
    }

    /// The parsed answer, and whether there are more pages.
    fn json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<(T, bool), ApiError> {
        let response = self.get(path, "application/vnd.github+json")?;
        let has_more = response
            .headers()
            .get("link")
            .and_then(|link| link.to_str().ok())
            .is_some_and(|link| link.contains("rel=\"next\""));
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(MAX_BODY)
            .read_to_end(&mut body)
            .map_err(|e| ApiError::Other(format!("GitHub's answer was cut off: {e}")))?;
        let value = serde_json::from_slice(&body)
            .map_err(|e| ApiError::Other(format!("GitHub's answer made no sense: {e}")))?;
        Ok((value, has_more))
    }

    /// The repository's current name; a renamed one still answers to the old.
    pub fn repo(&self, repo: &Repo) -> Result<Repo, ApiError> {
        #[derive(Deserialize)]
        struct Answer {
            full_name: String,
        }
        let (answer, _) = self.json::<Answer>(&format!("/repos/{repo}"))?;
        Repo::parse(&answer.full_name).map_err(ApiError::Other)
    }

    /// Looks for the file in one release, or in all of them, newest first.
    pub fn search(&self, repo: &Repo, tag: Option<&str>, file: &Sha256Sum, name: &str) -> Search {
        let mut search = Search::default();
        if let Some(tag) = tag {
            let path = format!("/repos/{repo}/releases/tags/{}", encode(tag));
            match self.json::<Release>(&path) {
                Ok((release, _)) => {
                    search.add(&release, file, name);
                    search.is_complete = search.problem.is_none();
                }
                Err(ApiError::NotFound) => {
                    search.problem = Some(format!("{repo} has no release {tag}"));
                }
                Err(e) => search.problem = Some(unread(&e)),
            }
            return search;
        }
        for page in 1..=MAX_PAGES {
            let path = format!("/repos/{repo}/releases?per_page={PER_PAGE}&page={page}");
            match self.json::<Vec<Release>>(&path) {
                Ok((releases, has_more)) => {
                    for release in &releases {
                        search.add(release, file, name);
                    }
                    search.is_complete = !has_more && search.problem.is_none();
                    if search.found.is_some() || !has_more {
                        return search;
                    }
                }
                Err(e) => {
                    search.problem = Some(unread(&e));
                    return search;
                }
            }
        }
        search.problem = Some(format!(
            "There are more than {} releases, and only the newest were read",
            PER_PAGE * MAX_PAGES
        ));
        search
    }

    /// Downloads published files that have no fingerprint and compares them.
    /// Nothing is kept on disk.
    pub fn fetch_undecided(&self, repo: &Repo, file: &Sha256Sum, search: &mut Search) {
        for twin in &mut search.same_name {
            if twin.differs || search.found.is_some() {
                continue;
            }
            let path = format!("/repos/{repo}/releases/assets/{}", twin.id);
            let published = self
                .get(&path, "application/octet-stream")
                .and_then(|response| {
                    // One byte more than expected is enough to see a difference.
                    let body = response.into_body().into_reader().take(file.size + 1);
                    hash::sha256_of(body)
                        .map_err(|e| ApiError::Other(format!("the download stopped: {e}")))
                });
            match published {
                Ok(published) if published == *file => {
                    search.found = Some(Found {
                        tag: twin.tag.clone(),
                        asset: twin.asset.clone(),
                        url: twin.url.clone(),
                        was_fetched: true,
                    });
                }
                // A short answer is a broken download, not a different file.
                Ok(published) if published.size != file.size => {
                    search.fetch_failed = true;
                    search.problem =
                        Some("The published file did not arrive whole; try again".into());
                }
                Ok(_) => twin.differs = true,
                Err(e) => {
                    search.fetch_failed = true;
                    search.problem = Some(format!("The published file could not be read: {e}"));
                }
            }
        }
    }

    /// Whether GitHub holds build attestations for these bytes. This does not
    /// check their signatures.
    pub fn has_attestation(&self, repo: &Repo, sha256: &str) -> Result<bool, ApiError> {
        #[derive(Deserialize)]
        struct Answer {
            attestations: Vec<serde::de::IgnoredAny>,
        }
        let path = format!(
            "/repos/{repo}/attestations/sha256:{sha256}?per_page=1&predicate_type={}",
            encode(PROVENANCE).replace('/', "%2F")
        );
        match self.json::<Answer>(&path) {
            Ok((answer, _)) => Ok(!answer.attestations.is_empty()),
            Err(ApiError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn unread(error: &ApiError) -> String {
    format!("Not all releases could be read: {error}")
}

/// The release file with the same contents as ours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub tag: String,
    pub asset: String,
    pub url: String,
    /// Compared by downloading it, because GitHub had no fingerprint.
    pub was_fetched: bool,
}

/// A release file that shares our file's name but is not known to be equal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SameName {
    pub tag: String,
    pub asset: String,
    pub url: String,
    pub id: u64,
    pub size: u64,
    /// False when GitHub has no fingerprint and the sizes are equal.
    pub differs: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Search {
    pub found: Option<Found>,
    pub same_name: Vec<SameName>,
    pub releases: usize,
    pub assets: usize,
    /// Every release that could hold the file was read.
    pub is_complete: bool,
    pub fetch_failed: bool,
    /// A sentence without its full stop.
    pub problem: Option<String>,
}

impl Search {
    pub fn add(&mut self, release: &Release, file: &Sha256Sum, name: &str) {
        // Only the owner sees drafts, so they are not published.
        if release.draft {
            return;
        }
        self.releases += 1;
        self.assets += release.assets.len();
        if release.assets.len() >= MAX_ASSETS {
            self.problem = Some(format!(
                "Release {} has too many files to read them all",
                release.tag_name
            ));
        }
        for asset in &release.assets {
            let sha256 = asset
                .digest
                .as_deref()
                .and_then(|digest| digest.strip_prefix("sha256:"))
                .filter(|hex| hex.len() == 64);
            if sha256.is_some_and(|hex| hex.eq_ignore_ascii_case(&file.sha256)) {
                self.found.get_or_insert(Found {
                    tag: release.tag_name.clone(),
                    asset: asset.name.clone(),
                    url: release.html_url.clone(),
                    was_fetched: false,
                });
            } else if is_same_name(name, &asset.name) {
                self.same_name.push(SameName {
                    tag: release.tag_name.clone(),
                    asset: asset.name.clone(),
                    url: release.html_url.clone(),
                    id: asset.id,
                    size: asset.size,
                    differs: sha256.is_some() || asset.size != file.size,
                });
            }
        }
    }
}

/// Browsers save a second copy of `a.zip` as `a (1).zip` or `a(1).zip`.
fn is_same_name(ours: &str, published: &str) -> bool {
    if ours == published {
        return true;
    }
    let Some((before, rest)) = ours.rsplit_once('(') else {
        return false;
    };
    let Some((number, after)) = rest.split_once(')') else {
        return false;
    };
    !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && format!("{}{after}", before.trim_end()) == published
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_second_copies() {
        assert!(is_same_name("a.zip", "a.zip"));
        assert!(is_same_name("a (1).zip", "a.zip"));
        assert!(is_same_name("a(12).tar.gz", "a.tar.gz"));
        assert!(!is_same_name("a (x).zip", "a.zip"));
        assert!(!is_same_name("a ().zip", "a.zip"));
        assert!(!is_same_name("b (1).zip", "a.zip"));
    }

    #[test]
    fn encodes_tags() {
        assert_eq!(encode("cli/v1+x#é"), "cli/v1%2Bx%23%C3%A9");
    }
}
