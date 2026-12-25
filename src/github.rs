//! What GitHub says about a repository, its releases and its attestations.

use crate::attest::PROVENANCE;
use crate::hash::{self, Sha256Sum};
use crate::target::Repo;
use serde::Deserialize;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PER_PAGE: usize = 50;
/// For projects whose releases have so many files that GitHub cannot list 50 in time.
const SMALL_PAGE: usize = 5;
const MAX_RELEASES: usize = 1000;
/// GitHub stores at most this many files in a release.
const MAX_ASSETS: usize = 1000;
const MAX_BODY: u64 = 64 * 1024 * 1024;
const MAX_BUNDLE: usize = 16 * 1024 * 1024;
/// A file that several workflows built has a few attestations, not hundreds.
const MAX_ATTESTATIONS: usize = 30;

/// A repository as it is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    pub id: u64,
    pub repo: Repo,
    /// Such as `2026-12-24T10:00:00Z`.
    pub created_at: String,
    pub fork_of: Option<String>,
}

/// The attestations for one file, unchecked.
#[derive(Debug, Default)]
pub struct Attestations {
    /// Each one as JSON.
    pub bundles: Vec<String>,
    /// Why some are missing here.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    /// GitHub locked it when it came out: nobody can swap its files.
    #[serde(default)]
    pub immutable: bool,
    pub published_at: Option<String>,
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
    pub updated_at: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ApiError {
    NotFound,
    RateLimited {
        minutes: Option<u64>,
    },
    BadToken,
    /// GitHub could not answer, often because the answer is long.
    Busy(u16),
    Other(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "GitHub has no such page"),
            Self::RateLimited { minutes: Some(m) } => write!(f, "GitHub's hourly request limit is used up; it resets in {m} min"),
            Self::RateLimited { minutes: None } => {
                write!(f, "GitHub is refusing requests for now")
            }
            Self::BadToken => write!(f, "GitHub rejected the token in GH_TOKEN or GITHUB_TOKEN"),
            Self::Busy(status) => write!(f, "GitHub could not answer in time (status {status}); try again later"),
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

    #[doc(hidden)]
    pub fn local_with_token(base: &str, token: &str) -> Self {
        Self::build(base, Some(token.into()), false)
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
        Self { agent: config.into(), base: base.into(), token }
    }

    fn get(&self, path: &str, accept: &str) -> Result<ureq::http::Response<ureq::Body>, ApiError> {
        let mut request =
            self.agent.get(format!("{}{path}", self.base)).header("Accept", accept).header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let response = request.call().map_err(|e| ApiError::Other(format!("could not reach GitHub: {e}")))?;
        let header = |name: &str| response.headers().get(name)?.to_str().ok();
        match response.status().as_u16() {
            200 => Ok(response),
            404 => Err(ApiError::NotFound),
            status @ (502..=504) => Err(ApiError::Busy(status)),
            401 => Err(ApiError::BadToken),
            status @ (403 | 429) => {
                let is_used_up = header("x-ratelimit-remaining") == Some("0");
                if !is_used_up && status == 403 && header("retry-after").is_none() {
                    return Err(ApiError::Other("GitHub refused access (403)".into()));
                }
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let minutes = header("x-ratelimit-reset")
                    .filter(|_| is_used_up)
                    .and_then(|reset| reset.parse::<u64>().ok())
                    .map(|reset| reset.saturating_sub(now).div_ceil(60).max(1));
                Err(ApiError::RateLimited { minutes })
            }
            status => Err(ApiError::Other(format!("GitHub answered with status {status}"))),
        }
    }

    /// The parsed answer, and whether there are more pages.
    fn json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<(T, bool), ApiError> {
        let response = self.get(path, "application/vnd.github+json")?;
        let has_more = response.headers().get("link").and_then(|link| link.to_str().ok()).is_some_and(|link| link.contains("rel=\"next\""));
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(MAX_BODY)
            .read_to_end(&mut body)
            .map_err(|e| ApiError::Other(format!("GitHub's answer was cut off: {e}")))?;
        let value = serde_json::from_slice(&body).map_err(|e| ApiError::Other(format!("GitHub's answer made no sense: {e}")))?;
        Ok((value, has_more))
    }

    /// The repository as it is now; a renamed one still answers to the old name.
    pub fn project(&self, repo: &Repo) -> Result<Project, ApiError> {
        self.project_at(&format!("/repos/{repo}"))
    }

    pub fn project_by_id(&self, id: u64) -> Result<Project, ApiError> {
        self.project_at(&format!("/repositories/{id}"))
    }

    fn project_at(&self, path: &str) -> Result<Project, ApiError> {
        #[derive(Deserialize)]
        struct Answer {
            id: u64,
            full_name: String,
            #[serde(default)]
            created_at: String,
            parent: Option<Parent>,
        }
        #[derive(Deserialize)]
        struct Parent {
            full_name: String,
        }
        let (answer, _) = self.json::<Answer>(path)?;
        Ok(Project {
            id: answer.id,
            repo: Repo::parse(&answer.full_name).map_err(ApiError::Other)?,
            created_at: answer.created_at,
            fork_of: answer.parent.map(|parent| parent.full_name),
        })
    }

    /// The release GitHub calls the latest.
    pub fn latest(&self, repo: &Repo) -> Result<Release, ApiError> {
        Ok(self.json(&format!("/repos/{repo}/releases/latest"))?.0)
    }

    /// Downloads published files that have no fingerprint and compares them.
    /// Nothing is kept on disk.
    pub fn fetch_undecided(&self, repo: &Repo, file: &Sha256Sum, search: &mut Search) {
        for twin in &mut search.same_name {
            if twin.differs || search.found.is_some() {
                continue;
            }
            let path = format!("/repos/{repo}/releases/assets/{}", twin.id);
            let published = self.get(&path, "application/octet-stream").and_then(|response| {
                // One byte more than expected is enough to see a difference.
                let body = response.into_body().into_reader().take(file.size + 1);
                hash::sha256_of(body).map_err(|e| ApiError::Other(format!("the download stopped: {e}")))
            });
            match published {
                Ok(published) if published == *file => {
                    search.found = Some(Found {
                        tag: twin.tag.clone(),
                        asset: twin.asset.clone(),
                        url: twin.url.clone(),
                        was_fetched: true,
                        published_at: twin.published_at.clone(),
                        uploaded_at: twin.uploaded_at.clone(),
                        is_locked: twin.is_locked,
                    });
                }
                // A short answer is a broken download, not a different file.
                Ok(published) if published.size != file.size => {
                    search.fetch_failed = true;
                    search.problem = Some("The published file did not arrive whole; try again".into());
                }
                Ok(_) => twin.differs = true,
                Err(e) => {
                    search.fetch_failed = true;
                    search.problem = Some(format!("The published file could not be read: {e}"));
                }
            }
        }
    }

    /// The build attestations for these bytes. Nothing about them is checked here.
    pub fn attestations(&self, repo: &Repo, sha256: &str) -> Result<Attestations, ApiError> {
        #[derive(Deserialize)]
        struct Answer {
            attestations: Vec<Listed>,
        }
        #[derive(Deserialize)]
        struct Listed {
            bundle: Option<serde_json::Value>,
            /// Where GitHub keeps it when it is not in the answer itself.
            bundle_url: Option<String>,
        }
        let kind = encode(PROVENANCE).replace('/', "%2F");
        let path = format!("/repos/{repo}/attestations/sha256:{sha256}?per_page={MAX_ATTESTATIONS}&predicate_type={kind}");
        let (answer, has_more) = match self.json::<Answer>(&path) {
            Ok(answer) => answer,
            Err(ApiError::NotFound) => return Ok(Attestations::default()),
            Err(e) => return Err(e),
        };
        let mut found = Attestations::default();
        if has_more {
            found.problem = Some(format!("there are more than {MAX_ATTESTATIONS} attestations, and only the newest were read"));
        }
        for listed in answer.attestations {
            match (listed.bundle, listed.bundle_url) {
                (Some(bundle), _) => found.bundles.push(bundle.to_string()),
                (None, Some(url)) => match self.bundle_at(&url) {
                    Ok(bundle) => found.bundles.push(bundle),
                    Err(e) => found.problem = Some(format!("an attestation could not be downloaded: {e}")),
                },
                (None, None) => found.problem = Some("GitHub lists an attestation without its contents".into()),
            }
        }
        Ok(found)
    }

    /// The address is on another server, so it is asked without the token.
    fn bundle_at(&self, url: &str) -> Result<String, String> {
        // The address holds a temporary signature that is nobody's business.
        let answer = self.agent.get(url).call().map_err(|e| e.to_string().replace(url, "GitHub's storage"))?;
        if answer.status() != 200 {
            return Err(format!("status {}", answer.status().as_u16()));
        }
        let mut packed = Vec::new();
        answer.into_body().into_reader().take(MAX_BUNDLE as u64 + 1).read_to_end(&mut packed).map_err(|e| e.to_string())?;
        let size = snap::raw::decompress_len(&packed).map_err(|e| e.to_string())?;
        if size > MAX_BUNDLE || packed.len() > MAX_BUNDLE {
            return Err("it is too large".into());
        }
        let bundle = snap::raw::Decoder::new().decompress_vec(&packed).map_err(|e| e.to_string())?;
        String::from_utf8(bundle).map_err(|e| e.to_string())
    }
}

/// The releases of one repository, read as far as was needed so far.
pub struct Catalog {
    repo: Repo,
    /// Only this release.
    tag: Option<String>,
    releases: Vec<Release>,
    /// How many were asked for so far.
    asked: usize,
    per_page: usize,
    is_complete: bool,
    problem: Option<String>,
}

impl Catalog {
    pub fn new(repo: &Repo, tag: Option<&str>) -> Self {
        Self {
            repo: repo.clone(),
            tag: tag.map(Into::into),
            releases: Vec::new(),
            asked: 0,
            per_page: PER_PAGE,
            is_complete: false,
            problem: None,
        }
    }

    /// Looks for the file in the one release, or in all of them, newest first.
    pub fn search(&mut self, api: &Api, file: &Sha256Sum, name: &str) -> Search {
        let mut search = Search::default();
        let mut read = 0;
        loop {
            for release in &self.releases[read..] {
                search.add(release, file, name);
            }
            read = self.releases.len();
            if search.found.is_some() || self.is_complete || self.problem.is_some() {
                break;
            }
            self.read_more(api);
        }
        search.is_complete = self.is_complete && search.problem.is_none();
        search.problem = self.problem.clone().or(search.problem);
        search
    }

    fn read_more(&mut self, api: &Api) {
        let repo = &self.repo;
        if let Some(tag) = &self.tag {
            match api.json::<Release>(&format!("/repos/{repo}/releases/tags/{}", encode(tag))) {
                Ok((release, _)) => {
                    self.releases.push(release);
                    self.is_complete = true;
                }
                Err(ApiError::NotFound) => self.problem = Some(format!("{repo} has no release {tag}")),
                Err(e) => self.problem = Some(unread(&e)),
            }
            return;
        }
        if self.asked >= MAX_RELEASES {
            self.problem = Some(format!("There are more than {MAX_RELEASES} releases, and only the newest were read"));
            return;
        }
        let page = self.asked / self.per_page + 1;
        match api.json::<Vec<Release>>(&format!("/repos/{repo}/releases?per_page={}&page={page}", self.per_page)) {
            Ok((releases, has_more)) => {
                self.releases.extend(releases);
                self.asked += self.per_page;
                self.is_complete = !has_more;
            }
            // SMALL_PAGE divides PER_PAGE, so it goes on where the large pages ended.
            Err(ApiError::Busy(_)) if self.per_page > SMALL_PAGE => self.per_page = SMALL_PAGE,
            Err(e) => self.problem = Some(unread(&e)),
        }
    }

    /// The release that GitHub shows as the latest, when it came out after this one.
    pub fn newer(&self, api: &Api, found: &Found) -> Option<String> {
        let first = self.releases.iter().find(|r| !r.draft && !r.prerelease);
        if first.is_some_and(|r| r.tag_name == found.tag) && self.tag.is_none() {
            return None;
        }
        let latest = api.latest(&self.repo).ok()?;
        // Both are in GitHub's one format, so they sort as text.
        let is_newer = latest.tag_name != found.tag && latest.published_at.as_ref()? > found.published_at.as_ref()?;
        is_newer.then_some(latest.tag_name)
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
    pub published_at: Option<String>,
    pub uploaded_at: Option<String>,
    /// GitHub lets nobody change the files of this release.
    pub is_locked: bool,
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
    pub published_at: Option<String>,
    pub uploaded_at: Option<String>,
    pub is_locked: bool,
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
            self.problem = Some(format!("Release {} has too many files to read them all", release.tag_name));
        }
        for asset in &release.assets {
            let sha256 = asset.digest.as_deref().and_then(|digest| digest.strip_prefix("sha256:")).filter(|hex| hex.len() == 64);
            if sha256.is_some_and(|hex| hex.eq_ignore_ascii_case(&file.sha256)) {
                self.found.get_or_insert(Found {
                    tag: release.tag_name.clone(),
                    asset: asset.name.clone(),
                    url: release.html_url.clone(),
                    was_fetched: false,
                    published_at: release.published_at.clone(),
                    uploaded_at: asset.updated_at.clone(),
                    is_locked: release.immutable,
                });
            } else if is_same_name(name, &asset.name) {
                self.same_name.push(SameName {
                    tag: release.tag_name.clone(),
                    asset: asset.name.clone(),
                    url: release.html_url.clone(),
                    id: asset.id,
                    size: asset.size,
                    differs: sha256.is_some() || asset.size != file.size,
                    published_at: release.published_at.clone(),
                    uploaded_at: asset.updated_at.clone(),
                    is_locked: release.immutable,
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
    !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) && format!("{}{after}", before.trim_end()) == published
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => (b as char).to_string(),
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
