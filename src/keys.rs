//! The public keys that signatures are checked against, fetched from the Sigstore project.
//!
//! The list is signed and is handed on by The Update Framework (TUF): starting from the root file
//! built into this program, every step proves the next. The network in between is not trusted.

use sigstore_trust_root::{SigstoreInstance, TrustedRoot};
use sigstore_tuf::{Error, Repository, Updater, transport::FetchFuture};
use std::io::Read;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// From <https://github.com/sigstore/root-signing>. It proves its own successors.
const ROOT: &[u8] = include_bytes!("../data/sigstore-root.json");
const ADDRESS: &str = "https://tuf-repo-cdn.sigstore.dev";

pub struct Keys {
    pub root: TrustedRoot,
    /// Why today's list could not be fetched, so that the built-in one is used.
    pub outdated: Option<String>,
}

impl Keys {
    /// The list that came with this program.
    pub fn built_in() -> Self {
        let root = TrustedRoot::from_embedded(SigstoreInstance::PublicGood).expect("the built-in keys are valid");
        Self { root, outdated: None }
    }

    pub fn current() -> Self {
        Self::from(ADDRESS, true)
    }

    /// For tests: a stand-in server on this computer.
    #[doc(hidden)]
    pub fn from(address: &str, https_only: bool) -> Self {
        match fetch(address, https_only) {
            Ok(root) => Self { root, outdated: None },
            Err(why) => Self { outdated: Some(why), ..Self::built_in() },
        }
    }
}

fn fetch(address: &str, https_only: bool) -> Result<TrustedRoot, String> {
    let agent = ureq::Agent::config_builder()
        .https_only(https_only)
        .max_redirects(3)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent(concat!("verify-download/", env!("CARGO_PKG_VERSION")))
        .build();
    let server = Server { agent: agent.into(), address: address.into() };
    let now = jiff::Timestamp::now();
    let mut updater = Updater::new(server, ROOT).map_err(|e| e.to_string())?;
    finish(updater.refresh(now)).map_err(|e| e.to_string())?;
    let list = finish(updater.get_target("trusted_root.json", now)).map_err(|e| e.to_string())?;
    let list = String::from_utf8(list).map_err(|e| e.to_string())?;
    TrustedRoot::from_json(&list).map_err(|e| e.to_string())
}

struct Server {
    agent: ureq::Agent,
    address: String,
}

impl Server {
    /// Nothing for a missing file, which is how the end of the chain of roots shows.
    fn get(&self, path: &str, most: u64) -> Result<Option<Vec<u8>>, Error> {
        let failed = |why: String| Error::transport(why);
        let answer = self.agent.get(format!("{}/{path}", self.address)).call().map_err(|e| failed(e.to_string()))?;
        match answer.status().as_u16() {
            200 => {}
            403 | 404 => return Ok(None),
            status => return Err(failed(format!("status {status}"))),
        }
        let mut body = Vec::new();
        answer.into_body().into_reader().take(most.saturating_add(1)).read_to_end(&mut body).map_err(|e| failed(e.to_string()))?;
        if body.len() as u64 > most {
            return Err(failed(format!("{path} is longer than allowed")));
        }
        Ok(Some(body))
    }
}

impl Repository for Server {
    fn fetch_metadata<'a>(&'a self, name: &'a str, max_length: u64) -> FetchFuture<'a> {
        Box::pin(std::future::ready(self.get(name, max_length)))
    }

    fn fetch_target<'a>(&'a self, path: &'a str, max_length: u64) -> FetchFuture<'a> {
        Box::pin(std::future::ready(self.get(&format!("targets/{path}"), max_length)))
    }
}

/// `Server` answers at once, so nothing here ever waits and no async runtime is needed.
fn finish<T>(work: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    let mut work = std::pin::pin!(work);
    match work.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(Error::transport("the key list was not read to its end")),
    }
}
