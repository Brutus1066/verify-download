//! Checks GitHub's build attestations: signed records that say which workflow of which repository
//! made a file. The checking itself is done by the Sigstore project's own library.

use crate::github::{ApiError, Attestations, Project};
use crate::keys::Keys;
use sigstore_types::{Bundle, Sha256Hash, SignatureContent};
use sigstore_verify::VerificationPolicy;

pub const PROVENANCE: &str = "https://slsa.dev/provenance/v1";
/// Only a workflow that runs on GitHub gets a certificate from here.
const ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Where and from what the file was built, taken from a verified certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// Such as `refs/tags/v1.0`.
    pub source_ref: String,
    pub commit: String,
    /// The workflow file, with its repository when that is another one.
    pub workflow: String,
    /// Such as `push` or `pull_request`.
    pub trigger: String,
    pub runner: String,
    /// The page of the run.
    pub run: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attestation {
    Verified(Provenance),
    /// GitHub has none for these bytes.
    Missing,
    /// There is one, and it does not hold.
    Failed(String),
    /// We do not know whether there is one that holds.
    Unknown(String),
}

/// Checks the attestations GitHub has for this SHA-256. One that holds is enough; a build of
/// `wanted`, a tag, is preferred, then a build of any tag.
pub fn check<'a>(
    listed: Result<Attestations, ApiError>,
    sha256: &str,
    project: &Project,
    wanted: Option<&str>,
    keys: impl FnOnce() -> &'a Keys,
) -> Attestation {
    let listed = match listed {
        Ok(listed) => listed,
        Err(e) => return Attestation::Unknown(e.to_string()),
    };
    if listed.bundles.is_empty() {
        return match listed.problem {
            Some(problem) => Attestation::Unknown(problem),
            None => Attestation::Missing,
        };
    }
    let keys = keys();
    let mut builds = Vec::new();
    let mut failed = None;
    for bundle in &listed.bundles {
        match verify(bundle, sha256, project, keys) {
            Ok(build) => builds.push(build),
            Err(why) => failed = failed.or(Some(why)),
        }
    }
    let wanted = wanted.map(|tag| format!("refs/tags/{tag}"));
    builds.sort_by_key(|build| (Some(&build.source_ref) != wanted.as_ref(), !build.source_ref.starts_with("refs/tags/")));
    match (builds.into_iter().next(), failed, &keys.outdated, listed.problem) {
        (Some(build), ..) => Attestation::Verified(build),
        // With old keys a new signature cannot be judged.
        (None, Some(why), Some(outdated), _) => {
            Attestation::Unknown(format!("the current keys could not be fetched ({outdated}), and with the built-in ones: {why}"))
        }
        (None, _, _, Some(problem)) => Attestation::Unknown(problem),
        (None, why, ..) => Attestation::Failed(why.unwrap_or_default()),
    }
}

/// Everything has to hold: the signature, the certificate, its entry in the public log, the
/// SHA-256, the kind of statement, and the repository.
pub fn verify(bundle: &str, sha256: &str, project: &Project, keys: &Keys) -> Result<Provenance, String> {
    let bundle: Bundle = serde_json::from_str(bundle).map_err(|e| format!("it cannot be read ({e})"))?;
    let digest = Sha256Hash::from_hex(sha256).map_err(|e| e.to_string())?;
    let policy = VerificationPolicy::any_identity().require_issuer(ISSUER);
    let result = sigstore_verify::verify(digest, &bundle, &policy, &keys.root).map_err(|e| e.to_string())?;
    if !(result.certificate_verified() && result.sct_verified() && result.tlog_verified()) {
        return Err("not every part of the signature was checked".into());
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Statement {
        predicate_type: String,
    }
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return Err("it is a plain signature and says nothing about a build".into());
    };
    let statement: Statement =
        serde_json::from_slice(envelope.payload.as_bytes()).map_err(|e| format!("its statement cannot be read ({e})"))?;
    if statement.predicate_type != PROVENANCE {
        return Err("it is not about how the file was built".into());
    }

    let claims = &result.certificate().ok_or("it has no certificate")?.ci_claims;
    let text = |claim: &Option<String>| claim.clone().unwrap_or_default();
    let repo = text(&claims.source_repository_uri);
    // The number stays when a repository is renamed, and a new one under an old name gets another.
    let id = claims.source_repository_identifier.as_deref().ok_or("it does not say which repository it is from")?;
    if id != project.id.to_string() {
        return Err(format!("it is from another repository, {repo}"));
    }
    let signer = text(&claims.build_signer_uri);
    let signer = signer.split('@').next().unwrap_or("");
    let own = format!("{repo}/");
    let workflow = match signer.get(..own.len()) {
        Some(start) if start.eq_ignore_ascii_case(&own) => &signer[own.len()..],
        _ => signer.strip_prefix("https://github.com/").unwrap_or(signer),
    };
    Ok(Provenance {
        source_ref: text(&claims.source_repository_ref),
        commit: text(&claims.source_repository_digest),
        workflow: workflow.into(),
        trigger: text(&claims.build_trigger),
        runner: text(&claims.runner_environment),
        run: text(&claims.run_invocation_uri),
    })
}
