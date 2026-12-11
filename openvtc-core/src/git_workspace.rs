//! Local checkouts of a community's repositories.
//!
//! The Repos panel shows a member the repositories a community governs
//! (`git-ns/view`); this module is the local half — where each one is checked
//! out on this machine, what state that checkout is in, and cloning one that is
//! not there yet. Commit signing itself is did-git-sign's ([`crate::git_signing`]);
//! what is read here is only what git reports about a checkout, so the panel can
//! say whether a commit made in it would be signed, and as whom.
//!
//! # Layout
//!
//! A checkout lives at `<root>/<forge-host>/<owner>/<repo>` unless the member
//! pointed openvtc at one somewhere else ([`WorkspaceSettings::checkouts`]). The
//! layout mirrors the forge-qualified resource the community uses
//! (`github.com/acme/widgets`), so two forges or two owners can never collide
//! on disk, and finding a checkout needs no scan.
//!
//! # Untrusted input
//!
//! A resource comes from the community's answer. It reaches a command line (as
//! a clone URL) and the filesystem (as a path), so [`RepoCoords::parse`] admits
//! only what the `git-ns` schema does — a DNS host and two plain segments — and
//! refuses anything that could read as an option (`-…`) or climb out of the
//! workspace (`..`). Every git invocation also passes `--` before a URL or path.
//!
//! Everything here is blocking (it runs `git` and touches the filesystem); call
//! it off the runtime loop.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::public_config::profile_dir;
use crate::errors::OpenVTCError;
use crate::forge_credential::{self, ForgeCredential};

/// The longest a clone may run before it is stopped (R1.2). Generous — a large
/// repository over a slow link is a legitimate wait — but finite, so a clone
/// that hangs on the network ends in an error rather than a spinner forever.
pub const CLONE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// A repository's place on its forge: `github.com/acme/widgets` as its parts.
/// On a forge with nested groups (GitLab) `repo` is the project's path under
/// the top-level owner: `platform/tools/cli`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoCoords {
    /// The forge host: `github.com`.
    pub host: String,
    /// The top-level owner: `acme`.
    pub owner: String,
    /// The repository's path under the owner: `widgets`.
    pub repo: String,
}

/// Most segments in a repository path: GitLab's 20 subgroup levels under a
/// top-level group, plus the project.
const MAX_REPO_PATH_SEGMENTS: usize = 21;

/// The longest resource openvtc accepts, so the default checkout path stays
/// well inside the filesystem's path limit (1024 bytes on macOS).
const MAX_RESOURCE_LEN: usize = 512;

/// Forges whose repositories are always `<owner>/<repo>`, with no nested
/// groups. Any other host may be a (self-hosted) GitLab.
const FLAT_FORGES: [&str; 3] = ["github.com", "bitbucket.org", "codeberg.org"];

/// A host the `git-ns` schema admits: lowercase DNS labels, at least two.
fn valid_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// An owner or repository name: never an option, never a path step, and
/// never ending in `.git`, which a remote URL would read as its suffix.
fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 255
        && !segment.starts_with('-')
        && !segment.starts_with('.')
        && !segment.to_ascii_lowercase().ends_with(".git")
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl RepoCoords {
    /// Parse a forge-qualified resource, `<host>/<owner>/<repo>`, where
    /// `<repo>` may be a nested project path.
    ///
    /// # Errors
    ///
    /// When the resource has no repository part, a nested one on a forge
    /// without nested groups, too deep or too long a one, or a part is one git
    /// or the filesystem could misread.
    pub fn parse(resource: &str) -> Result<Self, OpenVTCError> {
        let parts: Vec<&str> = resource.split('/').collect();
        let [host, owner, repo @ ..] = parts.as_slice() else {
            return Err(not_a_repository(resource));
        };
        if repo.is_empty() {
            return Err(not_a_repository(resource));
        }
        if repo.len() > 1 && FLAT_FORGES.contains(host) {
            return Err(OpenVTCError::Config(format!(
                "'{resource}' is not a repository ({host} has no nested groups: expected \
                 {host}/<owner>/<repo>)"
            )));
        }
        if repo.len() > MAX_REPO_PATH_SEGMENTS {
            return Err(OpenVTCError::Config(format!(
                "'{resource}' is nested too deeply (at most {} groups and a repository \
                 under the owner)",
                MAX_REPO_PATH_SEGMENTS - 1
            )));
        }
        if resource.len() > MAX_RESOURCE_LEN {
            return Err(OpenVTCError::Config(format!(
                "'{resource}' is too long for a repository name (at most \
                 {MAX_RESOURCE_LEN} characters)"
            )));
        }
        if !valid_host(host) || !valid_segment(owner) || !repo.iter().all(|s| valid_segment(s)) {
            return Err(OpenVTCError::Config(format!(
                "'{resource}' is not a repository name openvtc will use on disk or on a \
                 command line"
            )));
        }
        Ok(Self {
            host: (*host).to_string(),
            owner: (*owner).to_string(),
            repo: repo.join("/"),
        })
    }

    /// `<host>/<owner>/<repo>`, as the community writes it.
    #[must_use]
    pub fn resource(&self) -> String {
        format!("{}/{}/{}", self.host, self.owner, self.repo)
    }

    /// The URL to clone from.
    #[must_use]
    pub fn clone_url(&self, protocol: CloneProtocol) -> String {
        match protocol {
            CloneProtocol::Https => {
                format!("https://{}/{}/{}.git", self.host, self.owner, self.repo)
            }
            CloneProtocol::Ssh => format!("git@{}:{}/{}.git", self.host, self.owner, self.repo),
        }
    }

    /// Where this repository is checked out under `root` by default.
    #[must_use]
    pub fn default_path(&self, root: &Path) -> PathBuf {
        root.join(&self.host).join(&self.owner).join(&self.repo)
    }

    /// Whether a remote URL names this repository, in any of the forms git
    /// accepts: `https://host/owner/repo(.git)`, `ssh://[user@]host[:port]/owner/repo`,
    /// or scp-like `user@host:owner/repo`. Case-insensitive, as forges are.
    #[must_use]
    pub fn matches_remote(&self, url: &str) -> bool {
        remote_coords(url).is_some_and(|(host, path)| {
            host.eq_ignore_ascii_case(&self.host)
                && path.eq_ignore_ascii_case(&format!("{}/{}", self.owner, self.repo))
        })
    }

    /// The repository a remote URL names, in the forms [`Self::matches_remote`]
    /// accepts; `None` when it names none openvtc would use.
    #[must_use]
    pub fn from_remote(url: &str) -> Option<Self> {
        let (host, path) = remote_coords(url)?;
        Self::parse(&format!("{}/{path}", host.to_ascii_lowercase())).ok()
    }
}

fn not_a_repository(resource: &str) -> OpenVTCError {
    OpenVTCError::Config(format!(
        "'{resource}' is not a repository (expected <forge>/<owner>/<repo>)"
    ))
}

/// A remote URL as `(host, owner/repo)`, with any `.git` and trailing slash gone.
fn remote_coords(url: &str) -> Option<(String, String)> {
    let url = url.trim();
    let (host, path) = if let Some((scheme, rest)) = url.split_once("://") {
        if !matches!(scheme, "https" | "http" | "ssh" | "git") {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next()?;
        // An ssh URL may carry a port; an https one may too.
        let host = host.split(':').next()?;
        (host, path)
    } else {
        // scp-like: [user@]host:path — but not a Windows or relative path.
        let (authority, path) = url.split_once(':')?;
        if authority.contains('/') {
            return None;
        }
        (authority.rsplit('@').next()?, path)
    };
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let path = path.trim_start_matches('/');
    (!host.is_empty() && !path.is_empty()).then(|| (host.to_string(), path.to_string()))
}

/// How a repository is cloned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloneProtocol {
    /// `https://…` — works without an SSH key; a private repository needs a
    /// credential helper.
    #[default]
    Https,
    /// `git@host:…` — uses the SSH key the forge account has.
    Ssh,
}

impl CloneProtocol {
    /// Read gh's `git_protocol` setting (`gh config get git_protocol`): `ssh`
    /// or `https`; anything else (empty, unknown) says nothing.
    #[must_use]
    pub fn from_gh(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ssh" => Some(CloneProtocol::Ssh),
            "https" => Some(CloneProtocol::Https),
            _ => None,
        }
    }

    /// The protocol's display name: `HTTPS` or `SSH`.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            CloneProtocol::Https => "HTTPS",
            CloneProtocol::Ssh => "SSH",
        }
    }

    /// The other protocol.
    #[must_use]
    pub fn toggled(self) -> Self {
        match self {
            CloneProtocol::Https => CloneProtocol::Ssh,
            CloneProtocol::Ssh => CloneProtocol::Https,
        }
    }
}

/// Where the protocol a clone uses came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolSource {
    /// The member chose it (`w`).
    Chosen,
    /// The forge account chosen for the repository only works over it (a gh
    /// account over HTTPS, an SSH key over SSH).
    Account,
    /// gh's `git_protocol` for the forge.
    Gh,
    /// Nothing said otherwise: HTTPS.
    Default,
}

impl ProtocolSource {
    /// Words to put after the protocol's name; empty when there is nothing
    /// worth saying.
    #[must_use]
    pub fn note(self) -> &'static str {
        match self {
            ProtocolSource::Chosen | ProtocolSource::Default => "",
            ProtocolSource::Account => " (the forge account's)",
            ProtocolSource::Gh => " (from your gh settings)",
        }
    }
}

/// The protocol a clone uses, and why: the forge account's (it only works over
/// one), else the member's choice (`w`), else gh's setting for the forge, else
/// HTTPS.
#[must_use]
pub fn effective_protocol(
    chosen: Option<CloneProtocol>,
    credential: &ForgeCredential,
    gh: Option<CloneProtocol>,
) -> (CloneProtocol, ProtocolSource) {
    match credential {
        ForgeCredential::GhAccount { .. } | ForgeCredential::SshKey { .. } => (
            credential.protocol(CloneProtocol::default()),
            ProtocolSource::Account,
        ),
        ForgeCredential::GitDefault => match (chosen, gh) {
            (Some(p), _) => (p, ProtocolSource::Chosen),
            (None, Some(p)) => (p, ProtocolSource::Gh),
            (None, None) => (CloneProtocol::default(), ProtocolSource::Default),
        },
    }
}

/// What this machine says about reaching one forge, read once per view: gh's
/// protocol for it, and whether git has a credential helper for it from the
/// global or system config.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForgeFacts {
    /// `gh config get git_protocol` for the host (or gh's default); `None`
    /// when gh is missing or says nothing.
    pub gh_protocol: Option<CloneProtocol>,
    /// Whether a `credential.helper` applies to `https://<host>` outside any
    /// checkout.
    pub https_helper: bool,
}

/// The SSH form of an `https://<host>/<owner>/<repo>(.git)` remote:
/// `git@<host>:<owner>/<repo>.git`. `None` for any other URL, or one whose
/// parts [`RepoCoords::parse`] would refuse.
#[must_use]
pub fn https_remote_to_ssh(url: &str) -> Option<String> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return None;
    }
    let (host, path) = remote_coords(url)?;
    let coords = RepoCoords::parse(&format!("{}/{path}", host.to_ascii_lowercase())).ok()?;
    Some(coords.clone_url(CloneProtocol::Ssh))
}

/// The remotes [`switch_remotes_to_ssh`] changes: `origin`, and the `fork` a
/// gh fork adds.
pub const PUSH_REMOTES: [&str; 2] = ["origin", "fork"];

/// Point the checkout's `origin` (and `fork`, if present) at the SSH form of
/// their `https://` URLs. Returns `(remote, new URL)` for each one changed.
///
/// # Errors
///
/// When no remote is an `https://` forge URL, or git refuses a change.
pub fn switch_remotes_to_ssh(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let mut switched = Vec::new();
    for name in PUSH_REMOTES {
        let Some(url) = git_read(dir, &["remote", "get-url", "--", name]) else {
            continue;
        };
        let Some(ssh) = https_remote_to_ssh(&url) else {
            continue;
        };
        let out = git_in(dir)
            .args(["remote", "set-url", "--", name, &ssh])
            .output()
            .map_err(|e| format!("couldn't run git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git could not change {name} in {}: {}",
                display_path(dir),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        switched.push((name.to_string(), ssh));
    }
    if switched.is_empty() {
        return Err(format!(
            "{} has no https:// forge remote to switch.",
            display_path(dir)
        ));
    }
    Ok(switched)
}

/// `~/src`: where checkouts go until the member chooses somewhere else.
#[must_use]
pub fn default_root() -> PathBuf {
    dirs::home_dir().map_or_else(|| PathBuf::from("src"), |h| h.join("src"))
}

/// A path as typed: a leading `~/` is the home directory.
#[must_use]
pub fn expand_tilde(input: &str) -> PathBuf {
    let input = input.trim();
    match (input.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ if input == "~" => dirs::home_dir().unwrap_or_else(|| PathBuf::from(input)),
        _ => PathBuf::from(input),
    }
}

/// A path for display: the home directory as `~`.
#[must_use]
pub fn display_path(path: &Path) -> String {
    if let Some(home) = dirs::home_dir()
        && let Ok(rest) = path.strip_prefix(&home)
    {
        return if rest.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rest.display())
        };
    }
    path.display().to_string()
}

/// Which forge accounts one community's checkouts use: one per forge host, and
/// any repository that differs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityCredentials {
    /// By forge host (`github.com`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub forges: BTreeMap<String, ForgeCredential>,
    /// By resource (`github.com/acme/widgets`); wins over the forge's.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repos: BTreeMap<String, ForgeCredential>,
}

/// Where a forge-account choice applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialScope {
    /// This repository only.
    Repo,
    /// Every repository of the community on this forge without its own.
    Forge,
}

/// Which credential a repository uses, and where that came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialChoice {
    /// The forge credential the repository uses.
    pub credential: ForgeCredential,
    /// `None`: nothing chosen, so the git default.
    pub scope: Option<CredentialScope>,
}

/// Where this machine keeps a profile's checkouts. Not secret — paths and a
/// preference — so it lives in a plain file beside the public config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SettingsFile")]
pub struct WorkspaceSettings {
    /// The directory checkouts are cloned under.
    pub root: PathBuf,
    /// The protocol the member chose (`w`); `None` follows the forge account,
    /// then gh's setting, then HTTPS ([`effective_protocol`]).
    #[serde(rename = "clone_protocol", skip_serializing_if = "Option::is_none")]
    pub protocol: Option<CloneProtocol>,
    /// Checkouts the member pointed openvtc at outside the default layout, by
    /// resource.
    #[serde(default)]
    pub checkouts: BTreeMap<String, PathBuf>,
    /// Forge accounts, by community DID. References only (a key path, a gh
    /// login) — never a token or a key.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, CommunityCredentials>,
}

/// The settings file as read, old and new.
#[derive(Deserialize)]
struct SettingsFile {
    #[serde(default = "default_root")]
    root: PathBuf,
    #[serde(default)]
    clone_protocol: Option<CloneProtocol>,
    /// Before 0.5 the protocol was always written, so `https` there may be the
    /// old default rather than a choice. `ssh` can only have been chosen.
    #[serde(default)]
    protocol: Option<CloneProtocol>,
    #[serde(default)]
    checkouts: BTreeMap<String, PathBuf>,
    #[serde(default)]
    credentials: BTreeMap<String, CommunityCredentials>,
}

impl From<SettingsFile> for WorkspaceSettings {
    fn from(f: SettingsFile) -> Self {
        Self {
            root: f.root,
            protocol: f
                .clone_protocol
                .or(f.protocol.filter(|p| *p == CloneProtocol::Ssh)),
            checkouts: f.checkouts,
            credentials: f.credentials,
        }
    }
}

impl Default for WorkspaceSettings {
    fn default() -> Self {
        Self {
            root: default_root(),
            protocol: None,
            checkouts: BTreeMap::new(),
            credentials: BTreeMap::new(),
        }
    }
}

impl WorkspaceSettings {
    /// `git-workspace.json` (or `git-workspace-<profile>.json`) in the
    /// profile's config directory.
    ///
    /// # Errors
    ///
    /// When the profile name is invalid or there is no home directory.
    pub fn path(profile: &str) -> Result<PathBuf, OpenVTCError> {
        let mut path = profile_dir(profile)?;
        if profile == "default" {
            path.push("git-workspace.json");
        } else {
            path.push(format!("git-workspace-{profile}.json"));
        }
        Ok(path)
    }

    /// Read the settings at `path`; a missing file is the defaults.
    ///
    /// # Errors
    ///
    /// When the file exists but cannot be read or parsed.
    pub fn load_from(path: &Path) -> Result<Self, OpenVTCError> {
        match std::fs::read_to_string(path) {
            Ok(data) => serde_json::from_str(&data).map_err(|e| {
                OpenVTCError::Config(format!("couldn't parse {}: {e}", path.display()))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(OpenVTCError::Config(format!(
                "couldn't read {}: {e}",
                path.display()
            ))),
        }
    }

    /// Write the settings to `path`, atomically: a reader never sees half a
    /// file.
    ///
    /// # Errors
    ///
    /// When the directory or file cannot be written.
    pub fn save_to(&self, path: &Path) -> Result<(), OpenVTCError> {
        let io = |e: std::io::Error| {
            OpenVTCError::Config(format!("couldn't write {}: {e}", path.display()))
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| OpenVTCError::Config(format!("workspace settings: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, data).map_err(io)?;
        std::fs::rename(&tmp, path).map_err(io)
    }

    /// Where `coords` is checked out, if it is: the path the member gave, else
    /// the default layout's, whichever exists.
    #[must_use]
    pub fn locate(&self, coords: &RepoCoords) -> Option<PathBuf> {
        self.checkouts
            .get(&coords.resource())
            .filter(|p| p.is_dir())
            .cloned()
            .or_else(|| Some(coords.default_path(&self.root)).filter(|p| p.is_dir()))
    }

    /// The forge account `coords` uses in the community `vtc_did`: the
    /// repository's own choice, else the forge's, else the git default.
    #[must_use]
    pub fn credential_for(&self, vtc_did: &str, coords: &RepoCoords) -> CredentialChoice {
        let community = self.credentials.get(vtc_did);
        if let Some(c) = community.and_then(|c| c.repos.get(&coords.resource())) {
            return CredentialChoice {
                credential: c.clone(),
                scope: Some(CredentialScope::Repo),
            };
        }
        if let Some(c) = community.and_then(|c| c.forges.get(&coords.host)) {
            return CredentialChoice {
                credential: c.clone(),
                scope: Some(CredentialScope::Forge),
            };
        }
        CredentialChoice {
            credential: ForgeCredential::GitDefault,
            scope: None,
        }
    }

    /// The protocol a clone of `coords` uses in the community `vtc_did`, and
    /// why; `gh` is gh's setting for the forge ([`ForgeFacts::gh_protocol`]).
    #[must_use]
    pub fn protocol_for(
        &self,
        vtc_did: &str,
        coords: &RepoCoords,
        gh: Option<CloneProtocol>,
    ) -> (CloneProtocol, ProtocolSource) {
        effective_protocol(
            self.protocol,
            &self.credential_for(vtc_did, coords).credential,
            gh,
        )
    }

    /// Choose the account for `coords`' repository or forge; `None` removes the
    /// choice (a repository then follows its forge's, a forge the git default).
    pub fn set_credential(
        &mut self,
        vtc_did: &str,
        coords: &RepoCoords,
        scope: CredentialScope,
        credential: Option<ForgeCredential>,
    ) {
        let community = self.credentials.entry(vtc_did.to_string()).or_default();
        let (map, key) = match scope {
            CredentialScope::Repo => (&mut community.repos, coords.resource()),
            CredentialScope::Forge => (&mut community.forges, coords.host.clone()),
        };
        match credential {
            Some(c) => {
                map.insert(key, c);
            }
            None => {
                map.remove(&key);
            }
        }
        if community.forges.is_empty() && community.repos.is_empty() {
            self.credentials.remove(vtc_did);
        }
    }
}

// ****************************************************************************
// Reading a checkout
// ****************************************************************************

/// `git -C <dir> …`, never prompting, never taking optional locks (a status
/// read must not contend with the member's own git in that repository).
fn git_in(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    cmd
}

/// Run git in `dir`; `None` when it fails or prints nothing.
fn git_read(dir: &Path, args: &[&str]) -> Option<String> {
    let out = git_in(dir).args(args).stderr(Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
    (!v.is_empty()).then_some(v)
}

/// The commit at `HEAD`, and whether it would pass as signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadCommit {
    /// The abbreviated commit hash (`%h`).
    pub short: String,
    /// The commit's subject line (`%s`).
    pub subject: String,
    /// git's `%G?`: `G` good, `U` good but unknown validity, `N` unsigned,
    /// `B` bad, `E` could not be checked, and the rest.
    pub signature: char,
    /// The `Signed-by-DID:` trailer — the claim `verify-trust` reads.
    pub signed_by_did: Option<String>,
}

/// What git reports about one checkout. Facts only; the panel decides what
/// they mean for signing.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CheckoutFacts {
    /// The checkout inspected.
    pub path: PathBuf,
    /// A git work tree at all.
    pub is_repo: bool,
    /// The `origin` remote's URL.
    pub origin: Option<String>,
    /// Whether `origin` names the repository it was looked up for.
    pub origin_matches: bool,
    /// The checked-out branch; `None` when detached.
    pub branch: Option<String>,
    /// Whether the branch has an upstream.
    pub upstream: bool,
    /// Commits ahead of the upstream.
    pub ahead: u32,
    /// Commits behind the upstream.
    pub behind: u32,
    /// Changed or untracked paths.
    pub changed: u32,
    /// The repository's own `include.path` values (`.git/config` only).
    pub includes: Vec<String>,
    /// The `did-git-sign.key` git will sign as here, from any scope.
    pub signing_key: Option<String>,
    /// The `gpg.ssh.program` git will call, from any scope.
    pub ssh_program: Option<String>,
    /// Whether commits are signed by default here (`commit.gpgsign`).
    pub gpgsign: bool,
    /// The `core.hooksPath` in effect, from any scope.
    pub hooks_path: Option<String>,
    /// The commit at `HEAD`; `None` when there is none to read.
    pub head: Option<HeadCommit>,
    /// `user.name` and `user.email` as git will author a commit here, from any
    /// scope.
    pub author_name: Option<String>,
    /// `user.email` as git will author a commit here, from any scope.
    pub author_email: Option<String>,
    /// The forge account openvtc set this checkout to use
    /// ([`forge_credential::MARKER_KEY`]); `None` when it set none.
    pub credential: Option<ForgeCredential>,
    /// The `fork` remote's URL (a gh fork adds it).
    pub fork: Option<String>,
    /// `remote.pushDefault`: where `git push` goes when it is set.
    pub push_default: Option<String>,
    /// The `credential.helper` git uses for `https://<forge>` here, from any
    /// scope (`git config --get-urlmatch`); `None` when none applies.
    pub https_helper: Option<String>,
}

impl CheckoutFacts {
    /// The URL `git push` sends to: the `fork` remote when `remote.pushDefault`
    /// names it, else `origin`.
    #[must_use]
    pub fn push_url(&self) -> Option<&str> {
        match (self.push_default.as_deref(), self.fork.as_deref()) {
            (Some("fork"), Some(fork)) => Some(fork),
            _ => self.origin.as_deref(),
        }
    }

    /// Whether `git push` here would ask for a username: it goes to an
    /// `https://` URL on `host`, and no credential helper applies there.
    #[must_use]
    pub fn https_push_without_helper(&self, host: &str) -> bool {
        let Some(url) = self.push_url() else {
            return false;
        };
        let lower = url.trim().to_ascii_lowercase();
        (lower.starts_with("https://") || lower.starts_with("http://"))
            && remote_coords(url).is_some_and(|(h, _)| h.eq_ignore_ascii_case(host))
            && self.https_helper.is_none()
    }
}

/// The credential helper that applies to `https://<host>` in `dir`, from any
/// scope; `None` when none does (an empty last entry resets the list).
#[must_use]
pub fn https_helper_in(dir: &Path, host: &str) -> Option<String> {
    git_read(
        dir,
        &[
            "config",
            "--get-urlmatch",
            "credential.helper",
            &format!("https://{host}"),
        ],
    )
}

/// Parse `git status --porcelain=v2 --branch` output.
fn parse_status(out: &str, facts: &mut CheckoutFacts) {
    for line in out.lines() {
        if let Some(head) = line.strip_prefix("# branch.head ") {
            facts.branch = (head != "(detached)").then(|| head.to_string());
        } else if line.starts_with("# branch.upstream ") {
            facts.upstream = true;
        } else if let Some(ab) = line.strip_prefix("# branch.ab ") {
            for part in ab.split_whitespace() {
                if let Some(n) = part.strip_prefix('+') {
                    facts.ahead = n.parse().unwrap_or(0);
                } else if let Some(n) = part.strip_prefix('-') {
                    facts.behind = n.parse().unwrap_or(0);
                }
            }
        } else if !line.starts_with('#') && !line.is_empty() {
            facts.changed += 1;
        }
    }
}

/// Parse the `git log -1` line [`inspect`] asks for: fields split by `\x1f`.
fn parse_head(out: &str) -> Option<HeadCommit> {
    let mut parts = out.splitn(4, '\x1f');
    let short = parts.next()?.trim().to_string();
    let subject = parts.next().unwrap_or_default().to_string();
    let signature = parts.next().and_then(|s| s.chars().next()).unwrap_or('N');
    let signed_by_did = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.split(',').next_back())
        .map(|s| s.trim().to_string());
    (!short.is_empty()).then_some(HeadCommit {
        short,
        subject,
        signature,
        signed_by_did,
    })
}

/// Read one checkout. Never fails: what git cannot say is left unset.
#[must_use]
pub fn inspect(path: &Path, coords: &RepoCoords) -> CheckoutFacts {
    let mut facts = CheckoutFacts {
        path: path.to_path_buf(),
        ..CheckoutFacts::default()
    };
    // The top of a work tree, not a directory inside another repository's
    // (a nested project's default path can sit inside its parent's checkout).
    let top = git_read(path, &["rev-parse", "--show-toplevel"]);
    let is_top =
        top.is_some_and(
            |t| match (std::fs::canonicalize(t), std::fs::canonicalize(path)) {
                (Ok(t), Ok(p)) => t == p,
                _ => false,
            },
        );
    if !is_top {
        return facts;
    }
    facts.is_repo = true;
    facts.origin = git_read(path, &["remote", "get-url", "origin"]);
    facts.origin_matches = facts
        .origin
        .as_deref()
        .is_some_and(|u| coords.matches_remote(u));
    if let Some(out) = git_read(path, &["status", "--porcelain=v2", "--branch"]) {
        parse_status(&out, &mut facts);
    }
    facts.includes = git_read(path, &["config", "--local", "--get-all", "include.path"])
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();
    facts.signing_key = git_read(path, &["config", "--get", "did-git-sign.key"]);
    facts.ssh_program = git_read(path, &["config", "--get", "gpg.ssh.program"]);
    facts.gpgsign = git_read(path, &["config", "--type=bool", "--get", "commit.gpgsign"])
        .as_deref()
        == Some("true");
    facts.hooks_path = git_read(path, &["config", "--get", "core.hooksPath"]);
    facts.author_name = git_read(path, &["config", "--get", "user.name"]);
    facts.author_email = git_read(path, &["config", "--get", "user.email"]);
    facts.credential = git_read(
        path,
        &["config", "--local", "--get", forge_credential::MARKER_KEY],
    )
    .as_deref()
    .and_then(ForgeCredential::from_marker);
    facts.fork = git_read(path, &["remote", "get-url", "--", "fork"]);
    facts.push_default = git_read(path, &["config", "--get", "remote.pushDefault"]);
    facts.https_helper = https_helper_in(path, &coords.host);
    facts.head = git_read(
        path,
        &[
            "log",
            "-1",
            "--format=%h%x1f%s%x1f%G?%x1f%(trailers:key=Signed-by-DID,valueonly,separator=%x2C)",
        ],
    )
    .as_deref()
    .and_then(parse_head);
    facts
}

// ****************************************************************************
// Cloning
// ****************************************************************************

/// Where a clone was asked for, so a failure names remedies that exist there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneFrontend {
    /// The Repos panel: remedies are its keys.
    Tui,
    /// `openvtc repo clone`: remedies are its options.
    Headless,
}

/// Why a clone failed, in words that say what to do — told apart by what git
/// printed, so an auth refusal never reads as a network fault (R6.4).
fn explain_clone_failure(
    stderr: &str,
    protocol: CloneProtocol,
    credential: &ForgeCredential,
    frontend: CloneFrontend,
) -> String {
    let lower = stderr.to_ascii_lowercase();
    let last = stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("git clone failed")
        .to_string();
    if lower.contains("could not read username")
        || lower.contains("authentication failed")
        || lower.contains("terminal prompts disabled")
    {
        return match (protocol, frontend) {
            (CloneProtocol::Https, CloneFrontend::Tui) => {
                "the forge asked for credentials, and openvtc cannot prompt \
                 for them. Choose a forge account for this repository (f), configure a git \
                 credential helper for this forge, or switch the workspace to SSH (w)."
                    .into()
            }
            (CloneProtocol::Https, CloneFrontend::Headless) => match credential {
                // A gh account only works over HTTPS: `--protocol ssh` would be refused.
                ForgeCredential::GhAccount { .. } => format!(
                    "the forge refused {} ({last}). Log it in again with `gh auth login`, \
                     and check it can see this repository.",
                    credential.label()
                ),
                _ => "the forge asked for credentials, and openvtc cannot prompt \
                      for them. Configure a git credential helper for this forge, or clone \
                      over SSH with `--protocol ssh`."
                    .into(),
            },
            (CloneProtocol::Ssh, _) => format!("the forge refused the credentials: {last}"),
        };
    }
    if lower.contains("permission denied (publickey)") || lower.contains("host key verification") {
        return match frontend {
            CloneFrontend::Tui => format!(
                "SSH was refused ({last}). Load a key your forge account knows into ssh-agent, \
                 choose the key for this repository (f), accept the host key once with \
                 `ssh -T git@<forge>`, or switch the workspace to HTTPS (w)."
            ),
            CloneFrontend::Headless => match credential {
                // An SSH key only works over SSH: `--protocol https` would be refused.
                ForgeCredential::SshKey { .. } => format!(
                    "SSH was refused ({last}). Check your forge account knows {}, and accept \
                     the host key once with `ssh -T git@<forge>`.",
                    credential.label()
                ),
                _ => format!(
                    "SSH was refused ({last}). Load a key your forge account knows into \
                     ssh-agent, accept the host key once with `ssh -T git@<forge>`, or clone \
                     over HTTPS with `--protocol https`."
                ),
            },
        };
    }
    if lower.contains("repository not found") || lower.contains("not found") {
        return format!(
            "the forge says the repository does not exist, or your account cannot see it \
             ({last}). A private repository needs your linked forge account to hold access."
        );
    }
    if lower.contains("could not resolve host")
        || lower.contains("connection timed out")
        || lower.contains("network is unreachable")
        || lower.contains("connection refused")
    {
        return format!("the forge could not be reached: {last}");
    }
    last
}

/// Whether `dir` is missing or an empty directory — somewhere a clone may go.
fn free_for_clone(dir: &Path) -> bool {
    match std::fs::read_dir(dir) {
        Ok(mut entries) => entries.next().is_none(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Clone `coords` into `dest`, which must not exist yet (or be empty), with
/// the forge account `credential` — which the new checkout keeps for every
/// later fetch and push ([`forge_credential::clone_args`]).
///
/// Never prompts: with no terminal to ask on, an HTTPS remote that wants a
/// password fails, and SSH runs in batch mode unless the member configured
/// `core.sshCommand` themselves. A clone that outlives `timeout` is stopped and
/// what it wrote removed.
///
/// # Errors
///
/// A sentence saying why, and what to do about it in `frontend`.
pub fn clone_repo(
    coords: &RepoCoords,
    protocol: CloneProtocol,
    credential: &ForgeCredential,
    author: Option<&forge_credential::CommitAuthor>,
    dest: &Path,
    timeout: Duration,
    frontend: CloneFrontend,
) -> Result<(), String> {
    if !free_for_clone(dest) {
        let at = display_path(dest);
        return Err(match frontend {
            CloneFrontend::Tui => format!(
                "{at} already exists and is not empty. If it is a checkout of this repository, \
                 use it instead (u)."
            ),
            CloneFrontend::Headless => format!(
                "{at} already exists and is not empty. Clone into another directory with \
                 `--dir`; if it is a checkout of this repository, `openvtc repo sign {at}` \
                 sets up signing there."
            ),
        });
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("couldn't create {}: {e}", display_path(parent)))?;
    }
    let protocol = credential.protocol(protocol);
    let mut cmd = Command::new("git");
    cmd.args(forge_credential::clone_args(
        coords, protocol, credential, author, dest,
    )?)
    .env("GIT_TERMINAL_PROMPT", "0")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    if matches!(credential, ForgeCredential::SshKey { .. }) {
        // The chosen key's command must win; the environment would beat it.
        cmd.env_remove("GIT_SSH_COMMAND");
    } else {
        let user_ssh = std::env::var_os("GIT_SSH_COMMAND").is_some()
            || git_read(
                Path::new("."),
                &["config", "--global", "--get", "core.sshCommand"],
            )
            .is_some();
        if !user_ssh {
            cmd.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
        }
    }
    let mut child = cmd.spawn().map_err(|e| format!("couldn't run git: {e}"))?;
    // Drain stderr on its own thread: a clone that prints more than a pipe
    // holds would otherwise block forever on a full buffer.
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.read_to_string(&mut text);
        }
        text
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("couldn't wait for git: {e}")),
        }
    };
    let stderr = reader.join().unwrap_or_default();
    match status {
        Some(s) if s.success() => Ok(()),
        outcome => {
            // git removes a failed clone's directory itself; a killed one may
            // leave a partial tree behind.
            if dest.exists() && !free_for_clone(dest) && outcome.is_none() {
                let _ = std::fs::remove_dir_all(dest);
            }
            Err(match outcome {
                None => format!(
                    "the clone took longer than {} minutes and was stopped",
                    timeout.as_secs() / 60
                ),
                Some(_) => explain_clone_failure(&stderr, protocol, credential, frontend),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn widgets() -> RepoCoords {
        RepoCoords::parse("github.com/acme/widgets").unwrap()
    }

    #[test]
    fn a_resource_parses_into_its_parts() {
        let c = widgets();
        assert_eq!(
            (c.host.as_str(), c.owner.as_str(), c.repo.as_str()),
            ("github.com", "acme", "widgets")
        );
        assert_eq!(c.resource(), "github.com/acme/widgets");
    }

    #[test]
    fn resources_that_could_be_misread_are_refused() {
        for bad in [
            "github.com/acme",
            "github.com/acme/widgets/extra",
            "github.com/-acme/widgets",
            "github.com/acme/--upload-pack=evil",
            "github.com/../widgets",
            "github.com/acme/..",
            "github.com/acme/.hidden",
            "localhost/acme/widgets",
            "GitHub.com/acme/widgets",
            "github.com/acme/wid gets",
            "github.com/acme/wid;gets",
            "",
        ] {
            assert!(RepoCoords::parse(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn a_nested_project_path_is_one_repository() {
        let c = RepoCoords::parse("gitlab.com/acme/platform/tools/cli").unwrap();
        assert_eq!(
            (c.owner.as_str(), c.repo.as_str()),
            ("acme", "platform/tools/cli")
        );
        assert_eq!(c.resource(), "gitlab.com/acme/platform/tools/cli");
        assert_eq!(
            c.clone_url(CloneProtocol::Ssh),
            "git@gitlab.com:acme/platform/tools/cli.git"
        );
        assert_eq!(
            c.default_path(Path::new("/r")),
            Path::new("/r/gitlab.com/acme/platform/tools/cli")
        );
        assert!(c.matches_remote("https://gitlab.com/Acme/Platform/Tools/CLI.git"));
        assert!(!c.matches_remote("https://gitlab.com/acme/platform/cli.git"));
        // Any host but a known flat forge: a self-hosted GitLab is not known
        // by its name.
        let c = RepoCoords::parse("git.example.org/acme/widgets/extra").unwrap();
        assert_eq!(
            (c.owner.as_str(), c.repo.as_str()),
            ("acme", "widgets/extra")
        );
        let err = RepoCoords::parse("github.com/acme/widgets/extra")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no nested groups"), "{err}");
        assert_eq!(
            https_remote_to_ssh("https://gitlab.com/acme/platform/tools/cli.git").as_deref(),
            Some("git@gitlab.com:acme/platform/tools/cli.git")
        );
        for bad in [
            "gitlab.com/acme/platform//cli",
            "gitlab.com/acme/platform/../cli",
            "gitlab.com/acme/platform/",
            "gitlab.com/acme/platform/-x",
            "gitlab.com/acme/foo.git/bar",
            "gitlab.com/acme/platform/cli.GIT",
        ] {
            assert!(RepoCoords::parse(bad).is_err(), "{bad:?} should be refused");
        }
        let deepest = format!(
            "gitlab.com/acme/{}",
            ["g"; MAX_REPO_PATH_SEGMENTS].join("/")
        );
        assert!(RepoCoords::parse(&deepest).is_ok());
        let err = RepoCoords::parse(&format!("{deepest}/x"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("nested too deeply"), "{err}");
        let long = format!("gitlab.com/acme/{}", vec!["g".repeat(100); 5].join("/"));
        let err = RepoCoords::parse(&long).unwrap_err().to_string();
        assert!(err.contains("too long"), "{err}");
    }

    #[test]
    fn a_remote_names_its_repository() {
        for url in [
            "https://github.com/acme/widgets.git",
            "https://user@GitHub.com/acme/widgets/",
            "ssh://git@github.com:22/acme/widgets.git",
            "git@github.com:acme/widgets.git",
        ] {
            assert_eq!(
                RepoCoords::from_remote(url)
                    .map(|c| c.resource())
                    .as_deref(),
                Some("github.com/acme/widgets"),
                "{url}"
            );
        }
        assert!(RepoCoords::from_remote("/srv/git/widgets").is_none());
        assert!(RepoCoords::from_remote("file:///srv/acme/widgets").is_none());
        assert!(RepoCoords::from_remote("https://github.com/acme").is_none());
    }

    #[test]
    fn clone_urls_follow_the_protocol() {
        let c = widgets();
        assert_eq!(
            c.clone_url(CloneProtocol::Https),
            "https://github.com/acme/widgets.git"
        );
        assert_eq!(
            c.clone_url(CloneProtocol::Ssh),
            "git@github.com:acme/widgets.git"
        );
    }

    #[test]
    fn gh_protocol_values_are_read() {
        assert_eq!(CloneProtocol::from_gh("ssh\n"), Some(CloneProtocol::Ssh));
        assert_eq!(CloneProtocol::from_gh("https"), Some(CloneProtocol::Https));
        assert_eq!(CloneProtocol::from_gh(" SSH "), Some(CloneProtocol::Ssh));
        assert_eq!(CloneProtocol::from_gh(""), None);
        assert_eq!(CloneProtocol::from_gh("\n"), None);
        assert_eq!(CloneProtocol::from_gh("git"), None);
        assert_eq!(
            CloneProtocol::from_gh("could not find key \"git_protocol\""),
            None
        );
    }

    #[test]
    fn the_protocol_follows_account_then_choice_then_gh_then_https() {
        use CloneProtocol::{Https, Ssh};
        let none = ForgeCredential::GitDefault;
        let gh = ForgeCredential::gh("alice".into());
        let key = ForgeCredential::SshKey {
            path: PathBuf::from("/k/id_x"),
        };
        // Nothing said: HTTPS.
        assert_eq!(
            effective_protocol(None, &none, None),
            (Https, ProtocolSource::Default)
        );
        // gh's setting, when nothing else is.
        assert_eq!(
            effective_protocol(None, &none, Some(Ssh)),
            (Ssh, ProtocolSource::Gh)
        );
        // The member's choice (w) beats gh.
        assert_eq!(
            effective_protocol(Some(Https), &none, Some(Ssh)),
            (Https, ProtocolSource::Chosen)
        );
        // A forge account only works over its own protocol, so it decides.
        assert_eq!(
            effective_protocol(Some(Ssh), &gh, Some(Ssh)),
            (Https, ProtocolSource::Account)
        );
        assert_eq!(
            effective_protocol(Some(Https), &key, None),
            (Ssh, ProtocolSource::Account)
        );
        assert_eq!(ProtocolSource::Gh.note(), " (from your gh settings)");

        let mut s = WorkspaceSettings::default();
        let c = widgets();
        assert_eq!(s.protocol_for("did:c", &c, Some(Ssh)).0, Ssh);
        s.set_credential("did:c", &c, CredentialScope::Forge, Some(gh));
        assert_eq!(s.protocol_for("did:c", &c, Some(Ssh)).0, Https);
    }

    #[test]
    fn an_old_settings_file_https_is_the_default_not_a_choice() {
        let old: WorkspaceSettings =
            serde_json::from_str(r#"{"root":"/w","protocol":"https","checkouts":{}}"#).unwrap();
        assert_eq!(old.protocol, None);
        let ssh: WorkspaceSettings =
            serde_json::from_str(r#"{"root":"/w","protocol":"ssh"}"#).unwrap();
        assert_eq!(ssh.protocol, Some(CloneProtocol::Ssh));
        let new: WorkspaceSettings =
            serde_json::from_str(r#"{"root":"/w","clone_protocol":"https"}"#).unwrap();
        assert_eq!(new.protocol, Some(CloneProtocol::Https));
        // Nothing chosen: nothing written.
        let written = serde_json::to_string(&WorkspaceSettings::default()).unwrap();
        assert!(!written.contains("protocol"), "{written}");
    }

    #[test]
    fn https_remotes_convert_to_ssh() {
        for (https, ssh) in [
            (
                "https://github.com/acme/widgets.git",
                "git@github.com:acme/widgets.git",
            ),
            (
                "https://github.com/acme/widgets",
                "git@github.com:acme/widgets.git",
            ),
            (
                "https://github.com/acme/widgets/",
                "git@github.com:acme/widgets.git",
            ),
            (
                "https://alice@GitHub.com/acme/widgets.git",
                "git@github.com:acme/widgets.git",
            ),
        ] {
            assert_eq!(https_remote_to_ssh(https).as_deref(), Some(ssh), "{https}");
        }
        for not in [
            "git@github.com:acme/widgets.git",
            "ssh://git@github.com/acme/widgets.git",
            "https://github.com/acme",
            "https://github.com/acme/widgets/extra",
            "https://github.com/acme/widgets/tree/main",
            "https://gitlab.com/acme/widgets/-/tree/main",
            "https://github.com/-acme/widgets.git",
            "https://github.com/acme/--upload-pack=x",
            "file:///tmp/acme/widgets",
            "/local/widgets",
        ] {
            assert_eq!(https_remote_to_ssh(not), None, "{not}");
        }
    }

    #[test]
    fn a_push_over_https_without_a_helper_is_called_out() {
        let mut f = CheckoutFacts {
            origin: Some("https://github.com/acme/widgets.git".into()),
            ..CheckoutFacts::default()
        };
        assert!(f.https_push_without_helper("github.com"));
        assert!(!f.https_push_without_helper("codeberg.org"));
        f.https_helper = Some("osxkeychain".into());
        assert!(!f.https_push_without_helper("github.com"));
        f.https_helper = None;
        f.origin = Some("git@github.com:acme/widgets.git".into());
        assert!(!f.https_push_without_helper("github.com"));
        // Pushes go to the fork when remote.pushDefault says so.
        f.fork = Some("https://github.com/alice/widgets.git".into());
        assert!(!f.https_push_without_helper("github.com"));
        f.push_default = Some("fork".into());
        assert_eq!(f.push_url(), Some("https://github.com/alice/widgets.git"));
        assert!(f.https_push_without_helper("github.com"));
    }

    /// `git` in `dir` with an empty global config and no system config, so a
    /// test never depends on this machine's helpers.
    fn isolated_git(dir: &Path, empty: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", empty)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?}");
    }

    #[test]
    fn a_credential_helper_is_found_in_the_checkout() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.gitconfig");
        std::fs::write(&empty, "").unwrap();
        let repo = dir.path().join("r");
        std::fs::create_dir_all(&repo).unwrap();
        isolated_git(&repo, &empty, &["init", "-q"]);
        // An empty helper resets every inherited one, generic and scoped to
        // the forge: none applies, whatever this machine's global config says
        // (`--get-urlmatch` reads the user's global config, which the
        // isolation of `isolated_git` does not reach).
        isolated_git(&repo, &empty, &["config", "credential.helper", ""]);
        isolated_git(
            &repo,
            &empty,
            &["config", "credential.https://github.com.helper", ""],
        );
        assert_eq!(https_helper_in(&repo, "github.com"), None);
        // A helper scoped to the forge applies.
        isolated_git(
            &repo,
            &empty,
            &[
                "config",
                "--add",
                "credential.https://github.com.helper",
                "store",
            ],
        );
        assert_eq!(
            https_helper_in(&repo, "github.com").as_deref(),
            Some("store")
        );
        // ...to that forge only.
        assert_eq!(https_helper_in(&repo, "codeberg.org"), None);
    }

    #[test]
    fn remotes_switch_to_ssh_in_a_checkout() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.gitconfig");
        std::fs::write(&empty, "").unwrap();
        let repo = dir.path().join("r");
        std::fs::create_dir_all(&repo).unwrap();
        isolated_git(&repo, &empty, &["init", "-q"]);
        // Nothing to switch yet.
        assert!(switch_remotes_to_ssh(&repo).is_err());
        isolated_git(
            &repo,
            &empty,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/acme/widgets.git",
            ],
        );
        isolated_git(
            &repo,
            &empty,
            &["remote", "add", "fork", "https://github.com/alice/widgets"],
        );
        isolated_git(
            &repo,
            &empty,
            &["remote", "add", "other", "https://github.com/x/y.git"],
        );
        let switched = switch_remotes_to_ssh(&repo).unwrap();
        assert_eq!(
            switched,
            vec![
                ("origin".into(), "git@github.com:acme/widgets.git".into()),
                ("fork".into(), "git@github.com:alice/widgets.git".into()),
            ]
        );
        let read = |name: &str| git_read(&repo, &["remote", "get-url", "--", name]);
        assert_eq!(
            read("origin").as_deref(),
            Some("git@github.com:acme/widgets.git")
        );
        assert_eq!(
            read("fork").as_deref(),
            Some("git@github.com:alice/widgets.git")
        );
        assert_eq!(
            read("other").as_deref(),
            Some("https://github.com/x/y.git"),
            "only origin and fork are touched"
        );
        // Already SSH: nothing left to switch.
        assert!(switch_remotes_to_ssh(&repo).is_err());
    }

    #[test]
    fn the_default_path_mirrors_the_resource() {
        assert_eq!(
            widgets().default_path(Path::new("/w")),
            Path::new("/w")
                .join("github.com")
                .join("acme")
                .join("widgets")
        );
    }

    #[test]
    fn every_remote_form_matches_its_repository() {
        let c = widgets();
        for url in [
            "https://github.com/acme/widgets.git",
            "https://github.com/acme/widgets",
            "https://github.com/acme/widgets/",
            "https://user@github.com/Acme/Widgets.git",
            "git@github.com:acme/widgets.git",
            "github.com:acme/widgets",
            "ssh://git@github.com/acme/widgets.git",
            "ssh://git@github.com:22/acme/widgets",
        ] {
            assert!(c.matches_remote(url), "{url} should match");
        }
        for url in [
            "https://github.com/acme/gadgets.git",
            "https://codeberg.org/acme/widgets.git",
            "git@github.com:other/widgets.git",
            "/local/path/widgets",
            "file:///tmp/acme/widgets",
        ] {
            assert!(!c.matches_remote(url), "{url} should not match");
        }
    }

    #[test]
    fn porcelain_status_is_read() {
        let mut f = CheckoutFacts::default();
        parse_status(
            "# branch.oid abc\n# branch.head main\n# branch.upstream origin/main\n\
             # branch.ab +2 -1\n1 .M N... 100644 100644 100644 a b src/x.rs\n? new.txt\n",
            &mut f,
        );
        assert_eq!(f.branch.as_deref(), Some("main"));
        assert!(f.upstream);
        assert_eq!((f.ahead, f.behind, f.changed), (2, 1, 2));

        let mut d = CheckoutFacts::default();
        parse_status("# branch.oid abc\n# branch.head (detached)\n", &mut d);
        assert_eq!(d.branch, None);
        assert!(!d.upstream);
    }

    #[test]
    fn the_head_line_is_read() {
        let h = parse_head("abc1234\x1ffix: thing\x1fG\x1fdid:webvh:x:e.com#key-0").unwrap();
        assert_eq!(h.short, "abc1234");
        assert_eq!(h.subject, "fix: thing");
        assert_eq!(h.signature, 'G');
        assert_eq!(h.signed_by_did.as_deref(), Some("did:webvh:x:e.com#key-0"));

        let unsigned = parse_head("abc1234\x1fwip\x1fN\x1f").unwrap();
        assert_eq!(unsigned.signature, 'N');
        assert_eq!(unsigned.signed_by_did, None);
    }

    #[test]
    fn settings_round_trip_and_default_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("git-workspace.json");
        assert_eq!(
            WorkspaceSettings::load_from(&path).unwrap(),
            WorkspaceSettings::default()
        );
        let mut s = WorkspaceSettings {
            root: dir.path().join("code"),
            protocol: Some(CloneProtocol::Ssh),
            ..WorkspaceSettings::default()
        };
        s.checkouts
            .insert("github.com/acme/widgets".into(), dir.path().join("w"));
        s.set_credential(
            "did:webvh:x:c.example",
            &widgets(),
            CredentialScope::Repo,
            Some(ForgeCredential::gh("alice".into())),
        );
        s.save_to(&path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("\"gh_account\""), "{saved}");
        assert_eq!(WorkspaceSettings::load_from(&path).unwrap(), s);
    }

    #[test]
    fn a_repository_choice_wins_over_its_forge() {
        let mut s = WorkspaceSettings::default();
        let c = widgets();
        let other = RepoCoords::parse("github.com/acme/gadgets").unwrap();
        assert_eq!(s.credential_for("did:c", &c).scope, None);
        let work = ForgeCredential::gh("alice-work".into());
        let key = ForgeCredential::SshKey {
            path: PathBuf::from("/k/id_x"),
        };
        s.set_credential("did:c", &c, CredentialScope::Forge, Some(work.clone()));
        s.set_credential("did:c", &c, CredentialScope::Repo, Some(key.clone()));
        assert_eq!(s.credential_for("did:c", &c).credential, key);
        assert_eq!(
            s.credential_for("did:c", &c).scope,
            Some(CredentialScope::Repo)
        );
        assert_eq!(s.credential_for("did:c", &other).credential, work);
        assert_eq!(
            s.credential_for("did:other", &c).credential,
            ForgeCredential::GitDefault,
            "another community's choice does not leak"
        );
        s.set_credential("did:c", &c, CredentialScope::Repo, None);
        assert_eq!(s.credential_for("did:c", &c).credential, work);
        s.set_credential("did:c", &c, CredentialScope::Forge, None);
        assert!(s.credentials.is_empty());
    }

    #[test]
    fn locate_prefers_the_given_path_then_the_layout() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = WorkspaceSettings {
            root: dir.path().to_path_buf(),
            ..WorkspaceSettings::default()
        };
        let c = widgets();
        assert_eq!(s.locate(&c), None);
        let laid_out = c.default_path(dir.path());
        std::fs::create_dir_all(&laid_out).unwrap();
        assert_eq!(s.locate(&c), Some(laid_out));
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        s.checkouts.insert(c.resource(), elsewhere.clone());
        assert_eq!(s.locate(&c), Some(elsewhere));
    }

    #[test]
    fn clone_failures_say_what_to_do() {
        let none = ForgeCredential::GitDefault;
        let gh = ForgeCredential::gh("alice".into());
        let key = ForgeCredential::SshKey {
            path: PathBuf::from("/k/id_x"),
        };
        // Each front end is told its own remedies: panel keys, or options.
        for (frontend, keys) in [(CloneFrontend::Tui, true), (CloneFrontend::Headless, false)] {
            // An account fixes the protocol, so headless never offers the other one.
            for (credential, fixed) in [(&none, false), (&gh, true)] {
                let https = explain_clone_failure(
                    "fatal: could not read Username for 'https://github.com': terminal prompts disabled",
                    CloneProtocol::Https,
                    credential,
                    frontend,
                );
                assert_eq!(
                    https.contains("(w)") && https.contains("(f)"),
                    keys,
                    "{https}"
                );
                assert_eq!(
                    https.contains("credential helper"),
                    keys || !fixed,
                    "{https}"
                );
                assert_eq!(https.contains("--protocol ssh"), !keys && !fixed, "{https}");
                assert_eq!(https.contains("gh auth login"), !keys && fixed, "{https}");
            }
            for (credential, fixed) in [(&none, false), (&key, true)] {
                let ssh = explain_clone_failure(
                    "git@github.com: Permission denied (publickey).\nfatal: Could not read from remote",
                    CloneProtocol::Ssh,
                    credential,
                    frontend,
                );
                assert!(ssh.contains("ssh -T"), "{ssh}");
                assert_eq!(ssh.contains("(w)") && ssh.contains("(f)"), keys, "{ssh}");
                assert_eq!(ssh.contains("ssh-agent"), keys || !fixed, "{ssh}");
                assert_eq!(ssh.contains("--protocol https"), !keys && !fixed, "{ssh}");
            }
        }
        let net = explain_clone_failure(
            "fatal: unable to access: Could not resolve host: github.com",
            CloneProtocol::Https,
            &none,
            CloneFrontend::Tui,
        );
        assert!(net.contains("could not be reached"), "{net}");
    }

    /// A real clone from a local bare repository, and the facts read back.
    #[test]
    fn a_local_clone_is_inspected() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        // An empty global config, on every platform (`/dev/null` is not one).
        let empty = dir.path().join("empty.gitconfig");
        std::fs::write(&empty, "").unwrap();
        let run = |args: &[&str], cwd: &Path| {
            let ok = Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env("GIT_CONFIG_GLOBAL", &empty)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        std::fs::create_dir_all(&src).unwrap();
        run(&["init", "-q", "-b", "main"], &src);
        run(
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "first",
            ],
            &src,
        );
        let dest = dir.path().join("checkout");
        let out = Command::new("git")
            .args(["clone", "-q", "--"])
            .arg(&src)
            .arg(&dest)
            .output()
            .unwrap();
        assert!(out.status.success());
        let facts = inspect(&dest, &widgets());
        assert!(facts.is_repo);
        assert!(!facts.origin_matches, "a local path is not the forge");
        assert_eq!(facts.branch.as_deref(), Some("main"));
        assert_eq!(
            facts.head.as_ref().map(|h| h.subject.as_str()),
            Some("first")
        );

        let missing = inspect(&dir.path().join("nope"), &widgets());
        assert!(!missing.is_repo);

        // A folder inside a checkout is not a checkout of its own.
        let inner = dest.join("src");
        std::fs::create_dir(&inner).unwrap();
        assert!(!inspect(&inner, &widgets()).is_repo);
    }

    #[test]
    fn a_clone_into_a_non_empty_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), "x").unwrap();
        for (frontend, key) in [(CloneFrontend::Tui, true), (CloneFrontend::Headless, false)] {
            let err = clone_repo(
                &widgets(),
                CloneProtocol::Https,
                &ForgeCredential::GitDefault,
                None,
                dir.path(),
                Duration::from_secs(5),
                frontend,
            )
            .unwrap_err();
            assert!(err.contains("not empty"), "{err}");
            assert_eq!(err.contains("(u)"), key, "{err}");
            assert_eq!(
                err.contains("--dir") && err.contains("repo sign"),
                !key,
                "{err}"
            );
        }
    }
}
