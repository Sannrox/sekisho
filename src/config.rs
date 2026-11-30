//! `sekisho.toml`: listen address and token verifier.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("{0}")]
    Invalid(String),
}

/// The config schema version this release reads.
pub const CONFIG_VERSION: u32 = 1;

/// A config file's declared schema version. Omitted means
/// [`CONFIG_VERSION`]; any other value is refused at load, so a file written
/// for a newer schema never runs with its new settings ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ConfigVersion(u32);

impl Default for ConfigVersion {
    fn default() -> Self {
        Self(CONFIG_VERSION)
    }
}

impl ConfigVersion {
    fn is_current(&self) -> bool {
        self.0 == CONFIG_VERSION
    }
}

impl<'de> Deserialize<'de> for ConfigVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u32::deserialize(deserializer)? {
            CONFIG_VERSION => Ok(Self(CONFIG_VERSION)),
            other => Err(serde::de::Error::custom(format!(
                "config version {other} is not supported; this release reads version {CONFIG_VERSION}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Schema version (`version = 1`). Omitted means the current version.
    /// Not serialized when current, so written configs stay readable by the
    /// previous release.
    #[serde(default, skip_serializing_if = "ConfigVersion::is_current")]
    version: ConfigVersion,
    /// Address to bind. Port 0 picks a free port; `serve` prints the bound one.
    pub listen: SocketAddr,
    pub verifier: VerifierConfig,
    pub mcp: McpConfig,
    #[serde(default)]
    pub registry: RegistryConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub limits: crate::limits::LimitsConfig,
    /// Runtime guardrails for tool arguments and results (#10).
    #[serde(default)]
    pub guardrails: crate::guardrails::GuardrailsConfig,
    /// Approval gate for destructive and open-world tools (#21).
    #[serde(default)]
    pub approvals: crate::approvals::ApprovalsConfig,
    /// Disabled tools and upstreams and denied destinations (#42).
    #[serde(default)]
    pub mitigations: crate::mitigations::MitigationsConfig,
    /// Shared replica state. Empty keeps rate limits in-process.
    #[serde(default)]
    pub cluster: ClusterConfig,
    /// Which state backend holds replica state (#26).
    #[serde(default)]
    pub state: StateConfig,
    /// Per-call token exchange. Without it, tool calls are refused.
    #[serde(default)]
    pub exchange: Option<ExchangeConfig>,
    /// Upstream MCP servers whose tools the registry federates.
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
    /// Origins the gateway may dial with a destination credential (#76).
    #[serde(default)]
    pub egress: EgressConfig,
    /// Mutual TLS for the listener and for outbound HTTP (#87).
    #[serde(default)]
    pub tls: TlsConfig,
}

/// Private CA, client certificate and TLS listener files (#87).
///
/// Omitted keeps today's plain TCP listener and default-root outbound
/// clients. Any key in this table is refused by an older binary
/// (`deny_unknown_fields`), so turn it on only after every replica runs
/// this release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM CA bundle used to verify upstream and token-exchange servers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Client certificate PEM presented to those servers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert_file: Option<PathBuf>,
    /// Client private key PEM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_key_file: Option<PathBuf>,
    /// Server certificate PEM for the listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_cert_file: Option<PathBuf>,
    /// Server private key PEM for the listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_key_file: Option<PathBuf>,
    /// If set, callers must present a certificate this CA issued.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_client_ca_file: Option<PathBuf>,
}

impl TlsConfig {
    fn resolve(&mut self, base: &Path) {
        let join = |path: &mut Option<PathBuf>| {
            if let Some(path) = path {
                *path = base.join(&*path);
            }
        };
        join(&mut self.ca_file);
        join(&mut self.client_cert_file);
        join(&mut self.client_key_file);
        join(&mut self.listen_cert_file);
        join(&mut self.listen_key_file);
        join(&mut self.listen_client_ca_file);
    }

    fn validate(&self) -> Result<(), String> {
        let client = [
            ("ca_file", self.ca_file.is_some()),
            ("client_cert_file", self.client_cert_file.is_some()),
            ("client_key_file", self.client_key_file.is_some()),
        ];
        if client.iter().any(|(_, set)| *set) && client.iter().any(|(_, set)| !*set) {
            return Err(
                "[tls] outbound identity needs ca_file, client_cert_file and client_key_file"
                    .into(),
            );
        }
        if self.listen_cert_file.is_some() != self.listen_key_file.is_some() {
            return Err("[tls] listen_cert_file and listen_key_file must be set together".into());
        }
        if self.listen_client_ca_file.is_some() && self.listen_cert_file.is_none() {
            return Err(
                "[tls] listen_client_ca_file needs listen_cert_file and listen_key_file".into(),
            );
        }
        Ok(())
    }

    /// CA, client certificate and key when outbound identity is on.
    pub fn client_paths(&self) -> Option<(PathBuf, PathBuf, PathBuf)> {
        Some((
            self.ca_file.clone()?,
            self.client_cert_file.clone()?,
            self.client_key_file.clone()?,
        ))
    }

    /// Listener certificate, key and optional client CA.
    pub fn listen_paths(&self) -> Option<(PathBuf, PathBuf, Option<PathBuf>)> {
        Some((
            self.listen_cert_file.clone()?,
            self.listen_key_file.clone()?,
            self.listen_client_ca_file.clone(),
        ))
    }
}

/// Allowlist of origins for credential-injected outbound (#76).
///
/// Engine upstreams (`audience` set) do not consult this list. An empty
/// `allow` refuses every egress call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressConfig {
    /// Origins (`scheme://host[:port]`) the gateway may dial with `token_file`.
    pub allow: Vec<String>,
}

impl EgressConfig {
    /// Whether `url`'s origin is on the allowlist.
    pub fn allows_url(&self, url: &str) -> bool {
        crate::mitigations::destination(url, false)
            .ok()
            .is_some_and(|origin| self.allow.iter().any(|listed| listed == &origin))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    pub file: PathBuf,
    /// Owner edits, one JSON line each.
    pub audit_file: PathBuf,
    /// How often upstream listings are re-read and merged into the registry;
    /// the stored registry itself is reloaded every second.
    pub refresh_interval_ms: u64,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            file: "registry.json".into(),
            audit_file: "registry-audit.jsonl".into(),
            refresh_interval_ms: 30_000,
        }
    }
}

/// RFC 8693 token exchange at the issuer ([`crate::exchange`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeConfig {
    pub token_endpoint: String,
    /// Sekisho's client id at the issuer.
    pub client_id: String,
    /// File holding the client secret; never inlined in the config.
    pub client_secret_file: PathBuf,
    /// Requested lifetime of exchanged tokens.
    #[serde(default = "default_lifetime_secs")]
    pub lifetime_secs: u64,
}

fn default_lifetime_secs() -> u64 {
    60
}

/// Per-agent allowlists ([`crate::policy`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Read on every call; unreadable means every call is refused.
    pub file: PathBuf,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            file: "agents.toml".into(),
        }
    }
}

/// Multi-replica shared state ([`crate::limits`] file-backed buckets).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    /// Directory of the shared rate-limit file, and of the mitigation store
    /// unless `[mitigations]` names its files. MCP sessions are already
    /// stateless; registry, policy and audit are already files. Replicas
    /// point at the same paths.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
}

/// The state backend ([`crate::state`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum StateConfig {
    /// Files: `[cluster] state_dir`, `[registry]`, `[policy]`, `[audit]` and
    /// `[mitigations]` paths.
    #[default]
    Directory,
    /// PostgreSQL for every store: rate limits, call audit, registry,
    /// policy and mitigations. Needs a build with the `postgres` feature.
    Postgres {
        /// File holding the connection URL (`postgres://…?sslmode=require`),
        /// so credentials stay out of the config.
        url_file: PathBuf,
    },
}

/// Tool-call audit ([`crate::audit`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// One JSON line per tool call, allowed or not.
    pub calls_file: PathBuf,
    /// Token subjects allowed to read call events back by trace id, within
    /// their own `tenant_id` (`GET /audit/calls`). Empty keeps reads off.
    pub readers: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            calls_file: "calls.jsonl".into(),
            readers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Prefix of this upstream's tools (`<name>.<tool>`): ASCII letters,
    /// digits, `-` and `_`.
    pub name: String,
    /// The upstream's Streamable HTTP MCP endpoint.
    pub url: String,
    /// Optional bearer token file used to list the upstream's tools.
    /// On an egress upstream (no `audience`) it is also injected on calls.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Audience of exchanged tokens for this upstream's tools.
    /// Omitted: this upstream is an egress destination; calls inject `token_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Engine namespace sent as `x-sekai-namespace` when listing tools.
    /// Required on an engine upstream, refused on egress. A tool call whose
    /// exchanged token names another namespace is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

impl UpstreamConfig {
    /// No audience: credential-injected egress, not token exchange.
    pub fn egress(&self) -> bool {
        self.audience.as_deref().is_none_or(str::is_empty)
    }
}

/// The MCP endpoint at `/mcp` and its OAuth protected-resource metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// Canonical URL of this endpoint, as clients reach it (RFC 9728 `resource`).
    pub resource: String,
    /// Authorization servers that issue tokens for this resource.
    pub authorization_servers: Vec<String>,
    /// `Host` values accepted on `/mcp`. Default: loopback names only, which
    /// blocks DNS rebinding against a local server.
    #[serde(default = "loopback_hosts")]
    pub allowed_hosts: Vec<String>,
    /// Browser `Origin` values accepted on `/mcp`, with scheme and port
    /// (`:*` for any port). Requests without `Origin` pass. Empty refuses
    /// every request that carries an `Origin`.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Largest request body. Larger requests get 413 before any parsing.
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    /// List only the discovery meta-tools; agents find the rest by search.
    #[serde(default)]
    pub progressive: bool,
}

fn loopback_hosts() -> Vec<String> {
    ["localhost", "127.0.0.1", "[::1]"]
        .map(String::from)
        .to_vec()
}

fn default_max_request_bytes() -> usize {
    1024 * 1024
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerifierConfig {
    /// Signed JWTs checked against a local JWKS file.
    Jwks {
        issuer: String,
        audience: String,
        jwks_file: PathBuf,
    },
    /// One shared token, for development only. Refused unless `listen` is a
    /// loopback address. The token is read from `token_file`, never the config.
    Static { token_file: PathBuf },
}

impl Config {
    /// Load and validate. Relative paths resolve against the config's directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.into(),
            source,
        })?;
        let mut config: Self = toml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.into(),
            source: Box::new(source),
        })?;
        let base = path.parent().unwrap_or(Path::new("."));
        match &mut config.verifier {
            VerifierConfig::Jwks { jwks_file, .. } => *jwks_file = base.join(&*jwks_file),
            VerifierConfig::Static { token_file } => *token_file = base.join(&*token_file),
        }
        config.registry.file = base.join(&config.registry.file);
        config.registry.audit_file = base.join(&config.registry.audit_file);
        config.policy.file = base.join(&config.policy.file);
        config.audit.calls_file = base.join(&config.audit.calls_file);
        if let StateConfig::Postgres { url_file } = &mut config.state {
            *url_file = base.join(&*url_file);
        }
        if let Some(state_dir) = &mut config.cluster.state_dir {
            *state_dir = base.join(&*state_dir);
        }
        config
            .mitigations
            .resolve(base, config.cluster.state_dir.as_deref());
        if let Some(exchange) = &mut config.exchange {
            exchange.client_secret_file = base.join(&exchange.client_secret_file);
        }
        for upstream in &mut config.upstreams {
            if let Some(token_file) = &mut upstream.token_file {
                *token_file = base.join(&*token_file);
            }
        }
        for origin in &mut config.egress.allow {
            *origin =
                crate::mitigations::destination(origin, true).map_err(ConfigError::Invalid)?;
        }
        config.tls.resolve(base);
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        self.limits.validate().map_err(ConfigError::Invalid)?;
        self.approvals.validate().map_err(ConfigError::Invalid)?;
        if cfg!(not(feature = "postgres")) && matches!(self.state, StateConfig::Postgres { .. }) {
            return Err(ConfigError::Invalid(
                "[state] backend = \"postgres\" needs a build with the postgres feature".into(),
            ));
        }
        if self.mcp.resource.trim().is_empty() || self.mcp.authorization_servers.is_empty() {
            return Err(ConfigError::Invalid(
                "mcp needs a resource URL and at least one authorization server".into(),
            ));
        }
        if self.registry.refresh_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "registry refresh_interval_ms must be positive".into(),
            ));
        }
        let mut names = std::collections::BTreeSet::new();
        for upstream in &self.upstreams {
            let valid = !upstream.name.is_empty()
                && upstream
                    .name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            // `sekisho.*` names belong to the discovery meta-tools.
            if !valid || upstream.name == "sekisho" || !names.insert(&upstream.name) {
                return Err(ConfigError::Invalid(format!(
                    "upstream name {:?} must be unique and use letters, digits, - or _",
                    upstream.name
                )));
            }
            if upstream.egress() && upstream.token_file.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "upstream {:?} is egress and needs token_file",
                    upstream.name
                )));
            }
            let namespace_ok = match upstream.namespace.as_deref() {
                // A header value, like the `ns:` scope it must match.
                Some(namespace) => {
                    !upstream.egress()
                        && !namespace.is_empty()
                        && axum::http::HeaderValue::from_str(namespace).is_ok()
                }
                None => upstream.egress(),
            };
            if !namespace_ok {
                return Err(ConfigError::Invalid(format!(
                    "upstream {:?} needs namespace when it has an audience and none otherwise",
                    upstream.name
                )));
            }
        }
        if self.mcp.max_request_bytes == 0 {
            return Err(ConfigError::Invalid(
                "mcp max_request_bytes must be positive".into(),
            ));
        }
        match &self.verifier {
            VerifierConfig::Jwks {
                issuer, audience, ..
            } if issuer.trim().is_empty() || audience.trim().is_empty() => Err(
                ConfigError::Invalid("jwks verifier needs an issuer and an audience".into()),
            ),
            VerifierConfig::Static { .. } if !self.listen.ip().is_loopback() => {
                Err(ConfigError::Invalid(
                    "the static token verifier is for development and needs a loopback listen address"
                        .into(),
                ))
            }
            _ => Ok(()),
        }?;
        if let Some(control_plane) = &self.mitigations.control_plane {
            control_plane.validate().map_err(ConfigError::Invalid)?;
        }
        self.tls.validate().map_err(ConfigError::Invalid)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_postgres_backend_needs_the_feature_and_resolves_its_url_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sekisho.toml");
        std::fs::write(
            &path,
            "listen = \"127.0.0.1:0\"\n[verifier]\nkind = \"static\"\ntoken_file = \"t\"\n\
             [mcp]\nresource = \"http://127.0.0.1/mcp\"\nauthorization_servers = [\"https://i\"]\n\
             [state]\nbackend = \"postgres\"\nurl_file = \"pg-url\"\n",
        )
        .unwrap();
        let loaded = Config::load(&path);
        if cfg!(feature = "postgres") {
            assert_eq!(
                loaded.unwrap().state,
                StateConfig::Postgres {
                    url_file: dir.path().join("pg-url")
                }
            );
        } else {
            let error = loaded.unwrap_err().to_string();
            assert!(error.contains("postgres feature"), "{error}");
        }
    }

    #[test]
    fn control_plane_config_resolves_the_token_file_and_rejects_a_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sekisho.toml");
        std::fs::write(
            &path,
            "listen = \"127.0.0.1:0\"\n[verifier]\nkind = \"static\"\ntoken_file = \"t\"\n\
             [mcp]\nresource = \"http://127.0.0.1/mcp\"\nauthorization_servers = [\"https://i\"]\n\
             [mitigations.control_plane]\nendpoint = \"http://127.0.0.1:50080\"\n\
             token_file = \"plane-token\"\nnamespace = \"acme\"\n",
        )
        .unwrap();
        let loaded = Config::load(&path).unwrap();
        let plane = loaded.mitigations.control_plane.unwrap();
        assert_eq!(plane.endpoint, "http://127.0.0.1:50080");
        assert_eq!(plane.token_file, dir.path().join("plane-token"));
        assert_eq!(plane.namespace, "acme");
        assert_eq!(plane.timeout_ms, 5_000);

        std::fs::write(
            &path,
            "listen = \"127.0.0.1:0\"\n[verifier]\nkind = \"static\"\ntoken_file = \"t\"\n\
             [mcp]\nresource = \"http://127.0.0.1/mcp\"\nauthorization_servers = [\"https://i\"]\n\
             [mitigations.control_plane]\nendpoint = \"http://127.0.0.1:50080/sekai.SekaiService/GetActionInstance\"\n\
             token_file = \"plane-token\"\nnamespace = \"acme\"\n",
        )
        .unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert!(error.contains("origin"), "{error}");
    }

    fn minimal(version_line: &str) -> String {
        format!(
            "{version_line}listen = \"127.0.0.1:0\"\n[verifier]\nkind = \"static\"\ntoken_file = \"t\"\n\
             [mcp]\nresource = \"http://127.0.0.1/mcp\"\nauthorization_servers = [\"https://i\"]\n"
        )
    }

    #[test]
    fn config_version_defaults_to_current_and_unknown_versions_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sekisho.toml");
        for accepted in ["", "version = 1\n"] {
            std::fs::write(&path, minimal(accepted)).unwrap();
            Config::load(&path).unwrap_or_else(|error| panic!("{accepted:?}: {error}"));
        }
        for refused in ["version = 2\n", "version = 0\n"] {
            std::fs::write(&path, minimal(refused)).unwrap();
            let error = format!("{:?}", Config::load(&path).unwrap_err());
            assert!(error.contains("is not supported"), "{refused:?}: {error}");
        }
    }

    #[test]
    fn an_egress_upstream_needs_token_file_and_allow_entries_are_origins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sekisho.toml");
        let write = |body: &str| std::fs::write(&path, format!("{}{body}", minimal("")));
        write("[[upstreams]]\nname = \"ext\"\nurl = \"http://127.0.0.1:9/mcp\"\n").unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert!(error.contains("token_file"), "{error}");

        write(
            "[[upstreams]]\nname = \"ext\"\nurl = \"http://127.0.0.1:9/mcp\"\ntoken_file = \"t\"\n\
             [egress]\nallow = [\"http://127.0.0.1:9/secret\"]\n",
        )
        .unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert!(error.contains("destination"), "{error}");

        write(
            "[[upstreams]]\nname = \"ext\"\nurl = \"http://127.0.0.1:9/mcp\"\ntoken_file = \"t\"\n\
             [egress]\nallow = [\"HTTP://127.0.0.1:9\"]\n",
        )
        .unwrap();
        let loaded = Config::load(&path).unwrap();
        assert!(loaded.upstreams[0].egress());
        assert_eq!(loaded.egress.allow, ["http://127.0.0.1:9"]);
        let token = dir.path().join("t");
        assert_eq!(
            loaded.upstreams[0].token_file.as_deref(),
            Some(token.as_path())
        );
    }

    #[test]
    fn only_an_engine_upstream_names_a_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sekisho.toml");
        let load = |fields: &str| {
            std::fs::write(
                &path,
                format!(
                    "{}[[upstreams]]\nname = \"e\"\nurl = \"http://127.0.0.1:9/mcp\"\n{fields}",
                    minimal("")
                ),
            )
            .unwrap();
            Config::load(&path)
        };
        let loaded = load("audience = \"engine\"\nnamespace = \"acme\"\n").unwrap();
        assert_eq!(loaded.upstreams[0].namespace.as_deref(), Some("acme"));
        for refused in [
            "audience = \"engine\"\n",
            "audience = \"engine\"\nnamespace = \"\"\n",
            "audience = \"engine\"\nnamespace = \"a\\u007fb\"\n",
            "token_file = \"t\"\nnamespace = \"acme\"\n",
        ] {
            let error = load(refused).unwrap_err().to_string();
            assert!(error.contains("namespace"), "{refused:?}: {error}");
        }
    }

    #[test]
    fn tls_paths_resolve_and_partial_identity_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sekisho.toml");
        let write = |body: &str| std::fs::write(&path, format!("{}{body}", minimal("")));

        write("[tls]\nca_file = \"ca.pem\"\n").unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert!(error.contains("ca_file"), "{error}");

        write("[tls]\nlisten_client_ca_file = \"clients.pem\"\n").unwrap();
        let error = Config::load(&path).unwrap_err().to_string();
        assert!(error.contains("listen_client_ca_file"), "{error}");

        write(
            "[tls]\nca_file = \"ca.pem\"\nclient_cert_file = \"client.pem\"\nclient_key_file = \"client-key.pem\"\n\
             listen_cert_file = \"listen.pem\"\nlisten_key_file = \"listen-key.pem\"\nlisten_client_ca_file = \"clients.pem\"\n",
        )
        .unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(
            loaded.tls.ca_file.as_deref(),
            Some(dir.path().join("ca.pem").as_path())
        );
        assert_eq!(
            loaded.tls.listen_client_ca_file.as_deref(),
            Some(dir.path().join("clients.pem").as_path())
        );

        write("[tls]\nunknown = \"x\"\n").unwrap();
        let error = format!("{:?}", Config::load(&path).unwrap_err());
        assert!(error.contains("unknown"), "{error}");
    }
}
