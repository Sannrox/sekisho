//! Mutual TLS for the listener and for outbound HTTP (#87).
//!
//! When `[tls]` is off, callers keep the process default: plain TCP and
//! `reqwest`'s built-in roots, no client certificate. When it is on, PEM
//! files are the only trust: missing or unreadable files fail closed, and
//! there is no fall back to plain HTTP or to the default roots. New
//! connections re-read the files when their mtime or length changes.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::config::TlsConfig;

/// Longest a readiness probe waits for an origin.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// A client that has not finished its TLS handshake by then is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Handshakes in flight at once. Past this, connections wait in the kernel's
/// accept backlog until one finishes.
const MAX_HANDSHAKES: usize = 256;

/// How long the accept loop waits after a failed accept, doubling to the cap.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const ACCEPT_BACKOFF_CAP: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("reading {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

fn read_error(path: &Path, source: std::io::Error) -> TlsError {
    TlsError::Read {
        path: path.display().to_string(),
        source,
    }
}

/// The gateway's TLS runtime: optional outbound identity and optional
/// listener material, each reloaded from disk when the files change.
#[derive(Clone, Default)]
pub struct Runtime {
    http: Http,
    listen: Option<Arc<ReloadingServer>>,
}

impl Runtime {
    /// Load configured files now. Fails closed when they are missing,
    /// unreadable, or not a valid certificate and key.
    pub fn open(config: &TlsConfig) -> Result<Self, TlsError> {
        let http = match config.client_paths() {
            Some((ca, cert, key)) => Http {
                tls: Some(Arc::new(ReloadingClient::open(ca, cert, key)?)),
            },
            None => Http::plain(),
        };
        let listen = match config.listen_paths() {
            Some((cert, key, client_ca)) => {
                Some(Arc::new(ReloadingServer::open(cert, key, client_ca)?))
            }
            None => None,
        };
        Ok(Self { http, listen })
    }

    pub fn http(&self) -> Http {
        self.http.clone()
    }

    pub fn listen_configured(&self) -> bool {
        self.listen.is_some()
    }

    pub(crate) fn listen(&self) -> Option<Arc<ReloadingServer>> {
        self.listen.clone()
    }

    pub fn client_configured(&self) -> bool {
        self.http.client_configured()
    }

    /// Re-read every configured file. Used by `/readyz`.
    pub fn probe(&self) -> Result<(), String> {
        if let Some(client) = &self.http.tls {
            client.client().map_err(|error| error.to_string())?;
        }
        if let Some(listen) = &self.listen {
            listen.config().map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}

/// Outbound HTTP: the process default, or a private CA plus client
/// certificate shared by the upstream and token-exchange clients.
#[derive(Clone, Default)]
pub struct Http {
    tls: Option<Arc<ReloadingClient>>,
}

impl Http {
    pub fn plain() -> Self {
        Self { tls: None }
    }

    pub fn client_configured(&self) -> bool {
        self.tls.is_some()
    }

    /// `Ok(None)` when `[tls]` client identity is off, so callers keep their
    /// existing default client.
    pub fn tls_client(&self) -> Result<Option<reqwest::Client>, TlsError> {
        self.tls.as_ref().map(|tls| tls.client()).transpose()
    }

    /// Whether `endpoint` answers at the TLS and HTTP layer. An HTTP
    /// status, including a client or server error, is reachable. Does not
    /// follow redirects or send a bearer.
    pub async fn probe(&self, endpoint: &str) -> Result<(), String> {
        let client = match self.tls_client().map_err(|error| error.to_string())? {
            Some(client) => client,
            None => reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(PROBE_TIMEOUT)
                .build()
                .map_err(|error| error.to_string())?,
        };
        client
            .get(endpoint)
            .timeout(PROBE_TIMEOUT)
            .send()
            .await
            .map(|_| ())
            .map_err(|error| error.without_url().to_string())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    mtime: SystemTime,
    len: u64,
}

fn stamp(path: &Path) -> Result<Stamp, TlsError> {
    let meta = std::fs::metadata(path).map_err(|source| read_error(path, source))?;
    Ok(Stamp {
        mtime: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        len: meta.len(),
    })
}

fn stamps(paths: &[&Path]) -> Result<Vec<Stamp>, TlsError> {
    paths.iter().map(|path| stamp(path)).collect()
}

fn read_file(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| read_error(path, source))
}

enum Slot<T> {
    Ready { stamps: Vec<Stamp>, value: T },
    Failed,
}

struct ReloadingClient {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    slot: Mutex<Slot<reqwest::Client>>,
}

impl ReloadingClient {
    fn open(ca: PathBuf, cert: PathBuf, key: PathBuf) -> Result<Self, TlsError> {
        let loaded = Self {
            ca,
            cert,
            key,
            slot: Mutex::new(Slot::Failed),
        };
        loaded.refresh()?;
        Ok(loaded)
    }

    fn client(&self) -> Result<reqwest::Client, TlsError> {
        let current = stamps(&[&self.ca, &self.cert, &self.key])?;
        {
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Slot::Ready { stamps, value } = &*slot
                && *stamps == current
            {
                return Ok(value.clone());
            }
        }
        self.refresh()
    }

    fn refresh(&self) -> Result<reqwest::Client, TlsError> {
        let current = stamps(&[&self.ca, &self.cert, &self.key])?;
        let result = (|| {
            let cas =
                reqwest::Certificate::from_pem_bundle(&read_file(&self.ca)?).map_err(|error| {
                    TlsError::Invalid(format!("parsing {}: {error}", self.ca.display()))
                })?;
            if cas.is_empty() {
                return Err(TlsError::Invalid(format!(
                    "{} holds no certificate",
                    self.ca.display()
                )));
            }
            let mut identity_pem = read_file(&self.cert)?;
            identity_pem.extend_from_slice(&read_file(&self.key)?);
            let identity = reqwest::Identity::from_pem(&identity_pem).map_err(|error| {
                TlsError::Invalid(format!(
                    "parsing {} and {}: {error}",
                    self.cert.display(),
                    self.key.display()
                ))
            })?;
            reqwest::Client::builder()
                .tls_certs_only(cas)
                .identity(identity)
                .pool_max_idle_per_host(0)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| TlsError::Invalid(error.to_string()))
        })();
        let mut slot = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match result {
            Ok(value) => {
                *slot = Slot::Ready {
                    stamps: current,
                    value: value.clone(),
                };
                Ok(value)
            }
            Err(error) => {
                *slot = Slot::Failed;
                Err(error)
            }
        }
    }
}

pub(crate) struct ReloadingServer {
    cert: PathBuf,
    key: PathBuf,
    client_ca: Option<PathBuf>,
    slot: Mutex<Slot<Arc<rustls::ServerConfig>>>,
}

impl ReloadingServer {
    fn open(cert: PathBuf, key: PathBuf, client_ca: Option<PathBuf>) -> Result<Self, TlsError> {
        let loaded = Self {
            cert,
            key,
            client_ca,
            slot: Mutex::new(Slot::Failed),
        };
        loaded.config()?;
        Ok(loaded)
    }

    fn acceptor(&self) -> Result<TlsAcceptor, TlsError> {
        Ok(TlsAcceptor::from(self.config()?))
    }

    fn config(&self) -> Result<Arc<rustls::ServerConfig>, TlsError> {
        let mut paths: Vec<&Path> = vec![&self.cert, &self.key];
        if let Some(client_ca) = &self.client_ca {
            paths.push(client_ca);
        }
        let current = stamps(&paths)?;
        {
            let slot = self
                .slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Slot::Ready { stamps, value } = &*slot
                && *stamps == current
            {
                return Ok(value.clone());
            }
        }
        match self.load() {
            Ok(config) => {
                let config = Arc::new(config);
                *self
                    .slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Slot::Ready {
                    stamps: current,
                    value: config.clone(),
                };
                Ok(config)
            }
            Err(error) => {
                *self
                    .slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Slot::Failed;
                Err(error)
            }
        }
    }

    fn load(&self) -> Result<rustls::ServerConfig, TlsError> {
        let chain = CertificateDer::pem_slice_iter(&read_file(&self.cert)?)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                TlsError::Invalid(format!("parsing {}: {error}", self.cert.display()))
            })?;
        if chain.is_empty() {
            return Err(TlsError::Invalid(format!(
                "{} holds no certificate",
                self.cert.display()
            )));
        }
        let key = PrivateKeyDer::from_pem_slice(&read_file(&self.key)?).map_err(|error| {
            TlsError::Invalid(format!("parsing {}: {error}", self.key.display()))
        })?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|error| TlsError::Invalid(error.to_string()))?;
        let builder = match &self.client_ca {
            None => builder.with_no_client_auth(),
            Some(path) => {
                let mut roots = rustls::RootCertStore::empty();
                for certificate in CertificateDer::pem_slice_iter(&read_file(path)?) {
                    let certificate = certificate.map_err(|error| {
                        TlsError::Invalid(format!("parsing {}: {error}", path.display()))
                    })?;
                    roots.add(certificate).map_err(|error| {
                        TlsError::Invalid(format!(
                            "{} holds an unusable certificate: {error}",
                            path.display()
                        ))
                    })?;
                }
                if roots.is_empty() {
                    return Err(TlsError::Invalid(format!(
                        "{} holds no certificate",
                        path.display()
                    )));
                }
                builder.with_client_cert_verifier(
                    rustls::server::WebPkiClientVerifier::builder_with_provider(
                        Arc::new(roots),
                        provider,
                    )
                    .build()
                    .map_err(|error| TlsError::Invalid(error.to_string()))?,
                )
            }
        };
        let mut config = builder
            .with_single_cert(chain, key)
            .map_err(|error| TlsError::Invalid(error.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        // A ticket would resume the previous certificate; rotation must
        // show on the next handshake.
        config.send_tls13_tickets = 0;
        Ok(config)
    }
}

/// Accepts TCP connections and completes their TLS handshakes, each on its
/// own task, so a slow client never blocks the next one.
pub struct TlsListener {
    incoming: tokio::sync::mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
    accepting: tokio::task::JoinHandle<()>,
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl TlsListener {
    /// TLS listener using `runtime`'s current server material.
    pub fn bind(listener: TcpListener, runtime: &Runtime) -> Result<Self, TlsError> {
        let tls = runtime
            .listen()
            .ok_or_else(|| TlsError::Invalid("TLS listener is not configured".into()))?;
        Self::new(listener, tls)
    }

    fn new(listener: TcpListener, tls: Arc<ReloadingServer>) -> Result<Self, TlsError> {
        let local = listener
            .local_addr()
            .map_err(|source| TlsError::Invalid(source.to_string()))?;
        let (sender, incoming) = tokio::sync::mpsc::channel(64);
        let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
        let accepting = tokio::spawn(async move {
            let mut backoff = ACCEPT_BACKOFF;
            loop {
                let Ok(permit) = handshakes.clone().acquire_owned().await else {
                    return;
                };
                let (stream, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        eprintln!(
                            "tls accept failed, retry in {} ms: {error}",
                            backoff.as_millis()
                        );
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(ACCEPT_BACKOFF_CAP);
                        continue;
                    }
                };
                backoff = ACCEPT_BACKOFF;
                let tls = Arc::clone(&tls);
                let sender = sender.clone();
                tokio::spawn(async move {
                    let handshake = async {
                        let acceptor = tls.acceptor()?;
                        acceptor
                            .accept(stream)
                            .await
                            .map_err(|error| TlsError::Invalid(error.to_string()))
                    };
                    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await;
                    drop(permit);
                    if let Ok(Ok(tls)) = handshake {
                        let _ = sender.send((tls, peer)).await;
                    }
                });
            }
        });
        Ok(Self {
            incoming,
            local,
            accepting,
        })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.incoming.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    struct Authority {
        pem: String,
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    }

    impl Authority {
        fn new(name: &str) -> Self {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            let key = rcgen::KeyPair::generate().unwrap();
            let pem = params.self_signed(&key).unwrap().pem();
            Self {
                pem,
                issuer: rcgen::Issuer::new(params, key),
            }
        }

        fn issue(&self, names: Vec<String>, client: bool) -> (String, String) {
            let mut params = rcgen::CertificateParams::new(names).unwrap();
            params.extended_key_usages.push(if client {
                rcgen::ExtendedKeyUsagePurpose::ClientAuth
            } else {
                rcgen::ExtendedKeyUsagePurpose::ServerAuth
            });
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &self.issuer).unwrap();
            (cert.pem(), key.serialize_pem())
        }
    }

    fn temp_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("sekisho-tls-{}-", std::process::id()))
            .tempdir()
            .unwrap()
    }

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn missing_files_fail_closed_at_open() {
        let dir = temp_dir();
        let error = ReloadingClient::open(
            dir.path().join("ca.pem"),
            dir.path().join("client.pem"),
            dir.path().join("client-key.pem"),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("reading"), "{error}");
    }

    #[test]
    fn garbage_pem_fails_closed_at_open() {
        let dir = temp_dir();
        let ca = write(dir.path(), "ca.pem", "not a certificate");
        let cert = write(dir.path(), "client.pem", "not a certificate");
        let key = write(dir.path(), "client-key.pem", "not a key");
        let error = ReloadingClient::open(ca, cert, key)
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("parsing") || error.contains("holds no certificate"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_rotated_file_is_used_and_an_unreadable_one_fails_closed() {
        let dir = temp_dir();
        let site = Authority::new("site");
        let other = Authority::new("other");
        let client_ca = Authority::new("clients");
        let (client_cert, client_key) = client_ca.issue(vec!["gateway".into()], true);
        let ca = write(dir.path(), "ca.pem", &site.pem);
        let cert = write(dir.path(), "client.pem", &client_cert);
        let key = write(dir.path(), "client-key.pem", &client_key);
        let tls = ReloadingClient::open(ca.clone(), cert, key).unwrap();

        async fn origin(ca: &Authority, client_ca: &Authority) -> String {
            let (server_cert, server_key) = ca.issue(vec![Ipv4Addr::LOCALHOST.to_string()], false);
            let key = PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap();
            let chain = CertificateDer::pem_slice_iter(server_cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for certificate in CertificateDer::pem_slice_iter(client_ca.pem.as_bytes()) {
                roots.add(certificate.unwrap()).unwrap();
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut config = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(
                    rustls::server::WebPkiClientVerifier::builder_with_provider(
                        Arc::new(roots),
                        provider,
                    )
                    .build()
                    .unwrap(),
                )
                .with_single_cert(chain, key)
                .unwrap();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!(
                "https://127.0.0.1:{}/",
                listener.local_addr().unwrap().port()
            );
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let mut buffer = [0_u8; 1024];
                        let _ = tls.read(&mut buffer).await;
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                            )
                            .await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            url
        }

        let url = origin(&site, &client_ca).await;
        let body = tls
            .client()
            .unwrap()
            .get(&url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");

        std::fs::write(&ca, &other.pem).unwrap();
        let file = std::fs::File::options().write(true).open(&ca).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(2))
            .unwrap();
        drop(file);
        let error = tls.client().unwrap().get(&url).send().await.unwrap_err();
        assert!(
            error.is_connect() || error.to_string().contains("certificate"),
            "{error}"
        );

        std::fs::write(&ca, "not a certificate").unwrap();
        let file = std::fs::File::options().write(true).open(&ca).unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(4))
            .unwrap();
        drop(file);
        let error = tls.client().unwrap_err().to_string();
        assert!(
            error.contains("parsing") || error.contains("holds no certificate"),
            "{error}"
        );
    }
}
