//! Mutual TLS on the listener and on outbound clients (#87).

mod support;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sekisho::config::Config;
use sekisho::gateway::Federation;
use sekisho::server::{AppState, router};
use sekisho::tls::{Runtime, TlsListener};
use sekisho::verifier::Verifier;
use support::*;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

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

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    path
}

fn bump_mtime(path: &Path, secs: u64) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() + Duration::from_secs(secs))
        .unwrap();
}

fn server_config(cert: &str, key: &str, client_ca: Option<&str>) -> rustls::ServerConfig {
    let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(certificate.unwrap()).unwrap();
            }
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap(),
            )
        }
    };
    let mut config = builder.with_single_cert(chain, key).unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

fn http_client(server_ca: &str, identity: Option<&(String, String)>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(server_ca.as_bytes()).unwrap()])
        .pool_max_idle_per_host(0);
    if let Some((cert, key)) = identity {
        builder = builder
            .identity(reqwest::Identity::from_pem(format!("{cert}{key}").as_bytes()).unwrap());
    }
    builder.build().unwrap()
}

/// HTTPS origin on 127.0.0.1 that answers GET / with `ok`.
async fn origin(server: &Authority, client_ca: Option<&Authority>) -> String {
    let (cert, key) = server.issue(vec![Ipv4Addr::LOCALHOST.to_string()], false);
    let config = server_config(&cert, &key, client_ca.map(|ca| ca.pem.as_str()));
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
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

struct Gateway {
    address: String,
    listen_cert: PathBuf,
    listen_key: PathBuf,
    tls: Runtime,
    _fixture: Fixture,
}

async fn start_gateway(listen: &Authority, clients: &Authority, extra: &str) -> Gateway {
    let fixture = Fixture::new();
    fixture.write("token", "dev-secret");
    fixture.write("agents.toml", "");
    let (listen_cert, listen_key) = listen.issue(vec![Ipv4Addr::LOCALHOST.to_string()], false);
    let (client_cert, client_key) = clients.issue(vec!["gateway".into()], true);
    write(fixture.dir.path(), "ca.pem", &clients.pem);
    write(fixture.dir.path(), "client.pem", &client_cert);
    write(fixture.dir.path(), "client-key.pem", &client_key);
    let listen_cert = write(fixture.dir.path(), "listen.pem", &listen_cert);
    let listen_key = write(fixture.dir.path(), "listen-key.pem", &listen_key);
    write(fixture.dir.path(), "clients-ca.pem", &clients.pem);
    let path = fixture.write(
        "sekisho.toml",
        &format!(
            "listen = \"127.0.0.1:0\"\n[verifier]\nkind = \"static\"\ntoken_file = \"token\"\n{MCP_SECTION}\n\
             [tls]\nca_file = \"ca.pem\"\nclient_cert_file = \"client.pem\"\nclient_key_file = \"client-key.pem\"\n\
             listen_cert_file = \"listen.pem\"\nlisten_key_file = \"listen-key.pem\"\nlisten_client_ca_file = \"clients-ca.pem\"\n\
             {extra}"
        ),
    );
    let config = Config::load(&path).unwrap();
    let tls = Runtime::open(&config.tls).unwrap();
    let store = sekisho::state::open(&config).unwrap();
    let federation = Arc::new(
        Federation::new(
            config.upstreams.clone(),
            Arc::clone(&store),
            config.egress.clone(),
        )
        .http(tls.http()),
    );
    let stop = CancellationToken::new();
    tokio::spawn(
        federation
            .clone()
            .run(Duration::from_millis(100), stop.clone()),
    );
    let state = Arc::new(AppState {
        verifier: Verifier::from_config(&config.verifier).unwrap(),
        metrics: Default::default(),
    });
    let gateway = sekisho::gateway::Gateway::new(
        federation,
        Arc::clone(&store),
        sekisho::exchange::Exchanger::new(config.exchange.clone()).http(tls.http()),
        sekisho::audit::CallAudit::new(store).readers(Vec::new()),
        Default::default(),
    )
    .tls(tls.clone());
    let app = router(state, &config.mcp, gateway, stop);
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("127.0.0.1:{}", tcp.local_addr().unwrap().port());
    let listener = TlsListener::bind(tcp, &tls).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Gateway {
        address,
        listen_cert,
        listen_key,
        tls,
        _fixture: fixture,
    }
}

#[tokio::test]
async fn the_listener_refuses_a_caller_without_a_certificate_from_the_ca() {
    let (listen, clients, stranger) = (
        Authority::new("listen"),
        Authority::new("clients"),
        Authority::new("stranger"),
    );
    let gateway = start_gateway(&listen, &clients, "").await;
    let url = format!("https://{}/healthz", gateway.address);
    let trusted = clients.issue(vec!["caller".into()], true);

    let anonymous = http_client(&listen.pem, None);
    assert!(
        anonymous.get(&url).send().await.is_err(),
        "a caller without a certificate must not complete the handshake"
    );
    let untrusted = http_client(
        &listen.pem,
        Some(&stranger.issue(vec!["caller".into()], true)),
    );
    assert!(
        untrusted.get(&url).send().await.is_err(),
        "a certificate the client CA did not issue must not complete the handshake"
    );
    let body = http_client(&listen.pem, Some(&trusted))
        .get(&url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "ok\n");
}

#[tokio::test]
async fn outbound_reaches_an_upstream_and_token_endpoint_that_require_a_client_certificate() {
    let (listen, clients) = (Authority::new("listen"), Authority::new("clients"));
    let issuer = origin(&clients, Some(&clients)).await;
    let upstream = origin(&clients, Some(&clients)).await;
    let extra = format!(
        "[exchange]\ntoken_endpoint = \"{issuer}/token\"\nclient_id = \"sekisho\"\nclient_secret_file = \"token\"\n\
         [[upstreams]]\nname = \"tools\"\nurl = \"{upstream}/mcp\"\naudience = \"tools-engine\"\nnamespace = \"acme\"\n"
    );
    let gateway = start_gateway(&listen, &clients, &extra).await;
    let caller = clients.issue(vec!["caller".into()], true);
    let client = http_client(&listen.pem, Some(&caller));
    let body: serde_json::Value = client
        .get(format!("https://{}/readyz", gateway.address))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["tls"], "ok", "{body}");
    assert_eq!(body["exchange"], "ok", "{body}");
    assert_eq!(body["upstreams"], "ok", "{body}");
    assert_eq!(body["ready"], true, "{body}");
}

#[tokio::test]
async fn a_rotated_certificate_is_used_without_a_restart() {
    let (old, new, clients) = (
        Authority::new("old"),
        Authority::new("new"),
        Authority::new("clients"),
    );
    let gateway = start_gateway(&old, &clients, "").await;
    let caller = clients.issue(vec!["caller".into()], true);
    let url = format!("https://{}/healthz", gateway.address);
    let old_client = http_client(&old.pem, Some(&caller));
    assert_eq!(
        old_client
            .get(&url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "ok\n"
    );

    let (cert, key) = new.issue(vec![Ipv4Addr::LOCALHOST.to_string()], false);
    std::fs::write(&gateway.listen_cert, cert).unwrap();
    std::fs::write(&gateway.listen_key, key).unwrap();
    bump_mtime(&gateway.listen_cert, 2);
    bump_mtime(&gateway.listen_key, 2);

    let new_client = http_client(&new.pem, Some(&caller));
    let body = new_client
        .get(&url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "ok\n");
    assert!(
        http_client(&old.pem, Some(&caller))
            .get(&url)
            .send()
            .await
            .is_err(),
        "new connections must present the rotated certificate"
    );
    let _ = gateway.tls;
}

#[tokio::test]
async fn readyz_is_not_ready_when_an_upstream_handshake_fails() {
    let (listen, clients, other) = (
        Authority::new("listen"),
        Authority::new("clients"),
        Authority::new("other"),
    );
    let upstream = origin(&other, Some(&other)).await;
    let extra = format!(
        "[[upstreams]]\nname = \"tools\"\nurl = \"{upstream}/mcp\"\naudience = \"tools-engine\"\nnamespace = \"acme\"\n"
    );
    let gateway = start_gateway(&listen, &clients, &extra).await;
    let caller = clients.issue(vec!["caller".into()], true);
    let client = http_client(&listen.pem, Some(&caller));
    let mut last = serde_json::Value::Null;
    let settled = support::stack::eventually(Duration::from_secs(5), async || {
        let Ok(response) = client
            .get(format!("https://{}/readyz", gateway.address))
            .send()
            .await
        else {
            return false;
        };
        last = response.json().await.unwrap();
        last["upstreams"] == "unavailable"
    })
    .await;
    assert!(
        settled,
        "readyz never reported upstreams unavailable: {last}"
    );
    assert_eq!(last["ready"], false, "{last}");
    assert_eq!(last["tls"], "ok", "{last}");
}
