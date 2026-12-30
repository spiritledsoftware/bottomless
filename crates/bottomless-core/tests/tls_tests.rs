//! High-signal post-quantum TLS 1.3 regression tests against real local `rustls` servers.

use std::sync::Arc;

use ::aws_lc_rs::rand::SystemRandom;
use ::aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use bottomless_core::tls::{
    TlsError, TlsPolicy, build_fast_http_transporter, build_http_transporter,
    build_rustls_client_config, build_rustls_client_config_with_roots, crypto_provider,
    reqwest_client_builder, reqwest_client_builder_with_tls_config,
};
use rustls::crypto::aws_lc_rs::{self as rustls_aws_lc_rs, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, version};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

// ---------------------------------------------------------------------------
// Minimal ephemeral self-signed ECDSA P-256 X.509 v3 DER generator (test-only)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn build_signed_x509_cert(
    serial_byte: u8,
    issuer_cn: &[u8],
    subject_cn: &[u8],
    subject_pubkey: &[u8],
    is_ca: bool,
    signer: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> CertificateDer<'static> {
    // OIDs (DER value bytes)
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    let oid_ecdsa_sha256 = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    // id-ecPublicKey: 1.2.840.10045.2.1
    let oid_ec_pubkey = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    // prime256v1 (secp256r1): 1.2.840.10045.3.1.7
    let oid_p256 = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    // commonName: 2.5.4.3
    let oid_cn = der_oid(&[0x55, 0x04, 0x03]);
    // basicConstraints: 2.5.29.19
    let oid_basic_constraints = der_oid(&[0x55, 0x1d, 0x13]);
    // subjectAltName: 2.5.29.17
    let oid_san = der_oid(&[0x55, 0x1d, 0x11]);

    // Version v3: [0] EXPLICIT INTEGER 2
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[serial_byte]);
    let sig_alg = der_seq(&[&oid_ecdsa_sha256]);

    let issuer_atv = der_seq(&[&oid_cn, &der_tlv(0x0C, issuer_cn)]);
    let issuer = der_seq(&[&der_set(&[&issuer_atv])]);
    let subject_atv = der_seq(&[&oid_cn, &der_tlv(0x0C, subject_cn)]);
    let subject = der_seq(&[&der_set(&[&subject_atv])]);

    // Validity: 2020-01-01T00:00:00Z .. 2099-12-31T23:59:59Z
    let validity = der_seq(&[
        &der_tlv(0x17, b"200101000000Z"),   // UTCTime
        &der_tlv(0x18, b"20991231235959Z"), // GeneralizedTime
    ]);
    let spki_alg = der_seq(&[&oid_ec_pubkey, &oid_p256]);
    let spki_key = der_bit_string(subject_pubkey);
    let spki = der_seq(&[&spki_alg, &spki_key]);

    let ext_seq = if is_ca {
        let bc_val = der_seq(&[&der_tlv(0x01, &[0xFF])]);
        let ext_bc = der_seq(&[
            &oid_basic_constraints,
            &der_tlv(0x01, &[0xFF]),
            &der_tlv(0x04, &bc_val),
        ]);
        der_seq(&[&ext_bc])
    } else {
        let bc_val = der_seq(&[]); // cA defaults to FALSE
        let ext_bc = der_seq(&[
            &oid_basic_constraints,
            &der_tlv(0x01, &[0xFF]),
            &der_tlv(0x04, &bc_val),
        ]);
        let san_dns = der_tlv(0x82, b"localhost");
        let san_ip = der_tlv(0x87, &[127, 0, 0, 1]);
        let san_val = der_seq(&[&san_dns, &san_ip]);
        let ext_san = der_seq(&[&oid_san, &der_tlv(0x04, &san_val)]);
        der_seq(&[&ext_bc, &ext_san])
    };
    let extensions = der_tlv(0xA3, &ext_seq);

    let tbs = der_seq(&[
        &version,
        &serial,
        &sig_alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &extensions,
    ]);

    let sig = signer.sign(rng, &tbs).expect("sign TBSCertificate");
    CertificateDer::from(der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]))
}

fn generate_ephemeral_localhost_cert() -> (
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    Arc<RootCertStore>,
) {
    let rng = SystemRandom::new();
    let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate ephemeral CA key");
    let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref())
        .expect("parse CA PKCS#8");
    let ca_cert = build_signed_x509_cert(
        1,
        b"bottomless-test-ca",
        b"bottomless-test-ca",
        ca_key.public_key().as_ref(),
        true,
        &ca_key,
        &rng,
    );

    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate ephemeral leaf key");
    let leaf_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref())
        .expect("parse leaf PKCS#8");
    let leaf_cert = build_signed_x509_cert(
        2,
        b"bottomless-test-ca",
        b"localhost",
        leaf_key.public_key().as_ref(),
        false,
        &ca_key,
        &rng,
    );

    let key = PrivateKeyDer::try_from(leaf_pkcs8.as_ref().to_vec()).expect("build PrivateKeyDer");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add test CA root cert");
    (leaf_cert, key, Arc::new(roots))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HandshakeObservation {
    protocol: Option<ProtocolVersion>,
    kx_group: Option<NamedGroup>,
}

async fn spawn_one_shot_https_server(
    server_config: Arc<ServerConfig>,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<Result<HandshakeObservation, std::io::Error>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);

    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let obs = HandshakeObservation {
            protocol: tls.get_ref().1.protocol_version(),
            kx_group: tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
        };

        // Drain a minimal HTTP/1.1 request if the client sends one (for reqwest E2E checks).
        let mut buf = [0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_millis(500), tls.read(&mut buf)).await
            && n > 0
        {
            let body = "ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
        Ok(obs)
    });

    (addr, handle)
}

async fn raw_tls_connect(
    addr: std::net::SocketAddr,
    client_config: Arc<rustls::ClientConfig>,
) -> Result<HandshakeObservation, std::io::Error> {
    let connector = TlsConnector::from(client_config);
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(server_name, tcp).await?;
    let obs = HandshakeObservation {
        protocol: tls.get_ref().1.protocol_version(),
        kx_group: tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
    };
    let _ = tls.shutdown().await;
    Ok(obs)
}

// ---------------------------------------------------------------------------
// High-signal PQ TLS invariant & handshake tests
// ---------------------------------------------------------------------------

#[test]
fn default_offers_x25519mlkem768_first_and_platform_verifier_configs_build() {
    let prefer = crypto_provider(TlsPolicy::PreferPq);
    assert_eq!(
        prefer.kx_groups.first().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768),
        "default PreferPq provider must offer X25519MLKEM768 first"
    );

    let strict = crypto_provider(TlsPolicy::StrictPq);
    let strict_groups: Vec<NamedGroup> = strict.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        strict_groups,
        vec![NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768],
        "StrictPq must restrict kx_groups strictly to hybrid PQ groups"
    );

    // Production OS-verifier client configs build cleanly in both modes.
    for policy in [TlsPolicy::PreferPq, TlsPolicy::StrictPq] {
        build_rustls_client_config(policy).expect("build platform rustls ClientConfig");
    }
}

#[test]
fn hardened_http_transporters_build_with_pq_tls_and_keepalive_config() {
    for policy in [TlsPolicy::PreferPq, TlsPolicy::StrictPq] {
        // Control-plane/OAuth/upgrade clients get PQ TLS + keepalive + bounded read timeout;
        // bulk Pack/snapshot transporters keep keepalive only so slow uploads are not aborted.
        build_http_transporter(policy).expect("control-plane transporter must build");
        build_fast_http_transporter(policy).expect("bulk transporter must build");
        reqwest_client_builder(policy)
            .expect("control-plane reqwest builder must configure PQ TLS 1.3")
            .build()
            .expect("control-plane reqwest client must build");
    }
}

#[tokio::test]
async fn default_and_strict_negotiate_x25519mlkem768_over_real_tls13_and_reqwest() {
    let (cert, key, roots) = generate_ephemeral_localhost_cert();

    let mut server_cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls_aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);

    for policy in [TlsPolicy::PreferPq, TlsPolicy::StrictPq] {
        // 1. Raw TLS 1.3 handshake verifies negotiated protocol & X25519MLKEM768 on both sides.
        let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
        let client_cfg =
            Arc::new(build_rustls_client_config_with_roots(policy, Arc::clone(&roots)).unwrap());
        let client_obs = raw_tls_connect(addr, client_cfg)
            .await
            .expect("TLS 1.3 PQ handshake must succeed");
        let server_obs = server_handle
            .await
            .unwrap()
            .expect("server accept must succeed");

        assert_eq!(client_obs.protocol, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client_obs.kx_group, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(server_obs.protocol, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server_obs.kx_group, Some(NamedGroup::X25519MLKEM768));

        // 2. End-to-end through `reqwest` preconfigured TLS client over loopback HTTPS.
        let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
        let client_cfg = build_rustls_client_config_with_roots(policy, Arc::clone(&roots)).unwrap();
        let http = reqwest_client_builder_with_tls_config(client_cfg)
            .build()
            .unwrap();
        let resp = http
            .get(format!("https://127.0.0.1:{}/ping", addr.port()))
            .send()
            .await
            .expect("reqwest HTTPS GET over PQ TLS 1.3 must succeed");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");

        let server_obs = server_handle
            .await
            .unwrap()
            .expect("server must observe reqwest PQ TLS 1.3 handshake");
        assert_eq!(server_obs.protocol, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server_obs.kx_group, Some(NamedGroup::X25519MLKEM768));
    }
}

#[tokio::test]
async fn tls12_only_peer_is_rejected_in_both_default_and_strict_modes() {
    let (cert, key, roots) = generate_ephemeral_localhost_cert();

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls_aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );

    for policy in [TlsPolicy::PreferPq, TlsPolicy::StrictPq] {
        let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
        let client_cfg =
            Arc::new(build_rustls_client_config_with_roots(policy, Arc::clone(&roots)).unwrap());
        let client_res = raw_tls_connect(addr, client_cfg).await;
        assert!(
            client_res.is_err(),
            "{policy} must reject TLS 1.2-only server (got {client_res:?})"
        );
        let server_res = server_handle.await.unwrap();
        assert!(
            server_res.is_err(),
            "TLS 1.2 server handshake must fail when client enforces TLS 1.3 minimum"
        );

        // Also confirm `reqwest` client rejects TLS 1.2 downgrade end-to-end.
        let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
        let client_cfg = build_rustls_client_config_with_roots(policy, Arc::clone(&roots)).unwrap();
        let http = reqwest_client_builder_with_tls_config(client_cfg)
            .build()
            .unwrap();
        let req_res = http
            .get(format!("https://127.0.0.1:{}/ping", addr.port()))
            .send()
            .await;
        assert!(
            req_res.is_err(),
            "reqwest with {policy} must reject TLS 1.2-only server"
        );
        let _ = server_handle.await;
    }
}

#[tokio::test]
async fn classical_only_tls13_peer_falls_back_in_prefer_pq_and_fails_in_strict_pq() {
    let (cert, key, roots) = generate_ephemeral_localhost_cert();

    let mut classical_provider = rustls_aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(classical_provider))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);

    // 1. Default PreferPq allows classical TLS 1.3 fallback (e.g. self-hosted MinIO without ML-KEM).
    let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
    let prefer_cfg = Arc::new(
        build_rustls_client_config_with_roots(TlsPolicy::PreferPq, Arc::clone(&roots)).unwrap(),
    );
    let obs = raw_tls_connect(addr, prefer_cfg)
        .await
        .expect("PreferPq must allow classical TLS 1.3 fallback");
    let server_obs = server_handle.await.unwrap().unwrap();
    assert_eq!(obs.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server_obs.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_ne!(obs.kx_group, Some(NamedGroup::X25519MLKEM768));

    // 2. Opt-in StrictPq REJECTS the classical-only TLS 1.3 peer (raw TLS and reqwest).
    let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
    let strict_cfg = Arc::new(
        build_rustls_client_config_with_roots(TlsPolicy::StrictPq, Arc::clone(&roots)).unwrap(),
    );
    let strict_res = raw_tls_connect(addr, strict_cfg).await;
    assert!(
        strict_res.is_err(),
        "StrictPq must reject classical-only TLS 1.3 server (got {strict_res:?})"
    );
    let _ = server_handle.await;

    let (addr, server_handle) = spawn_one_shot_https_server(Arc::clone(&server_cfg)).await;
    let strict_cfg =
        build_rustls_client_config_with_roots(TlsPolicy::StrictPq, Arc::clone(&roots)).unwrap();
    let http = reqwest_client_builder_with_tls_config(strict_cfg)
        .build()
        .unwrap();
    let req_res = http
        .get(format!("https://127.0.0.1:{}/ping", addr.port()))
        .send()
        .await;
    assert!(
        req_res.is_err(),
        "reqwest with StrictPq must reject classical-only TLS 1.3 server"
    );
    let _ = server_handle.await;
}

#[tokio::test]
async fn strict_pq_negotiates_secp256r1mlkem768_hybrid_fallback() {
    let (cert, key, roots) = generate_ephemeral_localhost_cert();

    let mut p256_mlkem_provider = rustls_aws_lc_rs::default_provider();
    p256_mlkem_provider.kx_groups = vec![kx_group::SECP256R1MLKEM768];
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(p256_mlkem_provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );

    let (addr, server_handle) = spawn_one_shot_https_server(server_cfg).await;
    let strict_cfg =
        Arc::new(build_rustls_client_config_with_roots(TlsPolicy::StrictPq, roots).unwrap());
    let obs = raw_tls_connect(addr, strict_cfg)
        .await
        .expect("StrictPq must negotiate SECP256R1MLKEM768 via HRR");
    let server_obs = server_handle.await.unwrap().unwrap();
    assert_eq!(obs.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(obs.kx_group, Some(NamedGroup::secp256r1MLKEM768));
    assert_eq!(server_obs.kx_group, Some(NamedGroup::secp256r1MLKEM768));
}

#[test]
fn tls_policy_precedence_and_invalid_env_fails_loud() {
    // Explicit override beats env, volume, and app config (even if env has an invalid value).
    assert_eq!(
        TlsPolicy::resolve_with_env(
            Some(TlsPolicy::PreferPq),
            Some("strict-pq"),
            Some(TlsPolicy::StrictPq),
            Some(TlsPolicy::StrictPq),
        )
        .unwrap(),
        TlsPolicy::PreferPq
    );
    // Env beats volume and app config, and trims/folds case cleanly.
    assert_eq!(
        TlsPolicy::resolve_with_env(
            None,
            Some("  STRICT-PQ "),
            Some(TlsPolicy::PreferPq),
            Some(TlsPolicy::PreferPq),
        )
        .unwrap(),
        TlsPolicy::StrictPq
    );
    // Empty env falls through to volume > app > default.
    assert_eq!(
        TlsPolicy::resolve_with_env(
            None,
            Some("   "),
            Some(TlsPolicy::StrictPq),
            Some(TlsPolicy::PreferPq),
        )
        .unwrap(),
        TlsPolicy::StrictPq
    );
    assert_eq!(
        TlsPolicy::resolve_with_env(None, None, None, Some(TlsPolicy::StrictPq)).unwrap(),
        TlsPolicy::StrictPq
    );
    assert_eq!(
        TlsPolicy::resolve_with_env(None, None, None, None).unwrap(),
        TlsPolicy::PreferPq
    );
    // Malformed env value fails loud instead of silently downgrading to PreferPq.
    assert!(matches!(
        TlsPolicy::resolve_with_env(None, Some("strict_pq"), None, None),
        Err(TlsError::InvalidPolicy(_))
    ));
}
