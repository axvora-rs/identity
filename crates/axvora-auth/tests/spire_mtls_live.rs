//! Live mutual TLS using SPIFFE X.509-SVIDs with explicit identity authorization.
//!
//! Requires a disposable SPIRE agent and `SPIFFE_ENDPOINT_SOCKET`.

#![cfg(feature = "spiffe-mtls")]

use std::error::Error;

use axvora_auth::{
    WorkloadIdentity,
    workload_mtls::{TlsAcceptor, TlsConnector, client_config, server_config},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
#[ignore = "requires a disposable SPIRE agent"]
async fn mtls_authorizes_the_explicit_spiffe_identity() -> Result<(), Box<dyn Error + Send + Sync>>
{
    let identity = WorkloadIdentity::connect().await?;
    let spiffe_id = identity.x509_svid()?.spiffe_id().to_string();
    let source = identity.x509_source().clone();

    let server = server_config(source.clone(), &[spiffe_id.as_str()], "axvora.test")?;
    let client = client_config(source, &[spiffe_id.as_str()], "axvora.test")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;

    let expected = spiffe_id.clone();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let (mut tls, peer) = TlsAcceptor::new(server).accept(tcp).await?;
        assert_eq!(
            peer.spiffe_id().map(ToString::to_string).as_deref(),
            Some(expected.as_str())
        );
        let mut request = [0u8; 4];
        tls.read_exact(&mut request).await?;
        assert_eq!(&request, b"ping");
        tls.write_all(b"pong").await?;
        tls.shutdown().await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let connector = TlsConnector::new(client);
    let server_name = rustls::pki_types::ServerName::try_from("axvora.test")?;
    let (mut tls, peer) = connector.connect_addr(address, server_name).await?;
    assert_eq!(
        peer.spiffe_id().map(ToString::to_string).as_deref(),
        Some(spiffe_id.as_str())
    );
    tls.write_all(b"ping").await?;
    let mut response = [0u8; 4];
    tls.read_exact(&mut response).await?;
    assert_eq!(&response, b"pong");
    tls.shutdown().await?;

    server.await??;
    identity.shutdown().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a disposable SPIRE agent"]
async fn mtls_rejects_an_unlisted_server_identity() -> Result<(), Box<dyn Error + Send + Sync>> {
    let identity = WorkloadIdentity::connect().await?;
    let source = identity.x509_source().clone();
    let client = client_config(
        source,
        &["spiffe://axvora.test/workload/not-this-process"],
        "axvora.test",
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server_id = identity.x509_svid()?.spiffe_id().to_string();
    let server_source = identity.x509_source().clone();
    let server = server_config(server_source, &[server_id.as_str()], "axvora.test")?;

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let _ = TlsAcceptor::new(server).accept(tcp).await;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let connector = TlsConnector::new(client);
    let server_name = rustls::pki_types::ServerName::try_from("axvora.test")?;
    assert!(connector.connect_addr(address, server_name).await.is_err());
    server.await??;
    identity.shutdown().await;
    Ok(())
}
