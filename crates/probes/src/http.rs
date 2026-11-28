//! A plain HTTPS request for the agent's own housekeeping (uploading records, reading a
//! server's clock), over the same rustls setup as the probes.

use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{CONNECTION, CONTENT_LENGTH, HOST, USER_AGENT};
use hyper::Request;
pub use hyper::Method;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;

use crate::net;

/// Responses are read up to this size (the backend's upload reply lists every accepted id).
const MAX_BODY: usize = 4 << 20;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// One request on a fresh connection; `headers` are added as given.
pub async fn send(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    tls: &Arc<ClientConfig>,
    timeout: Duration,
) -> anyhow::Result<Response> {
    tokio::time::timeout(timeout, send_inner(method, url, headers, body, tls))
        .await
        .map_err(|_| anyhow!("no answer within {} s", timeout.as_secs()))?
}

async fn send_inner(method: Method, url: &str, headers: &[(&str, &str)], body: Vec<u8>, tls: &Arc<ClientConfig>) -> anyhow::Result<Response> {
    let target = net::parse_url(url)?;
    let (addr, _) = net::resolve(&target.host, target.port).await?;
    let c = net::connect(addr, &target.host, target.https.then_some(tls)).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(c.stream)).await?;
    let driver = tokio::spawn(conn);

    let default_port = if target.https { 443 } else { 80 };
    let host = if target.port == default_port { target.host.clone() } else { format!("{}:{}", target.host, target.port) };
    let mut req = Request::builder()
        .method(method)
        .uri(target.path.as_str())
        .header(HOST, host)
        .header(USER_AGENT, net::USER_AGENT)
        .header(CONNECTION, "close")
        .header(CONTENT_LENGTH, body.len());
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = sender.send_request(req.body(Full::new(Bytes::from(body)))?).await?;
    let status = resp.status().as_u16();
    let mut out = Vec::new();
    let mut incoming = resp.into_body();
    while let Some(frame) = incoming.frame().await {
        if let Some(data) = frame?.data_ref() {
            out.extend_from_slice(data);
            if out.len() > MAX_BODY {
                break;
            }
        }
    }
    driver.abort();
    Ok(Response { status, body: out })
}
