//! Plain-HTTP APIs behind the `http` feature: NIP-11 relay
//! information and NIP-05 lookup over a hyper-util/rustls client.
//!
//! Redirects are never followed — hyper does not follow them, and
//! NIP-05, NIP-11 and Blossom all forbid trusting them, so this stays
//! manual forever.
//!
//! No `hyper`/`rustls` types appear in the public API.

mod blossom;
mod nip05;
mod nip11;

pub use blossom::{Preflight, ServerUpload, UploadFailure};

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Bytes;

/// Maximum size of a JSON document response — NIP-05, NIP-11, Blossom
/// descriptors and lists. Matches the TS SDK.
pub const MAX_DOCUMENT_SIZE: usize = 1024 * 1024;

/// Default maximum blob response body size. Matches the TS SDK.
pub const MAX_BLOB_SIZE: usize = 16 * 1024 * 1024;

/// The result type for this module.
pub type Result<T, E = Error> = core::result::Result<T, E>;

erased_error!(
    TlsError,
    "A type-erased TLS configuration failure.",
    "Wraps any rustls error."
);
erased_error!(
    RequestError,
    "A type-erased HTTP transport failure.",
    "Wraps any connector or body error."
);

/// A plain-HTTP call failed.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Building the TLS configuration failed.
    #[error("tls failure")]
    Tls(#[source] TlsError),
    /// The URL does not parse.
    #[error("invalid url")]
    InvalidUrl,
    /// A NIP-05 domain is loopback, private, link-local, or locally
    /// resolved and `HttpOptions::allow_private_hosts` is false. The host
    /// is never echoed.
    #[error("refusing a private host")]
    PrivateHost,
    /// A Blossom descriptor URL does not parse, uses a disallowed scheme,
    /// or does not carry the blob hash in its path.
    #[error("invalid blossom descriptor url")]
    InvalidDescriptorUrl,
    /// The whole exchange exceeded `HttpOptions::timeout`.
    #[error("the request timed out")]
    Timeout,
    /// The request or the body read failed.
    #[error("request failure")]
    Request(#[source] RequestError),
    /// The server answered outside the expected status. `reason`
    /// carries the `X-Reason` response header when present.
    #[error("unexpected http status {status}")]
    Status {
        /// The numeric status.
        status: u16,
        /// The `X-Reason` header, when the server sent one.
        reason: Option<String>,
    },
    /// The body exceeded the call's size cap while reading.
    #[error("response body too large")]
    BodyTooLarge,
    /// The body is not valid UTF-8.
    #[error("response body is not utf-8")]
    InvalidBody,
    /// The `nostr.json` document failed the NIP-05 wire checks.
    #[error("invalid nip-05 document")]
    Nip05(#[source] nk_core::nips::nip05::Error),
    /// The relay information document failed the NIP-11 wire checks.
    #[error("invalid nip-11 document")]
    Nip11(#[source] nk_core::nips::nip11::Error),
    /// A Blossom document or descriptor failed the wire checks.
    #[error("invalid blossom response")]
    Blossom(#[source] nk_core::nips::blossom::Error),
    /// A fetched blob or descriptor does not match the requested hash.
    #[error("blob sha256 mismatch")]
    HashMismatch,
    /// A server list or a multi-server call was given no servers.
    #[error("no blossom servers")]
    NoServers,
    /// Every server in a multi-server call failed.
    #[error("every blossom server failed")]
    UploadsFailed {
        /// Per-server failures, in order.
        failures: Vec<UploadFailure>,
    },
}

/// [`HttpClient`] tuning. `#[non_exhaustive]` — construct via
/// `Default::default()` and mutate the fields:
///
/// ```
/// let mut opts = nk::http::HttpOptions::default();
/// opts.timeout = std::time::Duration::from_secs(5);
/// ```
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct HttpOptions {
    /// Deadline for the whole exchange — request plus body read.
    pub timeout: Duration,
    /// Default cap on blob response bodies, enforced while reading.
    pub max_blob_size: usize,
    /// Allow NIP-05 lookups on loopback, private, link-local, or
    /// local-resolution hosts (`localhost`, `*.localhost`, `*.local`).
    /// Default `false`: untrusted identifiers must not steer the client
    /// at local networks.
    pub allow_private_hosts: bool,
    /// The `User-Agent` request header.
    pub user_agent: String,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            max_blob_size: MAX_BLOB_SIZE,
            allow_private_hosts: false,
            user_agent: String::from(concat!("nk/", env!("CARGO_PKG_VERSION"))),
        }
    }
}

type InnerClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    http_body_util::Full<Bytes>,
>;

/// A completed exchange — status, the `X-Reason` header when the
/// server sent one, and the size-capped body.
pub(crate) struct Response {
    status: u16,
    reason: Option<String>,
    body: Bytes,
}

/// A plain-HTTP client for NIP-05/NIP-11 (and later Blossom). `Clone`
/// is cheap — clones share the connection pool. Never follows
/// redirects.
#[derive(Clone)]
pub struct HttpClient {
    client: InnerClient,
    options: Arc<HttpOptions>,
}

impl HttpClient {
    /// Builds the client: aws-lc-rs crypto provider, system-default TLS
    /// versions, `webpki-roots` — the same trust model as `wss://`.
    ///
    /// # Errors
    ///
    /// [`Error::Tls`] when the TLS configuration cannot be built.
    pub fn new(options: HttpOptions) -> Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(TlsError::new(e)))?
            .with_root_certificates(rustls::RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(config)
            .https_or_http()
            .enable_http1()
            .build();
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(connector);
        Ok(Self {
            client,
            options: Arc::new(options),
        })
    }

    /// One exchange: `Uri` parse, request, status read and a body read
    /// capped at `max_body_size`, all under `timeout`. Status
    /// interpretation is the caller's.
    async fn send(
        &self,
        method: hyper::Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Bytes>,
        max_body_size: usize,
    ) -> Result<Response> {
        let uri: hyper::Uri = url.parse().map_err(|_| Error::InvalidUrl)?;
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(uri)
            .header(hyper::header::USER_AGENT, self.options.user_agent.clone());
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder
            .body(http_body_util::Full::new(body.unwrap_or_default()))
            .map_err(|e| Error::Request(RequestError::new(e)))?;
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|e| Error::Request(RequestError::new(e)))?;
            let status = response.status().as_u16();
            let reason = response
                .headers()
                .get("x-reason")
                .and_then(|v| v.to_str().ok().map(str::to_owned));
            let limited = http_body_util::Limited::new(response.into_body(), max_body_size);
            let bytes = match limited.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(e) => return Err(body_error(e)),
            };
            Ok(Response {
                status,
                reason,
                body: bytes,
            })
        };
        tokio::time::timeout(self.options.timeout, exchange)
            .await
            .map_err(|_| Error::Timeout)?
    }
}

/// Maps a body-read failure: the size cap is [`Error::BodyTooLarge`],
/// everything else [`Error::Request`].
fn body_error(e: Box<dyn std::error::Error + Send + Sync>) -> Error {
    if e.downcast_ref::<http_body_util::LengthLimitError>()
        .is_some()
    {
        Error::BodyTooLarge
    } else {
        Error::Request(RequestError::new(std::io::Error::other(e)))
    }
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// UTF-8 decodes a body for the JSON codecs.
fn utf8(bytes: &Bytes) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidBody)
}
