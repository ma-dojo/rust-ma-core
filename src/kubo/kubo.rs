//! Kubo RPC client for IPFS operations.
//!
//! HTTP helpers for the Kubo `/api/v0/` endpoints: data add/cat, DAG
//! put/get, IPNS name publish/resolve, key management, and pinning.

use std::collections::BTreeMap;

use crate::{Did, Document};
use anyhow::{anyhow, Result};
use reqwest::multipart;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::sleep;
use tracing::warn;
use web_time::Duration;

// ─── Timeouts ───────────────────────────────────────────────────────────────

/// Default per-request HTTP timeout for Kubo RPC calls.
///
/// There are no per-endpoint timeouts: a slow `pin/add` gets the same budget as
/// any other Kubo call, and a timeout configured by the caller always wins.
pub const DEFAULT_KUBO_TIMEOUT: Duration = Duration::from_mins(2);

/// Per-attempt bound for the readiness probe loop. Readiness polls a Kubo that
/// may still be starting, so each probe stays short and the attempt count
/// provides the overall budget.
const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(6);

// ─── Response types ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct AddResponse {
    #[serde(rename = "Hash")]
    hash: String,
}

#[derive(Debug, Deserialize)]
struct DagPutCid {
    #[serde(rename = "/")]
    slash: String,
}

#[derive(Debug, Deserialize)]
struct DagPutResponse {
    #[serde(default, rename = "Cid")]
    cid_upper: Option<DagPutCid>,
    #[serde(default)]
    cid: Option<DagPutCid>,
}

#[derive(Debug, Deserialize)]
struct NamePublishResponse {
    #[serde(default, rename = "Value")]
    value_upper: String,
    #[serde(default, rename = "value")]
    value_lower: String,
}

#[derive(Debug, Deserialize)]
struct NameResolveResponse {
    #[serde(default, rename = "Path")]
    path_upper: String,
    #[serde(default, rename = "path")]
    path_lower: String,
}

#[derive(Debug, Deserialize)]
struct VersionResponse {
    #[serde(default, rename = "Version")]
    version_upper: String,
    #[serde(default, rename = "version")]
    version_lower: String,
}

#[derive(Debug, Deserialize)]
struct KeyListEntry {
    #[serde(default, rename = "Name")]
    name: String,
    #[serde(default, rename = "name")]
    name_lower: String,
    #[serde(default, rename = "Id")]
    id: String,
    #[serde(default, rename = "id")]
    id_lower: String,
}

#[derive(Debug, Deserialize)]
struct KeyListResponse {
    #[serde(default, rename = "Keys")]
    keys: Vec<KeyListEntry>,
}

#[derive(Debug, Deserialize)]
struct KeyImportResponse {
    #[serde(default, rename = "Name")]
    name_upper: String,
    #[serde(default, rename = "name")]
    name_lower: String,
    #[serde(default, rename = "Id")]
    id_upper: String,
    #[serde(default, rename = "id")]
    id_lower: String,
}

#[derive(Clone, Debug)]
pub struct KuboKey {
    pub name: String,
    pub id: String,
}

#[derive(Debug, Deserialize)]
struct PinListResponse {
    #[serde(default, rename = "Keys")]
    keys: BTreeMap<String, PinListEntry>,
}

#[derive(Debug, Deserialize)]
struct PinListEntry {
    #[serde(default, rename = "Type")]
    pin_type: String,
    #[serde(default, rename = "Name")]
    name: String,
}

#[derive(Debug, Deserialize)]
struct RemotePinListEntry {
    #[serde(default, rename = "Cid")]
    cid_upper: String,
    #[serde(default, rename = "cid")]
    cid_lower: String,
    #[serde(default, rename = "Name")]
    name_upper: String,
    #[serde(default, rename = "name")]
    name_lower: String,
}

// ─── Publish options ────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct IpnsPublishOptions {
    pub allow_offline: bool,
    pub lifetime: String,
    pub ttl: Option<String>,
    pub resolve: bool,
    pub quieter: bool,
}

impl Default for IpnsPublishOptions {
    fn default() -> Self {
        Self {
            allow_offline: true,
            lifetime: "8760h".to_string(),
            ttl: None,
            resolve: false,
            quieter: true,
        }
    }
}

// ─── Client ─────────────────────────────────────────────────────────────────

/// A Kubo RPC endpoint plus the timeout applied to every request it makes.
///
/// The timeout belongs to the endpoint, not to a single route: every Kubo call
/// — including `pin/add`, `dag/put` and `key/list` — is bounded by the timeout
/// the caller configured for its IPFS backend.
#[derive(Clone, Debug)]
pub struct KuboClient {
    kubo_url: String,
    timeout: Duration,
}

impl KuboClient {
    /// Build a client for `kubo_url` using [`DEFAULT_KUBO_TIMEOUT`].
    #[must_use]
    pub fn new(kubo_url: impl Into<String>) -> Self {
        Self::with_timeout(kubo_url, DEFAULT_KUBO_TIMEOUT)
    }

    /// Build a client for `kubo_url` that bounds every request with `timeout`.
    #[must_use]
    pub fn with_timeout(kubo_url: impl Into<String>, timeout: Duration) -> Self {
        Self {
            kubo_url: kubo_url.into(),
            timeout,
        }
    }

    /// The Kubo RPC API URL this client talks to.
    #[must_use]
    pub fn kubo_url(&self) -> &str {
        &self.kubo_url
    }

    /// The per-request timeout applied to every Kubo call.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/api/v0/{path}", self.kubo_url.trim_end_matches('/'))
    }

    fn http(&self) -> Result<reqwest::Client> {
        Ok(reqwest::Client::builder().timeout(self.timeout).build()?)
    }

    fn http_with_timeout(timeout: Duration) -> Result<reqwest::Client> {
        Ok(reqwest::Client::builder().timeout(timeout).build()?)
    }

    // ─── Readiness ──────────────────────────────────────────────────────────

    pub async fn wait_for_api(&self, attempts: u32) -> Result<()> {
        if attempts == 0 {
            return Err(anyhow!("kubo readiness attempts must be >= 1"));
        }

        let url = self.endpoint("version");
        let client = Self::http_with_timeout(READINESS_PROBE_TIMEOUT)?;

        let mut fib_prev = Duration::from_millis(0);
        let mut fib_curr = Duration::from_millis(200);
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 1..=attempts {
            let result = async {
                let response = client.post(&url).send().await?.error_for_status()?;
                let body = response.text().await?;
                let parsed: VersionResponse = serde_json::from_str(&body)
                    .map_err(|e| anyhow!("failed parsing version response: {} body={}", e, body))?;
                let version = if !parsed.version_upper.is_empty() {
                    parsed.version_upper
                } else {
                    parsed.version_lower
                };
                if version.trim().is_empty() {
                    return Err(anyhow!("missing version field in response: {}", body));
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;

            match result {
                Ok(()) => return Ok(()),
                Err(err) => {
                    warn!("kubo readiness {}/{}: {}", attempt, attempts, err);
                    last_err = Some(err);
                    if attempt < attempts {
                        sleep(fib_curr).await;
                        let next_ms = fib_prev.as_millis().saturating_add(fib_curr.as_millis());
                        fib_prev = fib_curr;
                        fib_curr = Duration::from_millis(std::cmp::min(next_ms, 5_000) as u64);
                    }
                }
            }
        }
        Err(anyhow!(
            "kubo API not ready after {} attempts: {}",
            attempts,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    }

    // ─── Add / Cat ──────────────────────────────────────────────────────────

    pub async fn ipfs_add(&self, data: Vec<u8>) -> Result<String> {
        let url = self.endpoint("add");

        let part = multipart::Part::bytes(data).file_name("data");
        let form = multipart::Form::new().part("file", part);

        let body = self
            .http()?
            .post(url)
            .query(&[("pin", "true")])
            .multipart(form)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let parsed: AddResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing add response: {} body={}", e, body))?;
        Ok(parsed.hash)
    }

    pub async fn cat_bytes(&self, cid: &str) -> Result<Vec<u8>> {
        let url = self.endpoint("cat");

        let bytes = self
            .http()?
            .post(url)
            .query(&[("arg", cid)])
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        Ok(bytes.to_vec())
    }

    pub async fn cat_text(&self, cid: &str) -> Result<String> {
        let bytes = self.cat_bytes(cid).await?;
        String::from_utf8(bytes).map_err(|e| anyhow!("non-utf8 content from {}: {}", cid, e))
    }

    // ─── DAG ────────────────────────────────────────────────────────────────

    pub async fn dag_put<T: Serialize>(&self, value: &T) -> Result<String> {
        let url = self.endpoint("dag/put");
        let payload = serde_json::to_vec(value)?;

        let part = multipart::Part::bytes(payload)
            .file_name("node.json")
            .mime_str("application/json")?;
        let form = multipart::Form::new().part("file", part);

        let body = self
            .http()?
            .post(url)
            .query(&[
                ("store-codec", "dag-cbor"),
                ("input-codec", "dag-json"),
                ("pin", "true"),
            ])
            .multipart(form)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let parsed: DagPutResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing dag/put response: {} body={}", e, body))?;
        parsed
            .cid_upper
            .or(parsed.cid)
            .map(|c| c.slash)
            .ok_or_else(|| anyhow!("missing CID in dag/put response: {}", body))
    }

    pub async fn dag_put_cbor(&self, data: Vec<u8>, pin: bool) -> Result<String> {
        let url = self.endpoint("dag/put");
        let part = multipart::Part::bytes(data)
            .file_name("document.cbor")
            .mime_str("application/octet-stream")?;
        let form = multipart::Form::new().part("file", part);

        let body = self
            .http()?
            .post(url)
            .query(&[
                ("store-codec", "dag-cbor"),
                ("input-codec", "dag-cbor"),
                ("pin", if pin { "true" } else { "false" }),
            ])
            .multipart(form)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let parsed: DagPutResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing dag/put response: {} body={}", e, body))?;
        parsed
            .cid_upper
            .or(parsed.cid)
            .map(|c| c.slash)
            .ok_or_else(|| anyhow!("missing CID in dag/put response: {}", body))
    }

    pub async fn dag_get<T: DeserializeOwned>(&self, cid: &str) -> Result<T> {
        let url = self.endpoint("dag/get");

        // Request DAG-CBOR output — never Kubo's `dag-json` default. DID documents
        // carry IPLD links (e.g. `ma.runtime`). Decoding DAG-JSON through
        // `serde_json` turns a link `{"/":"<cid>"}` into a plain map, so
        // re-encoding changes the payload hash and document signature verification
        // fails. DAG-CBOR preserves links round-trip exactly.
        let bytes = self
            .http()?
            .post(url)
            .query(&[("arg", cid), ("output-codec", "dag-cbor")])
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        serde_ipld_dagcbor::from_slice::<T>(&bytes)
            .map_err(|e| anyhow!("failed parsing dag/get response for {}: {}", cid, e))
    }

    // ─── Name publish / resolve ─────────────────────────────────────────────

    pub async fn name_publish(&self, key_name: &str, cid: &str) -> Result<String> {
        let options = IpnsPublishOptions::default();
        self.name_publish_with_options(key_name, cid, &options)
            .await
    }

    pub async fn name_publish_with_options(
        &self,
        key_name: &str,
        cid: &str,
        options: &IpnsPublishOptions,
    ) -> Result<String> {
        let url = self.endpoint("name/publish");
        let arg = normalize_ipfs_arg(cid);

        let allow_offline = if options.allow_offline {
            "true"
        } else {
            "false"
        };
        let resolve = if options.resolve { "true" } else { "false" };
        let quieter = if options.quieter { "true" } else { "false" };

        let mut params: Vec<(&str, &str)> = vec![
            ("arg", arg.as_str()),
            ("key", key_name),
            ("allow-offline", allow_offline),
            ("lifetime", options.lifetime.as_str()),
            ("resolve", resolve),
            ("quieter", quieter),
        ];
        if let Some(ref ttl) = options.ttl {
            params.push(("ttl", ttl.as_str()));
        }

        let body = self
            .http()?
            .post(url)
            .query(&params)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let parsed: NamePublishResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing name/publish response: {} body={}", e, body))?;
        let value = if !parsed.value_upper.is_empty() {
            parsed.value_upper
        } else {
            parsed.value_lower
        };
        if value.is_empty() {
            return Err(anyhow!("missing value in name/publish response: {}", body));
        }
        Ok(value)
    }

    pub async fn name_publish_with_retry(
        &self,
        key_name: &str,
        ipns_id: &str,
        cid: &str,
        options: &IpnsPublishOptions,
        attempts: u32,
        initial_backoff: Duration,
    ) -> Result<String> {
        if attempts == 0 {
            return Err(anyhow!("name publish attempts must be >= 1"));
        }

        let mut fib_prev = Duration::from_millis(0);
        let mut fib_curr = initial_backoff;
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 1..=attempts {
            match self.name_publish_with_options(key_name, cid, options).await {
                Ok(value) => return Ok(value),
                Err(err) => {
                    if let Ok(value) = self.verify_name_target_after_error(ipns_id, cid).await {
                        warn!(
                            "name publish attempt {}/{} reported error for key '{}' but resolve confirms target; accepting: {}",
                            attempt, attempts, key_name, value
                        );
                        return Ok(value);
                    }
                    warn!(
                        "name publish attempt {}/{} failed for key '{}' cid '{}': {}",
                        attempt, attempts, key_name, cid, err
                    );
                    last_err = Some(err);
                    if attempt < attempts {
                        sleep(fib_curr).await;
                        let next_ms = fib_prev.as_millis().saturating_add(fib_curr.as_millis());
                        fib_prev = fib_curr;
                        fib_curr = Duration::from_millis(std::cmp::min(next_ms, 30_000) as u64);
                    }
                }
            }
        }

        Err(anyhow!(
            "name publish failed after {} attempt(s): {}",
            attempts,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    }

    async fn verify_name_target_after_error(&self, ipns_id: &str, cid: &str) -> Result<String> {
        let expected = normalize_ipfs_arg(cid);
        let resolved = self.name_resolve(&format!("/ipns/{ipns_id}"), true).await?;
        if resolved.trim() == expected {
            return Ok(resolved);
        }
        Err(anyhow!(
            "post-error resolve mismatch for IPNS id '{}': expected '{}' got '{}'",
            ipns_id,
            expected,
            resolved
        ))
    }

    pub async fn name_resolve(&self, path: &str, recursive: bool) -> Result<String> {
        let url = self.endpoint("name/resolve");

        let recursive_flag = if recursive { "true" } else { "false" };
        let body = self
            .http()?
            .post(url)
            .query(&[("arg", path), ("recursive", recursive_flag)])
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let parsed: NameResolveResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing name/resolve response: {} body={}", e, body))?;
        let resolved = if !parsed.path_upper.is_empty() {
            parsed.path_upper
        } else {
            parsed.path_lower
        };
        if resolved.is_empty() {
            return Err(anyhow!("missing path in name/resolve response: {}", body));
        }
        Ok(resolved)
    }

    // ─── DID document fetch ─────────────────────────────────────────────────

    pub async fn fetch_did_document(&self, did: &Did) -> Result<Document> {
        let ipns_path = format!("/ipns/{}", did.ipns);
        let mut fib_prev = Duration::from_millis(0);
        let mut fib_curr = Duration::from_millis(150);
        let mut last_err: Option<anyhow::Error> = None;
        let mut document: Option<Document> = None;

        for attempt in 1..=4 {
            // DID documents are stored as DAG-CBOR via dag/put.
            let dag_err = match self.dag_get::<Document>(&ipns_path).await {
                Ok(doc) => {
                    document = Some(doc);
                    break;
                }
                Err(e) => e,
            };

            // Fallback: resolve IPNS manually then dag_get the CID.
            match self.name_resolve(&ipns_path, true).await {
                Err(resolve_err) => {
                    last_err = Some(anyhow!(
                        "dag_get and name/resolve both failed for {}: dag={} resolve={}",
                        ipns_path,
                        dag_err,
                        resolve_err
                    ));
                    if !should_retry_name_resolve_error(&resolve_err) {
                        break;
                    }
                }
                Ok(resolved_path) => match self.dag_get::<Document>(&resolved_path).await {
                    Ok(doc) => {
                        document = Some(doc);
                        break;
                    }
                    Err(err) => {
                        last_err = Some(anyhow!(
                            "dag_get failed for {}: direct={} resolved={}",
                            ipns_path,
                            dag_err,
                            err
                        ));
                    }
                },
            }

            if attempt < 4 {
                sleep(fib_curr).await;
                let next_ms = fib_prev.as_millis().saturating_add(fib_curr.as_millis());
                fib_prev = fib_curr;
                fib_curr = Duration::from_millis(std::cmp::min(next_ms, 2_000) as u64);
            }
        }

        let document = document.ok_or_else(|| {
            anyhow!(
                "failed to fetch DID document for {} via {} after retries: {}",
                did.id(),
                ipns_path,
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".to_string())
            )
        })?;

        document.validate()?;
        document.verify()?;

        let doc_did = Did::try_from(document.id.as_str())
            .map_err(|e| anyhow!("DID document has invalid id '{}': {}", document.id, e))?;
        if doc_did.ipns != did.ipns {
            return Err(anyhow!(
                "DID document IPNS mismatch: expected {} but document id is {}",
                did.base_id(),
                document.id
            ));
        }

        Ok(document)
    }

    // ─── Pin ────────────────────────────────────────────────────────────────

    pub async fn pin_add_named(&self, cid: &str, name: &str) -> Result<()> {
        let url = self.endpoint("pin/add");
        let arg = normalize_ipfs_arg(cid);

        self.http()?
            .post(url)
            .query(&[("arg", arg.as_str()), ("recursive", "true"), ("name", name)])
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }

    pub async fn pin_rm(&self, cid: &str) -> Result<()> {
        let url = self.endpoint("pin/rm");
        let arg = normalize_ipfs_arg(cid);

        self.http()?
            .post(url)
            .query(&[("arg", arg.as_str()), ("recursive", "true")])
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }

    pub async fn list_named_recursive_pins(&self, name: &str) -> Result<Vec<String>> {
        let url = self.endpoint("pin/ls");
        let body = self
            .http()?
            .post(url)
            .query(&[("type", "recursive"), ("name", name), ("names", "true")])
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        let parsed: PinListResponse = serde_json::from_str(&body)
            .map_err(|error| anyhow!("failed parsing pin/ls response: {error} body={body}"))?;

        // Kubo's name filter is a partial match; keep exact matches only.
        Ok(parsed
            .keys
            .into_iter()
            .filter_map(|(cid, pin)| {
                (pin.pin_type == "recursive" && pin.name == name).then_some(cid)
            })
            .collect())
    }

    pub async fn remote_pin_add_named(&self, service: &str, cid: &str, name: &str) -> Result<()> {
        let url = self.endpoint("pin/remote/add");
        let arg = normalize_ipfs_arg(cid);

        let resp = self
            .http()?
            .post(url)
            .query(&[
                ("arg", arg.as_str()),
                ("service", service),
                ("name", name),
                ("background", "true"),
            ])
            .send()
            .await?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.as_u16() == 409
            || body.contains("DUPLICATE_OBJECT")
            || body.contains("already pinned")
            || body.contains("already exists")
        {
            return Ok(());
        }
        Err(anyhow!(
            "pin/remote/add {cid} to {service} as {name} failed: {body}"
        ))
    }

    pub async fn remote_pin_rm(&self, service: &str, cid: &str) -> Result<()> {
        self.remote_pin_rm_query(service, cid, &[("force", "true")])
            .await
    }

    pub async fn remote_pin_rm_named(&self, service: &str, cid: &str, name: &str) -> Result<()> {
        self.remote_pin_rm_query(service, cid, &[("name", name), ("force", "true")])
            .await
    }

    async fn remote_pin_rm_query(
        &self,
        service: &str,
        cid: &str,
        extra: &[(&str, &str)],
    ) -> Result<()> {
        let url = self.endpoint("pin/remote/rm");
        let arg = normalize_cid_arg(cid);

        let mut query: Vec<(&str, &str)> = vec![("service", service), ("cid", arg.as_str())];
        query.extend_from_slice(&REMOTE_PIN_STATUSES);
        query.extend_from_slice(extra);
        let resp = self.http()?.post(url).query(&query).send().await?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.as_u16() == 404 || body.contains("not found") || body.contains("not pinned") {
            return Ok(());
        }
        Err(anyhow!("pin/remote/rm {cid} from {service} failed: {body}"))
    }

    pub async fn list_named_remote_pins(&self, service: &str, name: &str) -> Result<Vec<String>> {
        let url = self.endpoint("pin/remote/ls");
        let mut query: Vec<(&str, &str)> = vec![("service", service), ("name", name)];
        query.extend_from_slice(&REMOTE_PIN_STATUSES);
        let body = self
            .http()?
            .post(url)
            .query(&query)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        // pin/remote/ls streams NDJSON: one JSON record per pin, per line.
        let mut cids = Vec::new();
        for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let pin: RemotePinListEntry = serde_json::from_str(line).map_err(|error| {
                anyhow!("failed parsing pin/remote/ls response line: {error} line={line}")
            })?;
            let pin_name = if pin.name_upper.is_empty() {
                pin.name_lower
            } else {
                pin.name_upper
            };
            let cid = if pin.cid_upper.is_empty() {
                pin.cid_lower
            } else {
                pin.cid_upper
            };
            if pin_name == name && !cid.is_empty() {
                cids.push(cid);
            }
        }
        Ok(cids)
    }

    // ─── Key management ─────────────────────────────────────────────────────

    pub async fn generate_key(&self, key_name: &str) -> Result<()> {
        let url = self.endpoint("key/gen");

        self.http()?
            .post(url)
            .query(&[("arg", key_name), ("type", "ed25519")])
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }

    pub async fn import_key(&self, key_name: &str, key_bytes: Vec<u8>) -> Result<KuboKey> {
        let url = self.endpoint("key/import");

        let part = multipart::Part::bytes(key_bytes)
            .file_name("ipns.key")
            .mime_str("application/octet-stream")?;
        let form = multipart::Form::new().part("file", part);

        let response = self
            .http()?
            .post(url)
            .query(&[
                ("arg", key_name),
                ("ipns-base", "base36"),
                ("allow-any-key-type", "true"),
            ])
            .multipart(form)
            .send()
            .await?
            .error_for_status()?;

        let body = response.text().await?;
        let parsed: KeyImportResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing key/import response: {} body={}", e, body))?;

        let name = if !parsed.name_upper.trim().is_empty() {
            parsed.name_upper.trim().to_string()
        } else {
            parsed.name_lower.trim().to_string()
        };
        let id = if !parsed.id_upper.trim().is_empty() {
            parsed.id_upper.trim().to_string()
        } else {
            parsed.id_lower.trim().to_string()
        };

        if name.is_empty() || id.is_empty() {
            return Err(anyhow!("missing name/id in key/import response: {}", body));
        }

        Ok(KuboKey { name, id })
    }

    pub async fn list_keys(&self) -> Result<Vec<KuboKey>> {
        let url = self.endpoint("key/list");

        let body = self
            .http()?
            .post(url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        let parsed: KeyListResponse = serde_json::from_str(&body)
            .map_err(|e| anyhow!("failed parsing key/list response: {} body={}", e, body))?;
        Ok(parsed
            .keys
            .into_iter()
            .filter_map(|k| {
                let name = if !k.name.trim().is_empty() {
                    k.name.trim().to_string()
                } else {
                    k.name_lower.trim().to_string()
                };
                let id = if !k.id.trim().is_empty() {
                    k.id.trim().to_string()
                } else {
                    k.id_lower.trim().to_string()
                };
                if name.is_empty() {
                    None
                } else {
                    Some(KuboKey { name, id })
                }
            })
            .collect())
    }

    pub async fn list_key_names(&self) -> Result<Vec<String>> {
        let keys = self.list_keys().await?;
        Ok(keys.into_iter().map(|k| k.name).collect())
    }

    /// Remove a named key from the Kubo keystore.
    pub async fn remove_key(&self, key_name: &str) -> Result<()> {
        let url = self.endpoint("key/rm");

        self.http()?
            .post(url)
            .query(&[("arg", key_name)])
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn normalize_ipfs_arg(cid_or_path: &str) -> String {
    format!("/ipfs/{}", normalize_cid_arg(cid_or_path))
}

fn normalize_cid_arg(cid_or_path: &str) -> String {
    let mut value = cid_or_path.trim().to_string();
    while let Some(rest) = value.strip_prefix("/ipfs/") {
        value = rest.to_string();
    }
    while let Some(rest) = value.strip_prefix('/') {
        value = rest.to_string();
    }
    value
}

fn should_retry_name_resolve_error(err: &anyhow::Error) -> bool {
    let text = err.to_string().to_ascii_lowercase();
    if text.contains("http status client error") {
        return false;
    }
    if text.contains("missing path in name/resolve response") {
        return false;
    }
    true
}

// Kubo defaults pin/remote/ls and pin/remote/rm to status=pinned; include the
// transient states so stale queued/failed requests are visible and removable.
const REMOTE_PIN_STATUSES: [(&str, &str); 4] = [
    ("status", "queued"),
    ("status", "pinning"),
    ("status", "pinned"),
    ("status", "failed"),
];

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    fn read_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let mut expected_length = None;

        loop {
            let count = stream.read(&mut buffer).expect("read request");
            assert_ne!(count, 0, "request ended before its body arrived");
            request.extend_from_slice(&buffer[..count]);

            if expected_length.is_none() {
                if let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    expected_length = Some(
                        headers
                            .lines()
                            .find_map(|line| {
                                line.split_once(':').and_then(|(name, value)| {
                                    name.eq_ignore_ascii_case("content-length").then(|| {
                                        value.trim().parse::<usize>().expect("content length")
                                    })
                                })
                            })
                            .unwrap_or(0),
                    );
                }
            }

            if let Some(length) = expected_length {
                let header_end = request
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                    .expect("headers parsed")
                    + 4;
                if request.len() >= header_end + length {
                    return request;
                }
            }
        }
    }

    #[tokio::test]
    async fn dag_put_cbor_preserves_bytes_without_anonymous_pin() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind Kubo mock");
        let address = listener.local_addr().expect("mock address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept Kubo request");
            let request = read_http_request(&mut stream);
            let body = r#"{"Cid":{"/":"bafy-local-pin"}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write Kubo response");
            request
        });

        let document = vec![0xd8, 0x2a, 0x43, 0x01, 0x02, 0x03];
        let cid = KuboClient::new(format!("http://{address}"))
            .dag_put_cbor(document.clone(), false)
            .await
            .expect("Kubo dag put");

        assert_eq!(cid, "bafy-local-pin");
        let request = server.join().expect("Kubo mock thread");
        let request_text = String::from_utf8_lossy(&request);
        assert!(request_text.starts_with(
            "POST /api/v0/dag/put?store-codec=dag-cbor&input-codec=dag-cbor&pin=false HTTP/1.1"
        ));
        assert!(request_text
            .to_ascii_lowercase()
            .contains("content-type: multipart/form-data;"));
        assert!(request.windows(document.len()).any(|part| part == document));
    }

    #[tokio::test]
    async fn dag_get_round_trips_ipld_links_for_document_verification() {
        use crate::doc::MaExtension;
        use ipld_core::ipld::Ipld;

        // A signed DID document whose `ma` extension carries a real IPLD link,
        // exactly like a runtime's `ma.runtime` root-CID link.
        let identity = crate::generate_identity_from_secret([71u8; 32]).expect("identity");
        let sign_did =
            crate::Did::new_url(&identity.subject_url.ipns, None::<String>).expect("sign did");
        let signing_key = crate::SigningKey::from_private_key_bytes(
            sign_did,
            hex::decode(&identity.signing_private_key_hex)
                .expect("key hex")
                .try_into()
                .expect("32-byte key"),
        )
        .expect("signing key");
        let runtime_cid =
            cid::Cid::try_from("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi")
                .expect("runtime cid");

        let mut document = identity.document.clone();
        document.set_ma_extension(
            MaExtension::new()
                .kind("runtime")
                .extra("runtime", Ipld::Link(runtime_cid)),
        );
        let assertion_id = document.assertion_method[0].clone();
        let vm = document
            .get_verification_method_by_id(&assertion_id)
            .expect("verification method")
            .clone();
        document.sign(&signing_key, &vm).expect("sign document");
        document.verify().expect("document verifies before publish");

        let encoded = document.encode().expect("encode dag-cbor");

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind Kubo mock");
        let address = listener.local_addr().expect("mock address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept Kubo request");
            let request = read_http_request(&mut stream);
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipld.dag-cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                encoded.len()
            )
            .into_bytes();
            response.extend_from_slice(&encoded);
            stream.write_all(&response).expect("write Kubo response");
            request
        });

        let decoded: Document = KuboClient::new(format!("http://{address}"))
            .dag_get("bafy-document")
            .await
            .expect("Kubo dag get");

        let request = server.join().expect("Kubo mock thread");
        let request_text = String::from_utf8_lossy(&request);
        assert!(
            request_text.starts_with(
                "POST /api/v0/dag/get?arg=bafy-document&output-codec=dag-cbor HTTP/1.1"
            ),
            "unexpected request: {request_text}"
        );

        assert_eq!(decoded.ma, document.ma);
        decoded
            .verify()
            .expect("signature must survive the dag-cbor round trip");
    }

    #[tokio::test]
    async fn remote_pin_add_uses_final_name_in_background() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind Kubo mock");
        let address = listener.local_addr().expect("mock address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept Kubo request");
            let request = read_http_request(&mut stream);
            let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream
                .write_all(response.as_bytes())
                .expect("write Kubo response");
            request
        });

        KuboClient::new(format!("http://{address}"))
            .remote_pin_add_named(
                "pinata",
                "bafy-current",
                "ma-runtime-joanna-root-2026-08-08",
            )
            .await
            .expect("Kubo remote pin add");

        let request = server.join().expect("Kubo mock thread");
        let request_text = String::from_utf8_lossy(&request);
        assert!(request_text.starts_with(
            "POST /api/v0/pin/remote/add?arg=%2Fipfs%2Fbafy-current&service=pinata&name=ma-runtime-joanna-root-2026-08-08&background=true HTTP/1.1"
        ));
        assert!(!request_text.contains("~new"));
    }

    #[tokio::test]
    async fn every_route_uses_the_configured_client_timeout() {
        // A hanging Kubo must fail at the configured timeout, not at a shorter
        // per-endpoint default.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind hanging Kubo");
        let address = listener.local_addr().expect("mock address");
        thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept() {
                held.push(stream);
            }
        });

        let client =
            KuboClient::with_timeout(format!("http://{address}"), Duration::from_millis(300));
        let started = std::time::Instant::now();
        client
            .pin_add_named("bafy-pin", "ma-runtime-test")
            .await
            .expect_err("hanging Kubo must time out");
        let elapsed = started.elapsed();

        assert!(
            elapsed >= Duration::from_millis(250),
            "pin/add gave up before the configured timeout: {elapsed:?}"
        );
        assert_eq!(client.timeout(), Duration::from_millis(300));
    }

    #[test]
    fn normalize_ipfs_arg_from_raw_cid() {
        assert_eq!(
            normalize_ipfs_arg("bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"),
            "/ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
        );
    }

    #[test]
    fn normalize_ipfs_arg_from_prefixed_path() {
        assert_eq!(
            normalize_ipfs_arg("/ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"),
            "/ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
        );
    }

    #[test]
    fn normalize_ipfs_arg_from_double_prefixed_path() {
        assert_eq!(
            normalize_ipfs_arg(
                "/ipfs//ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
            ),
            "/ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
        );
    }

    #[test]
    fn normalize_cid_arg_from_raw_cid() {
        assert_eq!(
            normalize_cid_arg("bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"),
            "bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
        );
    }

    #[test]
    fn normalize_cid_arg_from_prefixed_path() {
        assert_eq!(
            normalize_cid_arg("/ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"),
            "bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
        );
    }

    #[test]
    fn normalize_cid_arg_from_double_prefixed_path() {
        assert_eq!(
            normalize_cid_arg(
                "/ipfs//ipfs/bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
            ),
            "bafkreieg3hp4tr3iv7rj24uohuqlcocojxcakzgbvqh6ul2cpbftg3wb7q"
        );
    }

    #[test]
    fn does_not_retry_http_client_status_errors() {
        let err = anyhow!(
            "HTTP status client error (404 Not Found) for url (http://127.0.0.1:5001/api/v0/name/resolve)"
        );
        assert!(!should_retry_name_resolve_error(&err));
    }

    #[test]
    fn retries_http_server_status_errors() {
        let err = anyhow!(
            "HTTP status server error (500 Internal Server Error) for url (http://127.0.0.1:5001/api/v0/name/resolve)"
        );
        assert!(should_retry_name_resolve_error(&err));
    }

    #[test]
    fn retries_network_errors() {
        let err =
            anyhow!("error sending request for url (http://127.0.0.1:5001/api/v0/name/resolve)");
        assert!(should_retry_name_resolve_error(&err));
    }
}
