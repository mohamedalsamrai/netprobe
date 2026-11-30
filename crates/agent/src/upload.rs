//! Sends stored records to the backend (`POST /api/agent/records`) in batches. A record is
//! marked as sent only once the backend has answered 201 and listed it; anything else
//! leaves it in the local database for the next try, so an outage or a power cut loses
//! nothing (section 3.2 of the plan).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netprobe_probes::http::{self, Method};
use netprobe_storage::Store;
use serde::Deserialize;

use crate::agent::Agent;
use crate::paths;

/// At most this many batches per run, so a large backlog never holds the test lock for long.
const MAX_BATCHES: usize = 20;
pub const META_LAST_OK: &str = "upload_last_ok_ms";
pub const META_LAST_ERROR: &str = "upload_last_error";

pub enum Outcome {
    Done { sent: usize, rejected: usize, waiting: u64 },
    Failed(String),
}

#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    accepted: Vec<String>,
    #[serde(default)]
    rejected: Vec<Rejected>,
}

#[derive(Deserialize)]
struct Rejected {
    id: Option<String>,
    reason: String,
}

/// Uploads what is waiting, batch by batch, each batch inside the test lock so the upload
/// never shares the link with a measurement.
pub async fn upload_pending(agent: &Agent, store: &Arc<Mutex<Store>>) -> Outcome {
    let c = &agent.cfg.upload;
    let token = match read_token(agent) {
        Ok(t) => t,
        Err(e) => return failed(store, e),
    };
    let auth = format!("Bearer {token}");
    let batch_size = c.batch_size.clamp(1, 10_000);
    let (mut sent, mut rejected) = (0, 0);

    for _ in 0..MAX_BATCHES {
        let batch = match store.lock().unwrap().unsent(batch_size) {
            Ok(b) => b,
            Err(e) => return failed(store, format!("cannot read the local database: {e:#}")),
        };
        if batch.is_empty() {
            break;
        }
        // the stored JSON is exactly what `netprobe history --json` prints, so it is sent as is
        let body = format!("[{}]", batch.iter().map(|(_, json)| json.as_str()).collect::<Vec<_>>().join(","));
        let headers = [("authorization", auth.as_str()), ("content-type", "application/json"), ("accept", "application/json")];
        let resp = {
            let _turn = crate::scheduler::take_turn(agent, "upload").await;
            http::send(Method::POST, &c.url, &headers, body.into_bytes(), &agent.tls, Duration::from_secs(c.timeout_secs.max(5))).await
        };
        let resp = match resp {
            Ok(r) => r,
            Err(e) => return failed(store, format!("{e:#}")),
        };
        let reply: Option<Reply> = serde_json::from_slice(&resp.body).ok();
        match (resp.status, reply) {
            (201, Some(reply)) => {
                let (accepted_n, rejected_n) = (reply.accepted.len(), reply.rejected.len());
                for r in reply.rejected.iter().take(3) {
                    tracing::warn!(id = r.id.as_deref().unwrap_or("-"), reason = %r.reason, "the backend rejected a record");
                }
                // rejected records can never be stored, so they are not sent again either
                let done: Vec<String> = reply.accepted.into_iter().chain(reply.rejected.iter().filter_map(|r| r.id.clone())).collect();
                if done.is_empty() {
                    return failed(store, "the backend acknowledged none of the records".into());
                }
                if let Err(e) = store.lock().unwrap().mark_sent(&done) {
                    return failed(store, format!("cannot update the local database: {e:#}"));
                }
                sent += accepted_n;
                rejected += rejected_n;
                if batch.len() < batch_size {
                    break;
                }
            }
            (401 | 403, _) => {
                return failed(store, format!("token refused (HTTP {}): issue a new one in the dashboard and run `{}netprobe set-token`", resp.status, crate::service::SUDO));
            }
            (409, _) => return failed(store, "the token belongs to another netprobe installation: issue a new one in the dashboard".into()),
            (status, _) => {
                let text = String::from_utf8_lossy(&resp.body);
                let message = serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| v["message"].as_str().map(str::to_string))
                    .unwrap_or_else(|| text.chars().take(120).collect());
                return failed(store, format!("HTTP {status}: {message}"));
            }
        }
    }

    let s = store.lock().unwrap();
    let _ = s.set_meta(META_LAST_OK, &crate::scheduler::now_ms().to_string());
    let _ = s.set_meta(META_LAST_ERROR, "");
    Outcome::Done { sent, rejected, waiting: s.unsent_count().unwrap_or(0) }
}

fn failed(store: &Arc<Mutex<Store>>, message: String) -> Outcome {
    let _ = store.lock().unwrap().set_meta(META_LAST_ERROR, &format!("{}|{message}", crate::scheduler::now_ms()));
    Outcome::Failed(message)
}

/// The token file named in the config, or `upload-token` in the data directory. It is read
/// at every run, so `netprobe set-token` takes effect without a restart.
pub fn token_path(agent: &Agent) -> Option<PathBuf> {
    let f = agent.cfg.upload.token_file.trim();
    if f.is_empty() { agent.data_dir.as_ref().map(|d| d.join(paths::TOKEN_FILE)) } else { Some(PathBuf::from(f)) }
}

fn read_token(agent: &Agent) -> Result<String, String> {
    let path = token_path(agent).ok_or("no data directory for the token file")?;
    let token = std::fs::read_to_string(&path).map_err(|e| format!("no upload token in {} ({e}): run `{}netprobe set-token`", path.display(), crate::service::SUDO))?;
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err(format!("{} is empty: run `{}netprobe set-token`", path.display(), crate::service::SUDO));
    }
    Ok(token)
}
