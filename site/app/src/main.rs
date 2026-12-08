// isa-golf-app — the ISA golf leaderboard service.
//
// Serves the public site (concept, leaderboard, test ROM contract, prior
// art), golfer submissions (Google OIDC login, judge queue), and the
// authenticated reporting API (bearer tokens) for machine-side entries
// such as the bench / FPGA-side judge.
//
// Verilog never executes in this process: submissions are queued and run
// inside sandboxed k8s Jobs (namespace isa-golf) that mount the judge kit
// (ConfigMap) and the pinned oss-cad-suite toolchain (PVC).
//
// House pattern credit: the Google OIDC flow, HMAC cookie and constant-
// time compare are lifted from quizmaster (~/src/quizmaster/src/main.rs).

use axum::extract::multipart::Multipart;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{Html, IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::Router;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------- constants

const COOKIE_NAME: &str = "ig_sess";
const GOLDEN_CYCLES: u64 = 31095;
const GOLDEN_INSTRS: u64 = 9146;
const GOLDEN_MAILBOX: &str = "$29AE";
const GW_DEVICE: &str = "GW2AR-LV18QN88C8/I7"; // Tang Nano 20K reference fabric
const TOOLCHAIN_SHA: &str = "bc7a32cd11a494863282267031187fea70ea00b1e5beb8b5554d18d5edec99c3";
const TOOLCHAIN_REL: &str = "oss-cad-suite-linux-x64-20261208.tgz";

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_TOKENINFO_URL: &str = "https://oauth2.googleapis.com/tokeninfo";

// embedded assets (repo-relative to site/app/src/)
const CSS: &str = include_str!("style.css");
const ROM: &[u8] = include_bytes!("../../../testrom/sumsquares.rom");
const ASM: &str = include_str!("../../../testrom/sumsquares.asm");
const BUILD_PY: &str = include_str!("../../../testrom/build_testrom.py");
const LEADERBOARD_JSON: &str = include_str!("../../../leaderboard.json");
const EX_WRAP: &str = include_str!("../../judge/example/wrap_arlet.v");
const EX_CPU: &str = include_str!("../../judge/example/cpu.v");
const EX_ALU: &str = include_str!("../../judge/example/ALU.v");
const JUDGE_SH: &str = include_str!("../../judge/judge.sh");

// ---------------------------------------------------------------- models

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    id: String,
    name: String,
    handle: String,
    #[serde(default, skip_serializing)]
    email: String,
    url: Option<String>,
    date: String,
    isa: String,
    measured_by: String, // server | bench | third-party
    rom_pass: bool,
    cycles: Option<u64>,
    elements: Option<u64>,
    luts: Option<u64>,
    ffs: Option<u64>,
    bram: Option<u64>,
    muxes: Option<u64>,
    alu: Option<u64>,
    ram16: Option<u64>,
    at_product: Option<u64>,
    fmax: Option<String>,
    attestation: Option<serde_json::Value>,
    notes: Option<String>,
    sources: Vec<String>,
    conformance: String,
    example: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Golfer {
    email: String,
    handle: String,
    joined: String,
    submissions: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct ApiToken {
    id: String,
    label: String,
    token_sha256: String,
    created: String,
    revoked: bool,
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    entries: Vec<Entry>,
    golfers: Vec<Golfer>,
    tokens: Vec<ApiToken>,
    seq: u64,
}

#[derive(Clone, Deserialize)]
struct PriorArt {
    name: String,
    class: String,
    metric: String,
    source: String,
    note: String,
}

struct Oidc {
    client_id: String,
    client_secret: String,
    pending: Mutex<Option<(String, String)>>, // (state, pkce verifier)
}

struct AppState {
    base: String,
    data_dir: PathBuf,
    store: Mutex<Store>,
    queue: Mutex<VecDeque<String>>,
    hmac_key: Vec<u8>,
    oidc: Option<Oidc>,
    admin_emails: Vec<String>,
    golfers_closed: bool,
    golfer_allowlist: Vec<String>,
    k8s: Option<reqwest::Client>, // None => local judge mode
    k8s_ns: String,
    seed_pending: bool,
    counter: AtomicU64,
    rate: Mutex<HashMap<String, Vec<u64>>>, // key -> submission timestamps
    started: std::time::Instant,
}

// ---------------------------------------------------------------- helpers

fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn base64url(bytes: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(CHARS[((buffer >> bits) & 0x3f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(CHARS[((buffer << (6 - bits)) & 0x3f) as usize] as char);
    }
    out
}

fn token_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn new_id(app: &AppState) -> String {
    let n = app.counter.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    sha256_hex(format!("{nanos}:{pid}:{n}").as_bytes())[..10].to_string()
}

fn today() -> String {
    // UTC date, stable across the cluster
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    // civil-from-days (Howard Hinnant's algorithm)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

// ---------------------------------------------------------------- session

impl AppState {
    fn session_hmac(&self, email: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("hmac accepts any key length");
        mac.update(format!("golfer:{email}").as_bytes());
        let d = mac.finalize().into_bytes();
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn session_token(&self, email: &str) -> String {
        format!("{email}.{}", self.session_hmac(email))
    }

    fn session_email(&self, headers: &HeaderMap) -> Option<String> {
        let raw = headers.get("cookie")?.to_str().ok()?;
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some(rest) = pair.strip_prefix(&format!("{COOKIE_NAME}=")) {
                let (email, mac) = rest.rsplit_once('.')?;
                if token_eq(&self.session_hmac(email), mac) {
                    return Some(email.to_string());
                }
            }
        }
        None
    }

    fn is_admin(&self, email: &str) -> bool {
        self.admin_emails.iter().any(|e| e.eq_ignore_ascii_case(email))
    }

    fn golfer_allowed(&self, email: &str) -> bool {
        if !self.golfers_closed {
            return true;
        }
        self.golfer_allowlist.iter().any(|e| e.eq_ignore_ascii_case(email))
    }

    fn prior_art(&self) -> Vec<PriorArt> {
        serde_json::from_str::<serde_json::Value>(LEADERBOARD_JSON)
            .ok()
            .and_then(|v| v.get("unofficial_prior_art").cloned())
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default()
    }
}

fn external_host(headers: &HeaderMap) -> String {
    for h in ["x-original-host", "x-forwarded-host"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            let v = v.split(',').next().unwrap_or("").trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_string())
        .unwrap_or_else(|| "jjolly.dev".to_string())
}

// ---------------------------------------------------------------- store io

fn store_path(app: &AppState) -> PathBuf {
    app.data_dir.join("store.json")
}

fn store_save(app: &AppState, st: &Store) {
    let tmp = store_path(app).with_extension("json.tmp");
    if let Ok(json) = serde_json::to_string_pretty(st) {
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, store_path(app));
        }
    }
}

fn event(app: &AppState, kind: &str, detail: &str) {
    let line = serde_json::json!({
        "ts": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "kind": kind,
        "detail": detail,
    });
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(app.data_dir.join("events.jsonl"))
    {
        let _ = writeln!(f, "{line}");
    }
}

fn sub_dir(app: &AppState, id: &str) -> PathBuf {
    app.data_dir.join("submissions").join(id)
}

fn status_write(app: &AppState, id: &str, stage: &str, error: Option<&str>) {
    let dir = sub_dir(app, id);
    let _ = std::fs::create_dir_all(&dir);
    let s = serde_json::json!({
        "id": id,
        "stage": stage,
        "error": error,
        "ts": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
    });
    let _ = std::fs::write(dir.join("status.json"), s.to_string());
}

fn status_read(app: &AppState, id: &str) -> serde_json::Value {
    match std::fs::read_to_string(sub_dir(app, id).join("status.json")) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|_| serde_json::json!({"stage": "unknown"})),
        Err(_) => serde_json::json!({"stage": "unknown"}),
    }
}

fn rate_allow(app: &AppState, key: &str, limit: usize, window_secs: u64) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut map = app.rate.lock().unwrap();
    let v = map.entry(key.to_string()).or_default();
    v.retain(|t| now.saturating_sub(*t) < window_secs);
    if v.len() >= limit {
        return false;
    }
    v.push(now);
    true
}

fn queue_len(app: &AppState) -> usize {
    app.queue.lock().unwrap().len()
}

// ---------------------------------------------------------------- k8s

fn k8s_new() -> Option<reqwest::Client> {
    let host = std::env::var("KUBERNETES_SERVICE_HOST").ok()?;
    let _port = std::env::var("KUBERNETES_SERVICE_PORT_HTTPS").ok()?;
    let _ = host;
    let ca = std::fs::read("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt").ok()?;
    let cert = reqwest::Certificate::from_pem(&ca).ok()?;
    reqwest::Client::builder()
        .add_root_certificate(cert)
        .timeout(Duration::from_secs(20))
        .build()
        .ok()
}

async fn k8s_call(
    app: &AppState,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let client = app.k8s.as_ref().ok_or("k8s not configured")?;
    let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| "no host")?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT_HTTPS").unwrap_or_else(|_| "443".into());
    let token = std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token")
        .map_err(|e| format!("sa token: {e}"))?;
    let url = format!("https://{host}:{port}{path}");
    let mut req = client.request(method, &url).bearer_auth(token.trim());
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().await.map_err(|e| format!("k8s call: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| format!("k8s body: {e}"))?;
    let val: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        let msg = val["message"].as_str().unwrap_or(&text);
        return Err(format!("k8s {status}: {msg}"));
    }
    Ok(val)
}

fn job_spec(app: &AppState, id: &str) -> serde_json::Value {
    let ns = &app.k8s_ns;
    serde_json::json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": format!("judge-{id}"),
            "namespace": ns,
            "labels": { "app": "isa-golf", "role": "judge" }
        },
        "spec": {
            "activeDeadlineSeconds": 600,
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 3600,
            "template": {
                "metadata": { "labels": { "app": "isa-golf", "role": "judge" } },
                "spec": {
                    "nodeSelector": { "kubernetes.io/hostname": "megabox" },
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": false,
                    "securityContext": {
                        "runAsUser": 65532, "runAsGroup": 65532,
                        "seccompProfile": { "type": "RuntimeDefault" }
                    },
                    "containers": [{
                        "name": "judge",
                        "image": "ubuntu:24.04",
                        "command": ["/bin/bash", "/kit/judge.sh"],
                        "workingDir": "/work",
                        "env": [
                            { "name": "KIT", "value": "/kit" },
                            { "name": "TOOLCHAIN", "value": "/toolchain/oss-cad-suite" },
                            { "name": "GWDEVICE", "value": GW_DEVICE },
                            { "name": "WORK", "value": "/work" }
                        ],
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "capabilities": { "drop": ["ALL"] },
                            "readOnlyRootFilesystem": true
                        },
                        "resources": {
                            "requests": { "cpu": "500m", "memory": "512Mi" },
                            "limits": { "cpu": "2", "memory": "3Gi" }
                        },
                        "volumeMounts": [
                            { "name": "kit", "mountPath": "/kit", "readOnly": true },
                            { "name": "data", "mountPath": "/work", "subPath": format!("submissions/{id}") },
                            { "name": "data", "mountPath": "/toolchain", "readOnly": true, "subPath": "toolchain" },
                            { "name": "tmp", "mountPath": "/tmp" }
                        ]
                    }],
                    "volumes": [
                        { "name": "kit", "configMap": { "name": "isa-golf-judge-kit" } },
                        { "name": "data", "persistentVolumeClaim": { "claimName": "isa-golf-data" } },
                        { "name": "tmp", "emptyDir": { "medium": "Memory" } }
                    ]
                }
            }
        }
    })
}

// ---------------------------------------------------------------- judge runner

#[derive(Clone, Serialize, Deserialize)]
struct Meta {
    name: String,
    handle: String,
    email: String,
    url: Option<String>,
    notes: Option<String>,
    example: bool,
    measured_by: String,
}

async fn run_judge(app: &Arc<AppState>, id: &str) {
    let dir = sub_dir(app, id);
    let meta: Meta = std::fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Meta {
            name: format!("submission {id}"),
            handle: "unknown".into(),
            email: String::new(),
            url: None,
            notes: None,
            example: false,
            measured_by: "server".into(),
        });

    status_write(app, id, "creating", None);

    let judge_result: Result<(), String> = if app.k8s.is_some() {
        run_judge_k8s(app, id).await
    } else {
        run_judge_local(app, id).await
    };

    if let Err(e) = judge_result {
        status_write(app, id, "failed", Some(&e));
        event(app, "judge-failed", &format!("{id}: {e}"));
        return;
    }

    status_write(app, id, "parsing", None);

    // parse results.txt (KEY=VALUE lines)
    let kv: HashMap<String, String> = std::fs::read_to_string(dir.join("results.txt"))
        .map(|s| {
            s.lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect()
        })
        .unwrap_or_default();

    let error = kv.get("error").cloned();
    let rom_pass = kv.get("rom_pass").map(|v| v == "true").unwrap_or(false);
    let cycles = kv.get("cycles").and_then(|v| v.parse::<u64>().ok());
    let elements = kv.get("elements").and_then(|v| v.parse::<u64>().ok());
    let luts = kv.get("luts").and_then(|v| v.parse::<u64>().ok());
    let ffs = kv.get("ffs").and_then(|v| v.parse::<u64>().ok());
    let bram = kv.get("bram").and_then(|v| v.parse::<u64>().ok());
    let alu = kv.get("alu_cells").and_then(|v| v.parse::<u64>().ok());
    let ram16 = kv.get("ram16").and_then(|v| v.parse::<u64>().ok());
    let muxes = ["mux_lut5", "mux_lut6", "mux_lut7", "mux_lut8"]
        .iter()
        .filter_map(|k| kv.get(*k).and_then(|v| v.parse::<u64>().ok()))
        .sum::<u64>();
    let fmax = kv.get("fmax").cloned().filter(|v| !v.is_empty());
    let at_product = match (elements, cycles) {
        (Some(e), Some(c)) if rom_pass => Some(e * c),
        _ => None,
    };

    let mut entry = Entry {
        id: id.to_string(),
        name: meta.name,
        handle: meta.handle,
        email: meta.email.clone(),
        url: meta.url,
        date: today(),
        isa: "6502".into(),
        measured_by: meta.measured_by,
        rom_pass,
        cycles,
        elements,
        luts,
        ffs,
        bram,
        muxes: if muxes > 0 { Some(muxes) } else { None },
        alu,
        ram16,
        at_product,
        fmax,
        attestation: None,
        notes: meta.notes,
        sources: Vec::new(),
        conformance: "none".into(),
        example: meta.example,
    };

    if let Some(e) = error {
        status_write(app, id, "failed", Some(&e));
        entry.notes = Some(format!(
            "{}[judge] {e}",
            entry.notes.clone().map(|n| format!("{n}\n")).unwrap_or_default()
        ));
        entry.rom_pass = false;
        let _ = std::fs::write(dir.join("entry.json"), serde_json::to_string(&entry).unwrap_or_default());
        {
            let mut st = app.store.lock().unwrap();
            st.entries.retain(|x| x.id != id);
            st.entries.push(entry.clone());
            if !meta.email.is_empty() {
                if let Some(g) = st.golfers.iter_mut().find(|g| g.email == meta.email) {
                    g.submissions += 1;
                }
            }
            store_save(app, &st);
        }
        event(app, "judge-failed", &format!("{id}: {e}"));
        return;
    }

    if !rom_pass {
        status_write(app, id, "rejected", Some("ROM result mismatch — entry recorded but not ranked"));
        entry.notes = Some(format!(
            "{}[judge] mailbox mismatch — not ranked",
            entry.notes.clone().map(|n| format!("{n}\n")).unwrap_or_default()
        ));
    }

    let _ = std::fs::write(dir.join("entry.json"), serde_json::to_string(&entry).unwrap_or_default());

    {
        let mut st = app.store.lock().unwrap();
        st.entries.retain(|e| e.id != id);
        st.entries.push(entry.clone());
        if !meta.email.is_empty() {
            if let Some(g) = st.golfers.iter_mut().find(|g| g.email == meta.email) {
                g.submissions += 1;
            }
        }
        store_save(app, &st);
    }

    status_write(app, id, "published", None);
    event(
        app,
        "published",
        &format!(
            "{id} pass={} cycles={:?} elements={:?} at={:?}",
            rom_pass, entry.cycles, entry.elements, entry.at_product
        ),
    );
}

async fn run_judge_k8s(app: &Arc<AppState>, id: &str) -> Result<(), String> {
    let ns = &app.k8s_ns;
    let name = format!("judge-{id}");
    let path = format!("/apis/batch/v1/namespaces/{ns}/jobs");
    k8s_call(app, Method::POST, &path, Some(job_spec(app, id))).await?;

    status_write(app, id, "running", None);

    let deadline = Duration::from_secs(720);
    let start = std::time::Instant::now();
    while start.elapsed() < deadline {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let job = k8s_call(app, Method::GET, &format!("{path}/{name}"), None).await?;
        let status = &job["status"];
        if status["succeeded"].as_i64().unwrap_or(0) >= 1 {
            let _ = k8s_call(app, Method::DELETE, &format!("{path}/{name}"), None).await;
            return Ok(());
        }
        if status["failed"].as_i64().unwrap_or(0) >= 1 {
            let _ = k8s_call(app, Method::DELETE, &format!("{path}/{name}"), None).await;
            return Err("judge job failed (pod error, see cluster events)".into());
        }
    }
    let _ = k8s_call(app, Method::DELETE, &format!("{path}/{name}"), None).await;
    Err("judge job timed out".into())
}

async fn run_judge_local(app: &Arc<AppState>, id: &str) -> Result<(), String> {
    // development / rehearsal mode: run judge.sh directly on this host
    let kit = std::env::var("ISA_GOLF_LOCAL_KIT").unwrap_or_else(|_| "site/judge".into());
    let tc = std::env::var("ISA_GOLF_LOCAL_TOOLCHAIN").unwrap_or_else(|_| "oss-cad".into());
    let work = sub_dir(app, id);
    status_write(app, id, "running", None);
    let out = tokio::process::Command::new("bash")
        .arg(format!("{kit}/judge.sh"))
        .env("KIT", Path::new(&kit).canonicalize().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| kit.clone()))
        .env("TOOLCHAIN", Path::new(&tc).canonicalize().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| tc.clone()))
        .env("WORK", work.to_string_lossy().to_string())
        .env("GWDEVICE", GW_DEVICE)
        .current_dir(&work)
        .output()
        .await
        .map_err(|e| format!("spawn judge: {e}"))?;
    if !out.status.success() {
        return Err(format!("judge.sh exit {}", out.status.code().unwrap_or(-1)));
    }
    Ok(())
}

async fn worker(app: Arc<AppState>) {
    loop {
        let id = { app.queue.lock().unwrap().pop_front() };
        match id {
            Some(id) => {
                run_judge(&app, &id).await;
            }
            None => tokio::time::sleep(Duration::from_millis(700)).await,
        }
    }
}

// ---------------------------------------------------------------- layout / pages

fn page(app: &AppState, headers: &HeaderMap, title: &str, body: &str) -> Html<String> {
    let email = app.session_email(headers);
    let who = match email {
        Some(e) => {
            let handle = app
                .store
                .lock()
                .unwrap()
                .golfers
                .iter()
                .find(|g| g.email == e)
                .map(|g| g.handle.clone())
                .unwrap_or_else(|| e.split('@').next().unwrap_or("golfer").to_string());
            format!(
                "<a href=\"{}/me\">{}</a> · <a href=\"{}/logout\">sign out</a>",
                app.base,
                esc(&handle),
                app.base
            )
        }
        None => format!("<a href=\"{}/login\">sign in with Google</a>", app.base),
    };
    Html(format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>{}</title><link rel=\"stylesheet\" href=\"{}/style.css\"></head><body>\
<div class=\"wrap\"><header class=\"site\"><div class=\"title\">ISA GOLF <span class=\"blinking\">_</span></div>\
<nav><a href=\"{}/\">the sport</a><a href=\"{}/leaderboard\">leaderboard</a><a href=\"{}/testrom\">test ROM</a>\
<a href=\"{}/prior-art\">prior art</a><a href=\"{}/submit\">submit a core</a><span class=\"whoami\">{}</span></nav>\
</header>{}<footer class=\"site\">scores measured by the judge (yosys + nextpnr-himbaechel, oss-cad-suite 2026-12-08, \
sha256 {TOOLCHAIN_SHA}) unless marked <b>bench</b> or <b>reported</b> · \
<a href=\"https://github.com/jjolly/isa-golf\">jjolly/isa-golf</a> · last updated {}</footer></div></body></html>",
        esc(title),
        app.base,
        app.base,
        app.base,
        app.base,
        app.base,
        app.base,
        who,
        body,
        {
            let st = app.store.lock().unwrap();
            st.entries.iter().map(|e| e.date.as_str()).max().unwrap_or("—").to_string()
        }
    ))
}

fn fmt_opt(v: Option<u64>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "—".to_string(),
    }
}

async fn index(State(app): State<Arc<AppState>>, headers: HeaderMap) -> Html<String> {
    let st = app.store.lock().unwrap();
    let best = st
        .entries
        .iter()
        .filter(|e| e.rom_pass && e.measured_by != "third-party" && e.at_product.is_some())
        .min_by_key(|e| e.at_product.unwrap_or(u64::MAX))
        .cloned();
    let n_pass = st.entries.iter().filter(|e| e.rom_pass && e.measured_by != "third-party").count();
    let n_golfers = st.golfers.len();
    let top = match best {
        Some(e) => format!(
            "<div class=\"card\"><h3>current leader — ARCH GOLF (elements × cycles)</h3>\
<p><a href=\"{}/entry/{}\">{}</a> by <b>{}</b> — {} elements × {} cycles = <b class=\"medal\">{}</b> area-time product \
<span class=\"dim\">({} {})</span></p></div>",
            app.base,
            esc(&e.id),
            esc(&e.name),
            esc(&e.handle),
            fmt_opt(e.elements),
            fmt_opt(e.cycles),
            fmt_opt(e.at_product),
            esc(&e.date),
            esc(&e.fmax.clone().unwrap_or_default())
        ),
        None => "<div class=\"card dim\">no official entries yet — the judge is warming up.</div>".to_string(),
    };
    drop(st);

    let body = format!(
        "<h1>ISA golf</h1>\
<p>Code golf compresses <i>programs</i>. <b>ISA golf compresses machines.</b></p>\
<p>Build the smallest core that still runs the workload — then score it objectively, on one test ROM, on one pinned \
fabric. Three titles, one 4 KB ROM:</p>\
<div class=\"grid3\">\
<div class=\"card kpi\"><div class=\"n\">SMALLEST</div><div class=\"l\">fewest fabric elements, correct result</div></div>\
<div class=\"card kpi\"><div class=\"n\">FASTEST</div><div class=\"l\">fewest cycles to complete the ROM</div></div>\
<div class=\"card kpi\"><div class=\"n\">ARCH GOLF</div><div class=\"l\">elements × cycles — the headline</div></div>\
</div>\
{}\
<h2>Why it exists</h2>\
<p>The frontier is real but scattered: DawnOS runs a full SMP GUI OS on the one-instruction SUBLEQ machine; Magic-1 \
is ~200 TTL chips running Minix and serving its own website; SERV is a bit-serial RISC-V in ~150 ALMs; the J1 Forth \
CPU is ~100 lines of Verilog whose dictionary <i>is</i> the kernel. CoreScore already ranks core-packing across \
fabrics — but nobody ranks the smallest kernel-bearing machine, and nobody runs a combined area-time competition. \
That is this lane.</p>\
<h2>How scoring works</h2>\
<ul>\
<li>Every entry runs the <a href=\"{}/testrom\">same test ROM</a> (sum of squares, real multiplies, live stack) against \
the judge's own testbench — cycles are counted by the judge, not by you.</li>\
<li>Every entry synthesizes + places + routes on the pinned fabric <b>{}</b> with yosys + nextpnr-himbaechel \
(oss-cad-suite 2026-12-08, sha-pinned). Elements = LUT4 + MUX2_LUT5..8 + ALU + RAM16 (LUT-as-RAM). DFFs and BRAM \
are reported alongside, never folded in.</li>\
<li><b>ARCH GOLF</b> = elements × cycles. Lower is better. That is performance per element on a fixed workload.</li>\
<li>Fabric is part of the claim: a LUT4 is not a LUT6 is not an ALM — which is why the fabric is pinned, not \
normalized away.</li>\
</ul>\
<h2>State of play</h2>\
<p>{} official passing entries · {} registered golfers · reference golden run: {} cycles for {} instructions \
(3.4 cycles/instruction, {} mailbox).</p>\
<p class=\"small dim\">A fuller briefing — rules fine print, conformance gating, the prior-art landscape — lives in the \
<a href=\"https://github.com/jjolly/isa-golf\">repo's SPEC.md</a>.</p>",
        top,
        app.base,
        GW_DEVICE,
        n_pass,
        n_golfers,
        GOLDEN_CYCLES,
        GOLDEN_INSTRS,
        GOLDEN_MAILBOX,
    );
    page(&app, &headers, "ISA golf", &body)
}

async fn leaderboard(State(app): State<Arc<AppState>>, headers: HeaderMap) -> Html<String> {
    let st = app.store.lock().unwrap();
    let mut official: Vec<&Entry> = st
        .entries
        .iter()
        .filter(|e| e.measured_by != "third-party")
        .collect();
    official.sort_by_key(|e| e.at_product.unwrap_or(u64::MAX));

    let mut rows = String::new();
    for (rank, e) in official.iter().enumerate() {
        let medal = match (e.at_product.is_some(), rank) {
            (true, 0) => " <span class=\"medal\">🥇</span>",
            (true, 1) => " <span class=\"medal\">🥈</span>",
            (true, 2) => " <span class=\"medal\">🥉</span>",
            _ => "",
        };
        let badge = match e.measured_by.as_str() {
            "bench" => "<span class=\"badge bench\">bench</span>",
            _ => "<span class=\"badge server\">server</span>",
        };
        let ex = if e.example { " <span class=\"badge\">example</span>" } else { "" };
        let fmax_sort = e.fmax.as_ref().and_then(|f| f.parse::<f64>().ok()).unwrap_or(-1.0);
        rows.push_str(&format!(
            "<tr class=\"{cls}\">\
<td data-sort=\"{rank_sort}\">{rank}{medal}</td>\
<td data-sort=\"{at_sort}\"><a href=\"{base}/entry/{id}\">{name}</a><br>\
<span class=\"dim small\">by {handle} {badge}{ex}</span></td>\
<td class=\"num\" data-sort=\"{el_sort}\">{el}</td>\
<td class=\"num\" data-sort=\"{cy_sort}\">{cy}</td>\
<td class=\"num\" data-sort=\"{at_sort}\">{at}</td>\
<td class=\"num\" data-sort=\"{ff_sort}\">{ff}</td>\
<td class=\"num\" data-sort=\"{fmax_sort:.1}\">{fmax}</td>\
<td data-sort=\"{date}\">{date}</td></tr>",
            cls = if e.rom_pass { "pass" } else { "fail" },
            rank_sort = rank + 1,
            rank = rank + 1,
            medal = medal,
            at_sort = e.at_product.unwrap_or(u64::MAX),
            base = app.base,
            id = esc(&e.id),
            name = esc(&e.name),
            handle = esc(&e.handle),
            badge = badge,
            ex = ex,
            el_sort = e.elements.unwrap_or(u64::MAX),
            el = fmt_opt(e.elements),
            cy_sort = e.cycles.unwrap_or(u64::MAX),
            cy = fmt_opt(e.cycles),
            at = fmt_opt(e.at_product),
            ff_sort = e.ffs.unwrap_or(u64::MAX),
            ff = fmt_opt(e.ffs),
            fmax_sort = fmax_sort,
            fmax = e.fmax.clone().map(|f| esc(&f)).unwrap_or_else(|| "—".into()),
            date = esc(&e.date),
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"8\" class=\"dim\">no entries yet</td></tr>".into();
    }
    drop(st);

    let body = format!(
        "<h1>Leaderboard</h1>\
<p>Sorted by ARCH GOLF (elements × cycles, lower is better). Click a column to re-sort. \
Fabric: <b>{}</b> · judge: server-measured rows are official; <span class=\"badge bench\">bench</span> rows are \
hardware-measured by the FPGA-side judge.</p>\
<table id=\"lb\"><thead><tr>\
<th data-key=\"at\">ARCH GOLF ↓</th><th>entry</th><th class=\"num\" data-key=\"elements\">elements</th>\
<th class=\"num\" data-key=\"cycles\">cycles</th><th class=\"num\" data-key=\"at\">AT product</th>\
<th class=\"num\" data-key=\"ffs\">DFFs</th><th class=\"num\" data-key=\"fmax\">Fmax MHz</th><th data-key=\"date\">date</th>\
</tr></thead><tbody>{}</tbody></table>\
<p class=\"small dim\">elements = LUT4 + MUX2_LUT5..8 + ALU + RAM16 (LUT-as-RAM counted as elements). \
BRAM bits and DFFs are separate columns, never folded in. Entries that miss the mailbox are recorded but not ranked. \
Full per-entry breakdown and logs are on each entry page.</p>\
<script>
(function() {{
  var tb = document.querySelector('#lb tbody');
  var rows = Array.from(tb.rows);
  var last = 'at', asc = true;
  function key(row, k) {{
    if (k === 'date') return row.cells[7].textContent.trim();
    var t = row.cells[k === 'elements' ? 2 : k === 'cycles' ? 3 : k === 'at' ? 4 : k === 'ffs' ? 5 : 6];
    if (k === 'fmax') return parseFloat(t.textContent) || -1;
    return parseInt((t.getAttribute('data-sort') || '0'), 10);
  }}
  function sort(k) {{
    asc = (last === k) ? !asc : true; last = k;
    rows.sort(function(a, b) {{ var x = key(a,k), y = key(b,k); return (x < y ? -1 : x > y ? 1 : 0) * (asc ? 1 : -1); }});
    rows.forEach(function(r) {{ tb.appendChild(r); }});
  }}
  document.querySelectorAll('#lb th').forEach(function(th) {{
    th.addEventListener('click', function() {{ sort(th.getAttribute('data-key') || 'at'); }});
  }});
}})();
</script>",
        GW_DEVICE,
        rows
    );
    page(&app, &headers, "Leaderboard — ISA golf", &body)
}

async fn testrom_page(State(app): State<Arc<AppState>>, headers: HeaderMap) -> Html<String> {
    let body = format!(
        "<h1>The test ROM</h1>\
<p>One 4 KB ROM judges every entry: <code>sumsquares</code> computes <code>sum(i*i, i=1..100)</code> with real \
8×8→16 shift-and-add multiplies, a 16-bit running sum with carry chains, taken and not-taken branches, and a live \
JSR/RTS stack — the instruction mix a 6502 core actually spends its cycles on.</p>\
<h2>Golden reference (cycle-accurate simulator)</h2>\
<div class=\"card\"><pre>mailbox     : $D000=$29 $D001=$AE
cycles      : {} (cycle 0 = first clock edge after reset release)
instructions: {}  (3.4 avg cycles/instruction)
closed form : 100·101·201/6 mod 65536 = 10,670 = $29AE</pre></div>\
<h2>Memory map &amp; completion</h2>\
<ul>\
<li>ROM image at $F000–$FFFF, vectors at $FFFA (reset vector at $FFFC).</li>\
<li>RAM at $0000–$0FFF (zero page, stack, free pages), zeroed at reset.</li>\
<li>Result mailbox: write hi to $D000, write lo to $D001 — the write to $D001 ends the run and the cycle count.</li>\
<li>PASS if $D000/$D001 = $29/$AE.</li>\
</ul>\
<h2>The DUT port contract</h2>\
<p>Your submission wraps your core in a module with exactly this interface — everything inside it is synthesized and \
scored; the judge's memory model is outside and never counted:</p>\
<div class=\"card\"><pre>module isa_golf_dut (
    input  wire        clk,    // one posedge = one scored cycle
    input  wire        reset,  // active high, released before scoring
    output wire [15:0] addr,   // address bus, registered outputs
    output wire        we,     // 1 = write cycle (dout valid same cycle)
    output wire [7:0]  dout,   // write data
    input  wire [7:0]  din     // read data: valid the cycle AFTER addr
);                                 // (synchronous memory, BRAM-compatible)</pre></div>\
<p class=\"small dim\">Do not name your modules after Gowin primitives (<code>ALU</code> collides with the cells \
library — the bundled example renamed Arlet's ALU to <code>arlet_ALU</code>).</p>\
<h2>Example submission (Arlet Ottens' verilog-6502)</h2>\
<div class=\"card\"><pre>{}</pre></div>\
<p>Full example: <code>wrap_arlet.v</code> + <code>cpu.v</code> + <code>ALU.v</code> from \
<a href=\"https://github.com/Arlet/verilog-6502\">Arlet's repo</a> — the same three files the judge scored as the \
bundled example entry.</p>\
<h2>Downloads</h2>\
<ul class=\"plain\">\
<li><a href=\"{}/download/rom\">sumsquares.rom</a> — 4 KB image (loads at $F000)</li>\
<li><a href=\"{}/download/asm\">sumsquares.asm</a> — source</li>\
<li><a href=\"{}/download/build\">build_testrom.py</a> — assembler + cycle-accurate simulator + golden values</li>\
<li><a href=\"https://github.com/jjolly/isa-golf/tree/main/testrom\">testrom/ in the repo</a> — everything, always</li>\
</ul>\
<h2>What the judge runs (pinned)</h2>\
<ul>\
<li>Simulation: Icarus Verilog 14.0 on the judge's testbench; hard cycle limit 2,000,000.</li>\
<li>Synthesis + P&amp;R: yosys <code>synth_gowin</code>, nextpnr-himbaechel on <b>{}</b>, fixed pin constraints.</li>\
<li>Toolchain: oss-cad-suite 2026-12-08, sha256 <code>{}…</code> — versions never move under an entry.</li>\
<li>Untrusted-source hardening: file-I/O, sim-control and data-replay system tasks are rejected at intake; \
the judge runs sandboxed (no network, read-only root, uid 65532).</li>\
</ul>\
<h2>Reporting API (authenticated)</h2>\
<p>Machines (the bench / FPGA-side judge) report hardware-measured results via \
<code>POST {base}/api/report</code> with a bearer token. Read back everything at \
<code>GET {base}/api/report/entries</code>. Tokens are minted by the site admin. Human golfers submit through \
the <a href=\"{base}/submit\">web form</a> with Google sign-in.</p>",
        GOLDEN_CYCLES,
        GOLDEN_INSTRS,
        esc(EX_WRAP),
        app.base,
        app.base,
        app.base,
        GW_DEVICE,
        &TOOLCHAIN_SHA[..16],
        base = app.base,
    );
    page(&app, &headers, "Test ROM — ISA golf", &body)
}

async fn prior_art(State(app): State<Arc<AppState>>, headers: HeaderMap) -> Html<String> {
    let items = app.prior_art();
    let mut rows = String::new();
    for p in &items {
        let src = if p.source.starts_with("http") {
            format!("<a href=\"{}\">{}</a>", esc(&p.source), esc(&p.source))
        } else {
            esc(&p.source)
        };
        rows.push_str(&format!(
            "<tr><td><b>{}</b><br><span class=\"dim small\">{}</span></td><td>{}</td><td>{}</td></tr>",
            esc(&p.name),
            esc(&p.class),
            esc(&p.metric),
            src
        ));
    }
    let body = format!(
        "<h1>Prior art — the landscape</h1>\
<p>Reported, not measured by us. Numbers are as their authors published them; fabrics and methods differ, so they \
are never ranked against judge-measured entries.</p>\
<table><thead><tr><th>machine</th><th>claimed</th><th>source</th></tr></thead><tbody>{}</tbody></table>\
<p class=\"small dim\">The open lane: nobody has published a combined area-time competition for kernel-bearing \
machines. CoreScore ranks core-packing; this site ranks the machine.</p>",
        rows
    );
    page(&app, &headers, "Prior art — ISA golf", &body)
}

async fn submit_page(State(app): State<Arc<AppState>>, headers: HeaderMap) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return Redirect::to(&format!("{}/login", app.base)).into_response(),
    };
    let body = format!(
        "<h1>Submit a core</h1>\
<p class=\"dim\">signed in as {}</p>\
<div class=\"card\">\
<label for=\"name\">entry name</label><input type=\"text\" id=\"name\" maxlength=\"80\" placeholder=\"my-tiny-6502\">\
<label for=\"url\">source URL (optional)</label><input type=\"url\" id=\"url\" maxlength=\"200\" placeholder=\"https://github.com/…\">\
<label for=\"notes\">notes (optional)</label><textarea id=\"notes\" maxlength=\"500\"></textarea>\
<label for=\"files\">Verilog files (1–16 .v files, ≤ 1 MB total; top module <code>isa_golf_dut</code>)</label>\
<input type=\"file\" id=\"files\" multiple accept=\".v\">\
<p><button id=\"go\">run the judge</button></p>\
<div id=\"statusline\" class=\"dim\">idle — the judge queue runs two jobs at a time; a full run takes ~90 s.</div>\
</div>\
<p class=\"small dim\">By submitting you confirm the Verilog is yours to enter. File-I/O and sim-control system tasks \
are rejected at intake; the judge sandbox has no network. Rate limit: 10 entries/hour per golfer.</p>\
<script>
(function() {{
  var go = document.getElementById('go');
  var st = document.getElementById('statusline');
  go.addEventListener('click', async function() {{
    go.disabled = true;
    st.className = '';
    st.textContent = 'uploading…';
    var fd = new FormData();
    fd.append('name', document.getElementById('name').value);
    fd.append('url', document.getElementById('url').value);
    fd.append('notes', document.getElementById('notes').value);
    var files = document.getElementById('files').files;
    if (!files.length) {{ st.textContent = 'no files selected'; st.className='err'; go.disabled=false; return; }}
    for (var i = 0; i < files.length; i++) fd.append('files', files[i], files[i].name);
    try {{
      var r = await fetch('{base}/api/submit', {{ method: 'POST', body: fd }});
      var j = await r.json();
      if (!r.ok) {{ st.textContent = 'rejected: ' + (j.error || r.status); st.className = 'err'; go.disabled = false; return; }}
      st.textContent = 'queued as ' + j.id + '…';
      var id = j.id;
      var tick = setInterval(async function() {{
        var s = await (await fetch('{base}/api/status/' + id)).json();
        st.textContent = 'stage: ' + s.stage + (s.error ? ' — ' + s.error : '');
        if (s.stage === 'published' || s.stage === 'rejected' || s.stage === 'failed') {{
          clearInterval(tick);
          st.innerHTML += '<br><a href=\"{base}/entry/' + id + '\">view the entry →</a> · <a href=\"{base}/leaderboard\">leaderboard</a>';
          go.disabled = false;
        }}
      }}, 3000);
    }} catch (e) {{
      st.textContent = 'upload failed: ' + e; st.className = 'err'; go.disabled = false;
    }}
  }});
}})();
</script>",
        esc(&email),
        base = app.base
    );
    page(&app, &headers, "Submit — ISA golf", &body).into_response()
}

fn log_tail(dir: &Path, name: &str, max: usize) -> String {
    match std::fs::read_to_string(dir.join(name)) {
        Ok(s) => {
            if s.len() <= max {
                s
            } else {
                let cut = &s[s.len() - max..];
                match cut.find('\n') {
                    Some(i) => format!("…{} [tail]", &cut[i + 1..]),
                    None => format!("…{cut} [tail]"),
                }
            }
        }
        Err(_) => String::new(),
    }
}

async fn entry_page(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    let entry = {
        let st = app.store.lock().unwrap();
        st.entries.iter().find(|e| e.id == id).cloned()
    };
    let Some(e) = entry else {
        return (StatusCode::NOT_FOUND, Html("<p>no such entry</p>")).into_response();
    };
    let dir = sub_dir(&app, &id);
    let breakdown = if e.measured_by == "bench" {
        format!(
            "<p>Hardware-measured by the bench judge. cycles: {} · elements: {} · fmax: {}</p>",
            fmt_opt(e.cycles),
            fmt_opt(e.elements),
            e.fmax.clone().map(|f| esc(&f)).unwrap_or_else(|| "—".into())
        )
    } else {
        format!(
            "<div class=\"grid3\">\
<div class=\"card kpi\"><div class=\"n\">{}</div><div class=\"l\">LUT4</div></div>\
<div class=\"card kpi\"><div class=\"n\">{}</div><div class=\"l\">MUX2_LUT5..8</div></div>\
<div class=\"card kpi\"><div class=\"n\">{}</div><div class=\"l\">ALU cells</div></div>\
<div class=\"card kpi\"><div class=\"n\">{}</div><div class=\"l\">RAM16 (LUT-as-RAM)</div></div>\
<div class=\"card kpi\"><div class=\"n\">{}</div><div class=\"l\">DFFs</div></div>\
<div class=\"card kpi\"><div class=\"n\">{}</div><div class=\"l\">BSRAM blocks</div></div>\
</div>",
            fmt_opt(e.luts),
            fmt_opt(e.muxes),
            fmt_opt(e.alu),
            fmt_opt(e.ram16),
            fmt_opt(e.ffs),
            fmt_opt(e.bram),
        )
    };
    let badge = match e.measured_by.as_str() {
        "bench" => "<span class=\"badge bench\">bench-measured</span>",
        "third-party" => "<span class=\"badge reported\">reported</span>",
        _ => "<span class=\"badge server\">server-measured</span>",
    };
    let att = match &e.attestation {
        Some(a) => format!("<h2>Attestation</h2><pre>{}</pre>", esc(&serde_json::to_string_pretty(a).unwrap_or_default())),
        None => String::new(),
    };
    let logs = if e.measured_by == "bench" {
        String::new()
    } else {
        format!(
            "<h2>Judge logs</h2>\
<p class=\"small dim\">compile.log</p><pre>{}</pre>\
<p class=\"small dim\">sim.log</p><pre>{}</pre>\
<p class=\"small dim\">synth.log (tail)</p><pre>{}</pre>\
<p class=\"small dim\">pnr.log (tail)</p><pre>{}</pre>",
            esc(&log_tail(&dir, "compile.log", 8000)),
            esc(&log_tail(&dir, "sim.log", 4000)),
            esc(&log_tail(&dir, "synth.log", 12000)),
            esc(&log_tail(&dir, "pnr.log", 12000)),
        )
    };
    let notes = match &e.notes {
        Some(n) if !n.trim().is_empty() => format!("<h2>Notes</h2><p>{}</p>", esc(n).replace('\n', "<br>")),
        _ => String::new(),
    };
    let src = if e.sources.is_empty() {
        String::new()
    } else {
        format!(
            "<h2>Sources</h2><ul>{}</ul>",
            e.sources.iter().map(|s| format!("<li><a href=\"{}\">{}</a></li>", esc(s), esc(s))).collect::<String>()
        )
    };
    let url = match &e.url {
        Some(u) => format!(" · <a href=\"{}\">source repo</a>", esc(u)),
        None => String::new(),
    };
    let pass = if e.rom_pass {
        "<span class=\"ok\">ROM PASS</span>"
    } else {
        "<span class=\"err\">ROM MISMATCH — recorded, not ranked</span>"
    };
    let at = match e.at_product {
        Some(v) => format!("<b class=\"medal\">{v}</b> elements × cycles"),
        None => "—".into(),
    };
    let conformance = if e.conformance == "none" {
        "conformance: none yet".to_string()
    } else {
        format!("conformance: {}", esc(&e.conformance))
    };
    let body = format!(
        "<h1>{name}</h1>\
<p>by <b>{handle}</b> · {date} · {badge} · {conformance}{url}</p>\
<p><b>ARCH GOLF:</b> {at} · cycles {cycles} · elements {elements} · Fmax {fmax} {pass}</p>\
{breakdown}{notes}{sources}{attestation}{logs}",
        name = esc(&e.name),
        handle = esc(&e.handle),
        date = esc(&e.date),
        badge = badge,
        conformance = conformance,
        url = url,
        at = at,
        cycles = fmt_opt(e.cycles),
        elements = fmt_opt(e.elements),
        fmax = e.fmax.clone().map(|f| esc(&f)).unwrap_or_else(|| "—".into()),
        pass = pass,
        breakdown = breakdown,
        notes = notes,
        sources = src,
        attestation = att,
        logs = logs,
    );
    page(&app, &headers, &format!("{} — ISA golf", e.name), &body).into_response()
}

async fn me_page(State(app): State<Arc<AppState>>, headers: HeaderMap) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return Redirect::to(&format!("{}/login", app.base)).into_response(),
    };
    let (golfer, entries) = {
        let st = app.store.lock().unwrap();
        let g = st.golfers.iter().find(|g| g.email == email).cloned();
        let e = st.entries.iter().filter(|e| e.email == email).cloned().collect::<Vec<_>>();
        (g, e)
    };
    let g = match golfer {
        Some(g) => g,
        None => Golfer {
            email: email.clone(),
            handle: email.split('@').next().unwrap_or("golfer").to_string(),
            joined: today(),
            submissions: 0,
        },
    };
    let mut rows = String::new();
    for e in &entries {
        rows.push_str(&format!(
            "<li><a href=\"{}/entry/{}\">{}</a> — {} · {} · {}</li>",
            app.base,
            esc(&e.id),
            esc(&e.name),
            if e.rom_pass { "<span class=\"ok\">pass</span>" } else { "<span class=\"err\">fail</span>" },
            fmt_opt(e.cycles),
            fmt_opt(e.at_product),
        ));
    }
    if rows.is_empty() {
        rows = "<li class=\"dim\">no submissions yet</li>".into();
    }
    let body = format!(
        "<h1>Your locker</h1>\
<p>handle: <b>{}</b> · joined {} · {} submissions · {}</p>\
<div class=\"card\">\
<label for=\"handle\">change handle</label>\
<input type=\"text\" id=\"handle\" maxlength=\"24\" value=\"{}\">\
<p><button id=\"seth\">save handle</button> <span id=\"hres\" class=\"dim\"></span></p>\
</div>\
<h2>Your entries</h2><ul class=\"plain\">{}</ul>\
<script>
(function() {{
  document.getElementById('seth').addEventListener('click', async function() {{
    var h = document.getElementById('handle').value;
    var r = await fetch('{base}/api/me/handle', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{handle: h}}) }});
    var j = await r.json();
    document.getElementById('hres').textContent = r.ok ? 'saved' : (j.error || 'failed');
    document.getElementById('hres').className = r.ok ? 'ok' : 'err';
  }});
}})();
</script>",
        esc(&g.handle),
        esc(&g.joined),
        g.submissions,
        esc(&email),
        esc(&g.handle),
        rows,
        base = app.base
    );
    page(&app, &headers, "Your locker — ISA golf", &body).into_response()
}

async fn admin_page(State(app): State<Arc<AppState>>, headers: HeaderMap) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return Redirect::to(&format!("{}/login", app.base)).into_response(),
    };
    if !app.is_admin(&email) {
        return (StatusCode::FORBIDDEN, Html("<p>admins only</p>")).into_response();
    }
    let tokens = { app.store.lock().unwrap().tokens.clone() };
    let mut rows = String::new();
    for t in &tokens {
        rows.push_str(&format!(
            "<li>{} · <span class=\"dim\">{}</span> · {}{} \
<button onclick=\"revoke('{}')\">revoke</button></li>",
            esc(&t.label),
            esc(&t.created),
            if t.revoked { "<span class=\"err\">revoked</span>" } else { "<span class=\"ok\">active</span>" },
            format!("<code>…{}</code>", &t.id[..4.min(t.id.len())]),
            esc(&t.id),
        ));
    }
    let body = format!(
        "<h1>Admin</h1>\
<h2>Reporting API tokens</h2>\
<p class=\"small dim\">Mint a bearer token for a machine (the bench / FPGA-side judge). The token is shown ONCE at \
mint time — it is stored only as a SHA-256 hash.</p>\
<div class=\"card\">\
<label for=\"label\">token label</label><input type=\"text\" id=\"label\" maxlength=\"40\" placeholder=\"bench-machine\">\
<p><button id=\"mint\">mint token</button></p>\
<pre id=\"minted\" class=\"small\"></pre>\
</div><ul class=\"plain\">{}</ul>\
<script>
function revoke(id) {{
  fetch('{base}/admin/tokens/revoke', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{id: id}}) }})
    .then(function() {{ location.reload(); }});
}}
(function() {{
  document.getElementById('mint').addEventListener('click', async function() {{
    var r = await fetch('{base}/admin/tokens', {{ method: 'POST', headers: {{'content-type':'application/json'}}, body: JSON.stringify({{label: document.getElementById('label').value}}) }});
    var j = await r.json();
    document.getElementById('minted').textContent = r.ok ? ('token (save it now, shown once):\\n' + j.token) : (j.error || 'failed');
  }});
}})();
</script>",
        rows,
        base = app.base
    );
    page(&app, &headers, "Admin — ISA golf", &body).into_response()
}

// ---------------------------------------------------------------- api

async fn api_entries(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let st = app.store.lock().unwrap();
    axum::Json(serde_json::json!({
        "schema_version": 1,
        "updated": st.entries.iter().map(|e| e.date.as_str()).max().unwrap_or("—"),
        "reference": {
            "testrom": "sumsquares",
            "golden_cycles": GOLDEN_CYCLES,
            "golden_instructions": GOLDEN_INSTRS,
            "judge_flow": format!("yosys + nextpnr-himbaechel on {}", GW_DEVICE),
            "toolchain": "oss-cad-suite 2026-12-08",
            "toolchain_sha256": TOOLCHAIN_SHA,
        },
        "entries": st.entries,
    }))
}

async fn api_status(
    State(app): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> impl IntoResponse {
    if !id.chars().all(|c| c.is_ascii_alphanumeric()) || id.len() > 16 {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "bad id"})));
    }
    (StatusCode::OK, axum::Json(status_read(&app, &id)))
}

fn sanitize_name(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

fn valid_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && (name.ends_with(".v") || name.ends_with(".vh"))
        && !name.contains("..")
}

async fn api_submit(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    mut mp: Multipart,
) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "sign in first"}))).into_response(),
    };
    if !app.golfer_allowed(&email) {
        return (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "not on the golfer allowlist"}))).into_response();
    }
    if queue_len(&app) >= 8 {
        return (StatusCode::TOO_MANY_REQUESTS, axum::Json(serde_json::json!({"error": "judge queue is full, try again later"}))).into_response();
    }
    if !rate_allow(&app, &format!("e:{email}"), 10, 3600) {
        return (StatusCode::TOO_MANY_REQUESTS, axum::Json(serde_json::json!({"error": "rate limit: 10 entries per hour"}))).into_response();
    }

    let mut name = String::new();
    let mut url = None;
    let mut notes = None;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total = 0usize;

    while let Ok(Some(field)) = mp.next_field().await {
        let fname = field.name().unwrap_or("").to_string();
        match fname.as_str() {
            "name" => name = sanitize_name(&field.text().await.unwrap_or_default(), 80),
            "url" => {
                let u = sanitize_name(&field.text().await.unwrap_or_default(), 200);
                if u.starts_with("https://") || u.starts_with("http://") {
                    url = Some(u);
                }
            }
            "notes" => notes = Some(sanitize_name(&field.text().await.unwrap_or_default(), 500)),
            "files" | "file" => {
                let orig = field.file_name().unwrap_or("").to_string();
                if !valid_filename(&orig) {
                    return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": format!("bad file name: {orig}")}))).into_response();
                }
                let bytes = match field.bytes().await {
                    Ok(b) => b,
                    Err(_) => {
                        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "file read failed (too large?)"}))).into_response()
                    }
                };
                total += bytes.len();
                if total > 1_000_000 {
                    return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "submission exceeds 1 MB"}))).into_response();
                }
                files.push((orig, bytes.to_vec()));
            }
            _ => {}
        }
    }

    if files.is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "no .v files"}))).into_response();
    }
    if files.len() > 16 {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "too many files (max 16)"}))).into_response();
    }
    if name.is_empty() {
        name = format!("anonymous core {}", &new_id(&app)[..4]);
    }

    let handle = {
        let mut st = app.store.lock().unwrap();
        st.golfers
            .iter()
            .find(|g| g.email == email)
            .map(|g| g.handle.clone())
            .unwrap_or_else(|| email.split('@').next().unwrap_or("golfer").to_string())
    };

    let id = new_id(&app);
    let dir = sub_dir(&app, &id);
    std::fs::create_dir_all(&dir).expect("create submission dir");
    for (fname, bytes) in &files {
        if std::fs::write(dir.join(fname), bytes).is_err() {
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(serde_json::json!({"error": "storage failed"}))).into_response();
        }
    }
    // world-writable so the judge job (uid 65532) can write results
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777));
        for (fname, _) in &files {
            let _ = std::fs::set_permissions(dir.join(fname), std::fs::Permissions::from_mode(0o666));
        }
    }
    let meta = Meta {
        name: name.clone(),
        handle: handle.clone(),
        email: email.clone(),
        url: url.clone(),
        notes: notes.clone(),
        example: false,
        measured_by: "server".into(),
    };
    let _ = std::fs::write(dir.join("meta.json"), serde_json::to_string(&meta).unwrap_or_default());
    status_write(&app, &id, "queued", None);
    app.queue.lock().unwrap().push_back(id.clone());
    event(&app, "submitted", &format!("{id} by {email} ({name})"));

    (StatusCode::ACCEPTED, axum::Json(serde_json::json!({"id": id}))).into_response()
}

async fn api_handle(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "sign in first"}))).into_response(),
    };
    let handle = sanitize_name(body["handle"].as_str().unwrap_or(""), 24);
    if handle.len() < 2 || !handle.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "handle must be 2-24 chars: a-z 0-9 - _"}))).into_response();
    }
    let mut st = app.store.lock().unwrap();
    if st.golfers.iter().any(|g| g.handle.eq_ignore_ascii_case(&handle) && g.email != email) {
        return (StatusCode::CONFLICT, axum::Json(serde_json::json!({"error": "handle taken"}))).into_response();
    }
    match st.golfers.iter_mut().find(|g| g.email == email) {
        Some(g) => g.handle = handle.clone(),
        None => st.golfers.push(Golfer {
            email: email.clone(),
            handle: handle.clone(),
            joined: today(),
            submissions: 0,
        }),
    }
    store_save(&app, &st);
    drop(st);
    event(&app, "handle", &format!("{email} -> {handle}"));
    (StatusCode::OK, axum::Json(serde_json::json!({"ok": true}))).into_response()
}

// -------------------------------------------------- reporting API (bearer)

fn bearer_email_or_token(app: &AppState, headers: &HeaderMap) -> Auth {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            let h = sha256_hex(tok.trim().as_bytes());
            let st = app.store.lock().unwrap();
            if let Some(t) = st.tokens.iter().find(|t| !t.revoked && token_eq(&t.token_sha256, &h)) {
                return Auth::Token(t.label.clone());
            }
        }
        return Auth::None;
    }
    Auth::None
}

enum Auth {
    Token(String),
    None,
}

async fn api_report(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let label = match bearer_email_or_token(&app, &headers) {
        Auth::Token(l) => l,
        Auth::None => {
            return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "valid bearer token required"}))).into_response()
        }
    };
    let name = sanitize_name(body["name"].as_str().unwrap_or(""), 80);
    if name.is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "name required"}))).into_response();
    }
    let handle = sanitize_name(body["handle"].as_str().unwrap_or("bench"), 24);
    let getu = |k: &str| body[k].as_u64();
    let cycles = getu("cycles");
    let elements = getu("elements");
    let rom_pass = body["rom_pass"].as_bool().unwrap_or(false);
    if rom_pass && (cycles.is_none() || elements.is_none()) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "rom_pass=true requires cycles and elements"})),
        )
        .into_response();
    }
    let measured_by = match body["measured_by"].as_str().unwrap_or("bench") {
        "third-party" => "third-party",
        _ => "bench",
    }
    .to_string();
    let entry = Entry {
        id: new_id(&app),
        name,
        handle,
        email: format!("machine:{label}"),
        url: body["url"].as_str().filter(|u| u.starts_with("http")).map(|s| s.to_string()),
        date: today(),
        isa: "6502".into(),
        measured_by,
        rom_pass,
        cycles,
        elements,
        luts: getu("luts"),
        ffs: getu("ffs"),
        bram: getu("bram"),
        muxes: getu("muxes"),
        alu: getu("alu"),
        ram16: getu("ram16"),
        at_product: match (elements, cycles) {
            (Some(e), Some(c)) if rom_pass => Some(e * c),
            _ => None,
        },
        fmax: body["fmax"].as_str().map(|s| s.to_string()).filter(|s| !s.is_empty()),
        attestation: body["attestation"].as_object().map(|o| serde_json::Value::Object(o.clone())),
        notes: body["notes"].as_str().map(|s| sanitize_name(s, 500)),
        sources: body["sources"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default(),
        conformance: body["conformance"].as_str().unwrap_or("none").to_string(),
        example: false,
    };
    let id = entry.id.clone();
    let at = entry.at_product;
    {
        let mut st = app.store.lock().unwrap();
        st.entries.push(entry.clone());
        store_save(&app, &st);
    }
    event(&app, "reported", &format!("{id} via token {label}"));
    (
        StatusCode::CREATED,
        axum::Json(serde_json::json!({"id": id, "at_product": at})),
    )
        .into_response()
}

async fn api_report_entries(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
) -> axum::response::Response {
    match bearer_email_or_token(&app, &headers) {
        Auth::Token(_) => {}
        Auth::None => {
            return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "valid bearer token required"}))).into_response()
        }
    }
    let st = app.store.lock().unwrap();
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "schema_version": 1,
            "updated": st.entries.iter().map(|e| e.date.as_str()).max().unwrap_or("—"),
            "entries": st.entries,
        })),
    )
        .into_response()
}

async fn api_report_status(State(app): State<Arc<AppState>>, headers: HeaderMap) -> axum::response::Response {
    match bearer_email_or_token(&app, &headers) {
        Auth::Token(l) => {
            let st = app.store.lock().unwrap();
            (
                StatusCode::OK,
                axum::Json(serde_json::json!({
                    "ok": true,
                    "token_label": l,
                    "entries": st.entries.len(),
                    "queue": queue_len(&app),
                    "uptime_s": app.started.elapsed().as_secs(),
                })),
            )
                .into_response()
        }
        Auth::None => (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "valid bearer token required"}))).into_response(),
    }
}

// ---------------------------------------------------------------- admin api

async fn admin_mint(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "sign in first"}))).into_response(),
    };
    if !app.is_admin(&email) {
        return (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "admins only"}))).into_response();
    }
    let label = sanitize_name(body["label"].as_str().unwrap_or("token"), 40);
    if label.is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "label required"}))).into_response();
    }
    let token_raw = format!("igk_{}", &new_id(&app));
    let tok = ApiToken {
        id: new_id(&app),
        label: label.clone(),
        token_sha256: sha256_hex(token_raw.as_bytes()),
        created: today(),
        revoked: false,
    };
    let mut st = app.store.lock().unwrap();
    st.tokens.push(tok);
    store_save(&app, &st);
    drop(st);
    event(&app, "token-minted", &label);
    (StatusCode::CREATED, axum::Json(serde_json::json!({"token": token_raw}))).into_response()
}

async fn admin_revoke(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> axum::response::Response {
    let email = match app.session_email(&headers) {
        Some(e) => e,
        None => return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({"error": "sign in first"}))).into_response(),
    };
    if !app.is_admin(&email) {
        return (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "admins only"}))).into_response();
    }
    let id = body["id"].as_str().unwrap_or("").to_string();
    let mut st = app.store.lock().unwrap();
    if let Some(t) = st.tokens.iter_mut().find(|t| t.id == id) {
        t.revoked = true;
    }
    store_save(&app, &st);
    drop(st);
    event(&app, "token-revoked", &id);
    (StatusCode::OK, axum::Json(serde_json::json!({"ok": true}))).into_response()
}

// ---------------------------------------------------------------- oidc

async fn login(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
) -> axum::response::Response {
    let Some(oidc) = app.oidc.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Html("<p>Google sign-in not configured (IG_OIDC_CLIENT_ID / _SECRET).</p>"),
        )
            .into_response();
    };
    let host = external_host(&headers);
    let redirect_uri = format!("https://{}{}/oauth/callback", host, app.base);

    let state_param = sha256_hex(format!("{}:{:?}", new_id(&app), std::time::SystemTime::now()).as_bytes())[..32].to_string();
    let verifier = sha256_hex(format!("v:{}:{:?}", new_id(&app), std::time::SystemTime::now()).as_bytes());
    let challenge = base64url(&Sha256::digest(verifier.as_bytes()));
    *oidc.pending.lock().unwrap() = Some((state_param.clone(), verifier));

    let url = format!(
        "{GOOGLE_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email&state={}&code_challenge={}&code_challenge_method=S256&prompt=select_account",
        urlencode(&oidc.client_id),
        urlencode(&redirect_uri),
        urlencode(&state_param),
        urlencode(&challenge),
    );
    Redirect::to(&url).into_response()
}

async fn oauth_callback(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> axum::response::Response {
    let Some(oidc) = app.oidc.as_ref() else {
        return (StatusCode::SERVICE_UNAVAILABLE, Html("<p>not configured</p>")).into_response();
    };
    let host = external_host(&headers);
    let redirect_uri = format!("https://{}{}/oauth/callback", host, app.base);

    let Some(code) = params.get("code") else {
        return (StatusCode::BAD_REQUEST, Html("<p>missing code</p>")).into_response();
    };
    let Some(state_param) = params.get("state") else {
        return (StatusCode::BAD_REQUEST, Html("<p>missing state</p>")).into_response();
    };
    let verifier = {
        let mut pending = oidc.pending.lock().unwrap();
        match pending.take() {
            Some((s, v)) if token_eq(&s, state_param) => v,
            _ => return (StatusCode::BAD_REQUEST, Html("<p>bad state</p>")).into_response(),
        }
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Html(format!("<p>client: {e}</p>"))).into_response(),
    };
    let resp = match client
        .post(GOOGLE_TOKEN_URL)
        .form(&[
            ("code", code.as_str()),
            ("client_id", oidc.client_id.as_str()),
            ("client_secret", oidc.client_secret.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, Html(format!("<p>token exchange failed: {e}</p>"))).into_response(),
    };
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    let tok: serde_json::Value = match serde_json::from_str(&body_text) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Html(format!("<p>token response not JSON ({status}): {e}</p>"))).into_response(),
    };
    if !status.is_success() {
        let err = tok["error"].as_str().unwrap_or("unknown");
        return (StatusCode::BAD_REQUEST, Html(format!("<p>token exchange failed: {err}</p>"))).into_response();
    }
    let Some(id_token) = tok["id_token"].as_str() else {
        return (StatusCode::BAD_REQUEST, Html("<p>no id_token in response</p>")).into_response();
    };

    let info: serde_json::Value = match client
        .get(GOOGLE_TOKENINFO_URL)
        .query(&[("id_token", id_token)])
        .send()
        .await
    {
        Ok(r) => match r.json().await {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, Html(format!("<p>tokeninfo parse: {e}</p>"))).into_response(),
        },
        Err(e) => return (StatusCode::BAD_REQUEST, Html(format!("<p>tokeninfo failed: {e}</p>"))).into_response(),
    };
    if info["aud"].as_str() != Some(oidc.client_id.as_str()) {
        return (StatusCode::UNAUTHORIZED, Html("<p>token audience mismatch</p>")).into_response();
    }
    let Some(email) = info["email"].as_str() else {
        return (StatusCode::UNAUTHORIZED, Html("<p>token carries no email</p>")).into_response();
    };
    let email = email.to_lowercase();

    if !app.golfer_allowed(&email) {
        return (
            StatusCode::FORBIDDEN,
            Html(format!("<p>{email} is not on the golfer allowlist.</p>")),
        )
            .into_response();
    }

    // register golfer if new
    {
        let mut st = app.store.lock().unwrap();
        if !st.golfers.iter().any(|g| g.email == email) {
            let base_handle = email.split('@').next().unwrap_or("golfer").to_string();
            let base_handle = sanitize_name(&base_handle, 24);
            let mut handle = if base_handle.len() < 2 { "golfer".to_string() } else { base_handle };
            let mut n = 1;
            while st.golfers.iter().any(|g| g.handle.eq_ignore_ascii_case(&handle)) {
                n += 1;
                handle = format!("{}-{n}", &handle[..handle.len().min(20)]);
            }
            st.golfers.push(Golfer {
                email: email.clone(),
                handle,
                joined: today(),
                submissions: 0,
            });
            store_save(&app, &st);
        }
    }
    event(&app, "login", &email);

    let cookie_val = app.session_token(&email);
    let dest = format!("{}/me", app.base);
    let mut resp = Redirect::to(&dest).into_response();
    resp.headers_mut().insert(
        "set-cookie",
        format!(
            "{COOKIE_NAME}={cookie_val}; Path={}; Secure; HttpOnly; Max-Age=43200; SameSite=Lax",
            app.base
        )
        .parse()
        .unwrap(),
    );
    resp
}

async fn logout(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let mut resp = Redirect::to(&format!("{}/", app.base)).into_response();
    resp.headers_mut().insert(
        "set-cookie",
        format!("{COOKIE_NAME}=; Path={}; Secure; HttpOnly; Max-Age=0; SameSite=Lax", app.base)
            .parse()
            .unwrap(),
    );
    resp
}

// ---------------------------------------------------------------- assets

async fn css() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")], CSS)
}
async fn dl_rom() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "application/octet-stream")], ROM)
}
async fn dl_asm() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], ASM)
}
async fn dl_build() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], BUILD_PY)
}

// ---------------------------------------------------------------- seed

fn seed_submission(app: &AppState) {
    if !app.store.lock().unwrap().entries.is_empty() {
        return;
    }
    let id = new_id(app);
    let dir = sub_dir(app, &id);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("wrap_arlet.v"), EX_WRAP);
    let _ = std::fs::write(dir.join("cpu.v"), EX_CPU);
    let _ = std::fs::write(dir.join("ALU.v"), EX_ALU);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777));
    }
    let meta = Meta {
        name: "Arlet Ottens verilog-6502".into(),
        handle: "judge".into(),
        email: String::new(),
        url: Some("https://github.com/Arlet/verilog-6502".into()),
        notes: Some("bundled example entry; first run of the judge on the reference fabric".into()),
        example: true,
        measured_by: "server".into(),
    };
    let _ = std::fs::write(dir.join("meta.json"), serde_json::to_string(&meta).unwrap_or_default());
    status_write(app, &id, "queued", None);
    app.queue.lock().unwrap().push_back(id.clone());
    event(app, "seed", &format!("{id} (Arlet example)"));
}

// ---------------------------------------------------------------- main

#[tokio::main]
async fn main() {
    let base = std::env::var("ISA_GOLF_BASE").unwrap_or_else(|_| "/isa-golf".into());
    let data_dir = PathBuf::from(std::env::var("ISA_GOLF_DATA").unwrap_or_else(|_| "/data".into()));
    let hmac_key = hex_or_random(&std::env::var("ISA_GOLF_HMAC_KEY").unwrap_or_default());
    let admin_emails: Vec<String> = std::env::var("ISA_GOLF_ADMIN_EMAILS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let golfers_closed = std::env::var("ISA_GOLF_GOLFERS_CLOSED").map(|v| v == "1").unwrap_or(false);
    let golfer_allowlist: Vec<String> = std::env::var("ISA_GOLF_GOLFERS_ALLOWLIST")
        .map(|p| {
            std::fs::read_to_string(p)
                .unwrap_or_default()
                .lines()
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .unwrap_or_default();

    std::fs::create_dir_all(&data_dir).expect("data dir");
    let store: Store = std::fs::read_to_string(data_dir.join("store.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let oidc = match (
        std::env::var("IG_OIDC_CLIENT_ID"),
        std::env::var("IG_OIDC_CLIENT_SECRET"),
    ) {
        (Ok(id), Ok(secret)) if !id.is_empty() && !secret.is_empty() => Some(Oidc {
            client_id: id,
            client_secret: secret,
            pending: Mutex::new(None),
        }),
        _ => None,
    };

    let k8s = k8s_new();
    let k8s_ns =
        std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "isa-golf".into());

    let app = Arc::new(AppState {
        base: base.clone(),
        data_dir,
        store: Mutex::new(store),
        queue: Mutex::new(VecDeque::new()),
        hmac_key,
        oidc,
        admin_emails,
        golfers_closed,
        golfer_allowlist,
        k8s,
        k8s_ns,
        seed_pending: true,
        counter: AtomicU64::new(1),
        rate: Mutex::new(HashMap::new()),
        started: std::time::Instant::now(),
    });

    seed_submission(&app);

    // two judge workers
    for _ in 0..2 {
        let a = app.clone();
        tokio::spawn(async move {
            worker(a).await;
        });
    }

    let inner = Router::new()
        .route("/", get(index))
        .route("/leaderboard", get(leaderboard))
        .route("/testrom", get(testrom_page))
        .route("/prior-art", get(prior_art))
        .route("/submit", get(submit_page))
        .route("/me", get(me_page))
        .route("/admin", get(admin_page))
        .route("/login", get(login))
        .route("/oauth/callback", get(oauth_callback))
        .route("/logout", get(logout))
        .route("/entry/{id}", get(entry_page))
        .route("/style.css", get(css))
        .route("/download/rom", get(dl_rom))
        .route("/download/asm", get(dl_asm))
        .route("/download/build", get(dl_build))
        .route("/api/entries", get(api_entries))
        .route("/api/status/{id}", get(api_status))
        .route("/api/submit", post(api_submit).layer(DefaultBodyLimit::max(4 * 1024 * 1024)))
        .route("/api/me/handle", post(api_handle))
        .route("/api/report", post(api_report))
        .route("/api/report/entries", get(api_report_entries))
        .route("/api/report/status", get(api_report_status))
        .route("/admin/tokens", post(admin_mint))
        .route("/admin/tokens/revoke", post(admin_revoke))
        .with_state(app.clone())
        .layer(DefaultBodyLimit::max(1024 * 1024));

    let slash_route = format!("{base}/");
    let app_router = Router::new()
        .nest(&base, inner)
        .route("/", get(move || async move { Redirect::permanent(&format!("{base}")) }))
        .route(&slash_route, get(index))
        .with_state(app.clone());

    let port: u16 = std::env::var("ISA_GOLF_PORT").unwrap_or_else(|_| "8080".into()).parse().unwrap_or(8080);
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("bind");
    println!("isa-golf-app up on :{port} (base, data {}, k8s {})",
        app.data_dir.display(),
        app.k8s.is_some());
    let _ = JUDGE_SH.len(); // (kept in binary for provenance; kit ships via ConfigMap)
    axum::serve(listener, app_router).await.expect("serve");
}

fn hex_or_random(s: &str) -> Vec<u8> {
    if s.len() >= 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        (0..s.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    } else {
        // derive from time+pid: dev fallback only; production sets the env
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        sha256_hex(format!("{nanos}:{}", std::process::id()).as_bytes()).into_bytes()
    }
}
