//! The tiered flow: reads go to B2 and then D; the queue copies between them.
//!
//! Two in-process fakes: B2 (the store of record, the fast read tier) and D (the mirror, the second read tier). Both are s3s-fs servers. Nothing here touches a
//! real bucket or credential.

use aws_sdk_s3::Client;
use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};
use bytes::Bytes;
use futures::StreamExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use s3vault::config::Config;
use s3vault::index::Index;
use s3vault::queue::{NewJob, P1};
use s3vault::remote::ByteStream;
use s3vault::vault::{PutOpts, TenantRt, VaultError};
use s3vault_format::keys2::{MasterV2, TenantKeyring};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const AK: &str = "tier-ak";
const SK: &str = "tier-secret-key";
const B2_BUCKET: &str = "cipher";
const D_BUCKET: &str = "mirror";

/// An in-process S3 server (s3s-fs) on a random loopback port; `kill` is an outage.
struct Fake {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Fake {
    fn kill(&self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
    fn client(&self) -> Client {
        client(&format!("http://{}", self.addr))
    }
}

async fn start_fake(root: &Path) -> Fake {
    std::fs::create_dir_all(root).unwrap();
    let fs = s3s_fs::FileSystem::new(root).unwrap();
    let mut b = s3s::service::S3ServiceBuilder::new(fs);
    b.set_auth(s3s::auth::SimpleAuth::from_single(AK, SK));
    let service = b.build();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        let http = ConnBuilder::new(TokioExecutor::new());
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                continue;
            };
            let conn = http
                .serve_connection(TokioIo::new(sock), service.clone())
                .into_owned();
            let mut rx = rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = conn => {}
                    _ = rx.changed() => {}
                }
            });
        }
    });
    Fake { addr, task, stop }
}

fn client(endpoint: &str) -> Client {
    let conf = aws_sdk_s3::config::Builder::new()
        .behavior_version(BehaviorVersion::latest())
        .endpoint_url(endpoint)
        .region(Region::new("us-east-1"))
        .credentials_provider(Credentials::new(AK, SK, None, None, "test"))
        .force_path_style(true)
        .build();
    Client::from_conf(conf)
}

struct Env {
    _dir: tempfile::TempDir,
    b2: Fake,
    d: Fake,
    cfg: Config,
    running: Option<s3vault::Running>,
    /// The legacy fallback (only with `setup_fb`).
    legacy: Option<Fake>,
}

fn write(p: &Path, s: &str) {
    std::fs::write(p, s).unwrap();
}

fn test_keys(tenants: &[&str]) -> (String, String) {
    let mut m = MasterV2::generate(None);
    m.confirm_escrow(&m.escrow_digest(), "test", 1).unwrap();
    let mut tk = TenantKeyring::default();
    for t in tenants {
        tk.create(t, 1).unwrap();
    }
    let copy = tk.clone();
    tk.confirm_escrow(&copy, "d", "test", 1).unwrap();
    (m.to_text().to_string(), tk.to_text().to_string())
}

fn config_text(dir: &Path, b2: SocketAddr, d: SocketAddr, fb: Option<SocketAddr>, keys: &str, repl: &str) -> String {
    let (fb_table, fb_line) = match fb {
        Some(a) => (
            format!(
                "[fallbacks.legacy]\nendpoint = \"http://{a}\"\ncredentials_file = \"{}/backend.toml\"\nconnect_timeout_secs = 1\nread_timeout_secs = 5\nretry_attempts = 2\nretry_base_ms = 10\nretry_max_ms = 20\n",
                dir.display()
            ),
            "fallback = { source = \"legacy\", bucket = \"legacy\" }",
        ),
        None => (String::new(), ""),
    };
    format!(
        r#"
[server]
listen = ["127.0.0.1:0"]
data_dir = "{data}"
memory_spool_max = 100000
index_snapshot_secs = 0

[keys]
{keys}
retry_secs = 1

[stores.main]
endpoint = "http://{b2}"
bucket = "{B2_BUCKET}"
credentials_file = "{dir}/backend.toml"
connect_timeout_secs = 1
read_timeout_secs = 5
retry_attempts = 2
retry_base_ms = 10
retry_max_ms = 20

[d]
endpoint = "http://{d}"
bucket = "{D_BUCKET}"
credentials_file = "{dir}/backend.toml"
connect_timeout_secs = 1
read_timeout_secs = 5
retry_attempts = 2
retry_base_ms = 10
retry_max_ms = 20

[replication]
workers = 0
{repl}

[[buckets]]
name = "data"
store = "main"
tenant = "t1"
{fb_line}

{fb_table}
"#,
        data = dir.join("data").display(),
        dir = dir.display(),
    )
}

/// `repl` is appended to `[replication]` (a test may set the read order or the rate).
async fn setup_with(repl: &str) -> Env {
    setup_inner(repl, false).await
}

/// Like `setup_with`, and the bucket also has a legacy fallback (bucket `legacy`, holding one key `anchor`
/// so that reconcile does not refuse an empty listing).
async fn setup_fb(repl: &str) -> Env {
    setup_inner(repl, true).await
}

async fn setup_inner(repl: &str, with_fallback: bool) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let b2 = start_fake(&dir.join("b2")).await;
    let d = start_fake(&dir.join("d")).await;
    write(
        &dir.join("backend.toml"),
        &format!("access_key_id = \"{AK}\"\nsecret_access_key = \"{SK}\"\n"),
    );
    let keyring_path = dir.join("keyring");
    let (master, tenants) = test_keys(&["t1"]);
    write(&keyring_path, &master);
    write(&dir.join("tenants"), &tenants);
    write(&dir.join("ledger.jsonl"), "");
    let keys = format!(
        "source = \"file\"\nfile = \"{}\"\ntenants_file = \"{d}/tenants\"\nledger_file = \"{d}/ledger.jsonl\"",
        keyring_path.display(),
        d = dir.display()
    );
    let legacy = if with_fallback {
        let l = start_fake(&dir.join("legacy")).await;
        l.client().create_bucket().bucket("legacy").send().await.unwrap();
        l.client()
            .put_object()
            .bucket("legacy")
            .key("anchor")
            .body(aws_sdk_s3::primitives::ByteStream::from_static(b"anchor"))
            .send()
            .await
            .unwrap();
        Some(l)
    } else {
        None
    };
    let text = config_text(&dir, b2.addr, d.addr, legacy.as_ref().map(|l| l.addr), &keys, repl);
    let cfg: Config = toml::from_str(&text).unwrap();
    cfg.validate().unwrap();
    b2.client().create_bucket().bucket(B2_BUCKET).send().await.unwrap();
    d.client().create_bucket().bucket(D_BUCKET).send().await.unwrap();
    let running = start(cfg.clone()).await;
    Env {
        _dir: tmp,
        b2,
        d,
        cfg,
        running: Some(running),
        legacy,
    }
}

async fn start(cfg: Config) -> s3vault::Running {
    let r = s3vault::start(cfg).await.unwrap();
    for _ in 0..100 {
        if !r.vault.is_locked() {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("vault did not unlock");
}

impl Env {
    fn vault(&self) -> &s3vault::vault::Vault {
        &self.running.as_ref().unwrap().vault
    }
    fn unlocked(&self) -> Arc<s3vault::vault::Unlocked> {
        self.vault().unlocked().unwrap()
    }
    fn queue(&self) -> Arc<s3vault::queue::JobQueue> {
        self.unlocked().queue.clone().unwrap()
    }
    fn tenant(&self) -> Arc<TenantRt> {
        self.unlocked().tenant_loaded("t1").unwrap()
    }
    /// The ciphertext name of a key (without a tier prefix); the tiers' objects use the prefix `o/`.
    fn name(&self, key: &str) -> String {
        s3vault_format::object::store_name_v2(&self.tenant().keys, "data", key)
    }
    fn full(&self, key: &str) -> String {
        format!("o/{}", self.name(key))
    }
    fn index(&self) -> Arc<Index> {
        self.tenant().index.clone()
    }
    async fn count(c: &Client, bucket: &str) -> usize {
        c.list_objects_v2().bucket(bucket).send().await.unwrap().contents().len()
    }
    async fn has(c: &Client, bucket: &str, name: &str) -> bool {
        c.head_object().bucket(bucket).key(name).send().await.is_ok()
    }
    async fn b2_has(&self, key: &str) -> bool {
        Self::has(&self.b2.client(), B2_BUCKET, &self.full(key)).await
    }
    async fn d_has(&self, key: &str) -> bool {
        Self::has(&self.d.client(), D_BUCKET, &self.full(key)).await
    }
    async fn b2_delete(&self, key: &str) {
        self.b2.client().delete_object().bucket(B2_BUCKET).key(self.full(key)).send().await.unwrap();
    }
}

fn body(b: &[u8]) -> ByteStream {
    Box::pin(futures::stream::once(futures::future::ready(Ok(Bytes::copy_from_slice(b)))))
}

async fn put(v: &s3vault::vault::Vault, key: &str, b: &[u8]) -> Result<(), VaultError> {
    v.put("data", key, body(b), PutOpts::default()).await.map(|_| ())
}

async fn get(v: &s3vault::vault::Vault, key: &str) -> Result<Vec<u8>, VaultError> {
    let g = v.get("data", key, None).await?;
    let mut s = g.body;
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c?);
    }
    Ok(out)
}

fn data(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[tokio::test]
async fn write_is_acked_only_after_b2_has_it() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(3000, 1)).await.unwrap();
    assert!(env.b2_has("k1").await, "the ack must follow the B2 write");
    assert!(!env.d_has("k1").await, "D gets it later, from the queue");

    env.b2.kill();
    assert!(put(v, "k2", &data(3000, 2)).await.is_err(), "no ack without B2");
    assert!(!env.d_has("k2").await, "a write that failed on B2 is not mirrored");
}

#[tokio::test]
async fn replication_to_d_is_idempotent_and_never_deletes() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(3000, 1)).await.unwrap();
    put(v, "k2", &data(70_000, 2)).await.unwrap();
    assert_eq!(s3vault::tiers::drain(v).await.unwrap(), 2);
    assert!(env.d_has("k1").await && env.d_has("k2").await);
    let before = Env::count(&env.d.client(), D_BUCKET).await;

    // A stray object on D that B2 does not have: replication must never remove it.
    env.d
        .client()
        .put_object()
        .bucket(D_BUCKET)
        .key("o/stray")
        .body(aws_sdk_s3::primitives::ByteStream::from_static(b"stray"))
        .send()
        .await
        .unwrap();

    // The same replication again (a repeated job for the same object): D already matches, nothing moves.
    let row = env.index().get("data", "k1").unwrap().unwrap();
    env.queue()
        .enqueue(&NewJob {
            kind: "d_put",
            prio: P1,
            bucket: "data".into(),
            key: "k1".into(),
            name: env.name("k1"),
            etag: row.etag.clone(),
            size: 0,
            src_tier: "b2",
            stage_path: None,
        })
        .unwrap();
    assert_eq!(s3vault::tiers::drain(v).await.unwrap(), 1);
    assert_eq!(Env::count(&env.d.client(), D_BUCKET).await, before + 1, "one stray, no copy added");
    assert!(Env::has(&env.d.client(), D_BUCKET, "o/stray").await, "replication never deletes on D");
    assert!(env.d_has("k1").await && env.d_has("k2").await);
}

#[tokio::test]
async fn read_is_served_from_b2_first() {
    let env = setup_with("").await;
    let v = env.vault();
    let payload = data(200_000, 3);
    put(v, "k1", &payload).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap(); // D has it too
    env.d.kill();
    assert_eq!(get(v, "k1").await.unwrap(), payload, "B2 answers; D is not needed");

    let ranged = v
        .get("data", "k1", Some(s3s::dto::Range::Int { first: 10, last: Some(99) }))
        .await
        .unwrap();
    let mut s = ranged.body;
    let mut got = Vec::new();
    while let Some(c) = s.next().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, payload[10..100].to_vec());
}

#[tokio::test]
async fn read_that_misses_b2_is_served_from_d_once_and_queues_the_b2_write() {
    let env = setup_with("").await;
    let v = env.vault();
    let payload = data(150_000, 4);
    put(v, "k1", &payload).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();
    env.b2_delete("k1").await;
    assert!(!env.b2_has("k1").await);

    assert_eq!(get(v, "k1").await.unwrap(), payload, "served from D");
    assert_eq!(env.queue().counts().unwrap().p0, 1, "P0 B2 write queued from the same download");

    // One download: with D down now, the B2 write still completes from the staged copy.
    env.d.kill();
    s3vault::tiers::drain(v).await.unwrap();
    assert!(env.b2_has("k1").await, "B2 written from the staged copy, no second D download");
    assert_eq!(env.queue().counts().unwrap().p0, 0);
}

#[tokio::test]
async fn miss_in_b2_and_d_is_404() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(3000, 5)).await.unwrap();
    // Not replicated yet (no drain), and B2 lost it: both tiers miss.
    env.b2_delete("k1").await;
    assert!(matches!(get(v, "k1").await, Err(VaultError::NoSuchKey)));
}

#[tokio::test]
async fn d_only_object_without_a_row_is_served_and_learned_by_b2() {
    let env = setup_with("").await;
    let v = env.vault();
    let payload = data(20_000, 6);
    put(v, "k1", &payload).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();
    // The object exists only on D: no index row, no B2 copy.
    env.index().remove("data", "k1").unwrap();
    env.b2_delete("k1").await;

    assert_eq!(get(v, "k1").await.unwrap(), payload, "the D header describes the object");
    assert_eq!(env.queue().counts().unwrap().p0, 1);
    s3vault::tiers::drain(v).await.unwrap();
    assert!(env.b2_has("k1").await, "B2 learns the object");
    assert!(env.index().get("data", "k1").unwrap().is_some(), "and the index gets its row");
}

#[tokio::test]
async fn one_b2_write_per_object_is_queued() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(40_000, 6)).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();
    env.b2_delete("k1").await;
    // Two reads before the B2 write ran: the second does not queue the object again.
    get(v, "k1").await.unwrap();
    get(v, "k1").await.unwrap();
    let jobs = env.queue().all().unwrap();
    assert_eq!(jobs.iter().filter(|j| j.kind == "b2_put").count(), 1, "deduped by key and ETag");
}

#[tokio::test]
async fn tombstone_is_honored_in_both_tiers() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(5000, 7)).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();

    v.delete("data", "k1").await.unwrap();
    assert!(env.b2_has("k1").await, "the tombstone is in B2");
    env.d.kill();
    env.b2.kill();
    assert!(matches!(get(v, "k1").await, Err(VaultError::NoSuchKey)), "404 with both tiers down");
}

#[tokio::test]
async fn tombstone_propagates_to_d_without_deleting_there() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(5000, 8)).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();

    v.delete("data", "k1").await.unwrap();
    assert!(matches!(get(v, "k1").await, Err(VaultError::NoSuchKey)));
    s3vault::tiers::drain(v).await.unwrap();
    assert!(env.d_has("k1").await, "D holds the tombstone object: replaced, not deleted");
    assert!(matches!(get(v, "k1").await, Err(VaultError::NoSuchKey)));
}

#[tokio::test]
async fn tier_that_is_down_returns_unavailable_not_not_found() {
    let env = setup_with("").await;
    let v = env.vault();
    // Not replicated (no drain): only B2 has it. B2 down, D misses: 503, not 404.
    put(v, "k1", &data(4000, 9)).await.unwrap();
    env.b2.kill();
    match get(v, "k1").await {
        Err(VaultError::Unavailable(_)) => {}
        other => panic!("expected 503 (Unavailable), got {other:?}"),
    }
}

#[tokio::test]
async fn reconcile_reports_differences_and_deletes_nothing() {
    let env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(3000, 10)).await.unwrap();
    put(v, "k2", &data(3000, 11)).await.unwrap();
    put(v, "k3", &data(3000, 12)).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();

    let d = env.d.client();
    // k1 missing on D; k2 replaced by k3's ciphertext (another header); a stray object.
    d.delete_object().bucket(D_BUCKET).key(env.full("k1")).send().await.unwrap();
    let k3_bytes = b2_bytes_of(&env, "k3").await;
    d.put_object()
        .bucket(D_BUCKET)
        .key(env.full("k2"))
        .body(aws_sdk_s3::primitives::ByteStream::from(k3_bytes))
        .send()
        .await
        .unwrap();
    d.put_object()
        .bucket(D_BUCKET)
        .key("o/stray")
        .body(aws_sdk_s3::primitives::ByteStream::from_static(b"stray"))
        .send()
        .await
        .unwrap();
    let before = Env::count(&d, D_BUCKET).await;
    let b2_before = Env::count(&env.b2.client(), B2_BUCKET).await;

    let rep = v.reconcile_check("data", 10).await.unwrap();
    assert_eq!(rep.checked, 3);
    assert_eq!(rep.same, 1);
    assert_eq!(rep.missing_in_d, 1);
    assert_eq!(rep.differs, 1);
    assert_eq!(rep.missing_in_b2, 0);
    assert_eq!(rep.examples.len(), 2);

    assert_eq!(Env::count(&d, D_BUCKET).await, before, "reconcile never deletes on D");
    assert_eq!(Env::count(&env.b2.client(), B2_BUCKET).await, b2_before, "nor on B2");
    assert!(Env::has(&d, D_BUCKET, "o/stray").await);
}

async fn b2_bytes_of(env: &Env, key: &str) -> Vec<u8> {
    let out = env
        .b2
        .client()
        .get_object()
        .bucket(B2_BUCKET)
        .key(env.full(key))
        .send()
        .await
        .unwrap();
    out.body.collect().await.unwrap().into_bytes().to_vec()
}

#[tokio::test]
async fn queue_survives_a_restart_and_resumes() {
    let mut env = setup_with("").await;
    let v = env.vault();
    put(v, "k1", &data(3000, 13)).await.unwrap();
    put(v, "k2", &data(3000, 14)).await.unwrap();
    assert_eq!(env.queue().counts().unwrap().p1, 2);

    // A job claimed by a worker when the process stops: running in the table.
    let claimed = env.queue().claim(false).unwrap().expect("a job");
    assert_eq!(env.queue().counts().unwrap().running, 1);
    assert_eq!(claimed.prio, P1);

    // Stop and start again on the same data directory and the same keyring.
    env.running.take().unwrap().shutdown().await;
    env.running = Some(start(env.cfg.clone()).await);
    let v = env.vault();
    let c = env.queue().counts().unwrap();
    assert_eq!(c.running, 0, "a job that was running is pending again on start");
    assert_eq!(c.p1, 2, "both jobs survived the restart");
    assert_eq!(c.p0, 0);

    assert_eq!(s3vault::tiers::drain(v).await.unwrap(), 2);
    assert!(env.d_has("k1").await && env.d_has("k2").await, "resumed jobs reached D");
    assert_eq!(env.queue().counts().unwrap(), Default::default());
}

#[tokio::test]
async fn staged_b2_write_survives_a_restart_without_a_second_download() {
    let mut env = setup_with("").await;
    let v = env.vault();
    let payload = data(60_000, 15);
    put(v, "k1", &payload).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap(); // D has it
    env.b2_delete("k1").await;
    assert_eq!(get(v, "k1").await.unwrap(), payload);
    assert_eq!(env.queue().counts().unwrap().p0, 1);

    env.running.take().unwrap().shutdown().await;
    env.d.kill();
    env.running = Some(start(env.cfg.clone()).await);
    s3vault::tiers::drain(env.vault()).await.unwrap();
    assert!(env.b2_has("k1").await, "the staged file survived the restart and fed the B2 write");
}

#[tokio::test]
async fn read_order_can_put_d_first() {
    let env = setup_with("read_order = [\"d\", \"b2\"]").await;
    let v = env.vault();
    let payload = data(9000, 16);
    put(v, "k1", &payload).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();
    assert_eq!(get(v, "k1").await.unwrap(), payload, "D answers first");
    // The B2 write is queued at the D read and checks B2 when it runs: B2 already has it, so it completes
    // without a write.
    assert_eq!(s3vault::tiers::drain(v).await.unwrap(), 1);
    assert!(env.b2_has("k1").await);
}

async fn wait_promotions(v: &s3vault::vault::Vault) {
    for _ in 0..400 {
        if v.promoter.idle() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("promotions did not finish");
}

async fn reconcile(env: &Env, dry_run: bool, expect: Option<u64>) -> anyhow::Result<s3vault::background::ReconcileReport> {
    let v = env.running.as_ref().unwrap().vault.clone();
    s3vault::background::reconcile(
        v,
        "data",
        s3vault::background::ReconcileOpts {
            dry_run,
            expect,
            force: true,
        },
    )
    .await
}

/// A row the tiered flow learned from D (a D-only object read, then the B2 write) is not a filled row:
/// reconcile must not select it, even though the fallback lacks the key.
#[tokio::test]
async fn reconcile_does_not_remove_a_b2_object_restored_from_d() {
    let env = setup_fb("").await;
    let v = env.vault();
    let payload = data(20_000, 21);
    put(v, "k1", &payload).await.unwrap();
    s3vault::tiers::drain(v).await.unwrap();
    env.index().remove("data", "k1").unwrap();
    env.b2_delete("k1").await;

    assert_eq!(get(v, "k1").await.unwrap(), payload);
    s3vault::tiers::drain(v).await.unwrap();
    assert!(env.b2_has("k1").await, "B2 restored from D");
    let row = env.index().get("data", "k1").unwrap().unwrap();
    assert_ne!(row.origin, 1, "origin 1 is reserved for rows filled from the fallback");

    let dry = reconcile(&env, true, None).await.unwrap();
    assert_eq!(dry.stale, 0, "the restored row is not a filled row");
    let real = reconcile(&env, false, Some(0)).await.unwrap();
    assert_eq!(real.removed, 0);
    assert!(env.b2_has("k1").await);
    assert_eq!(get(v, "k1").await.unwrap(), payload, "still readable");
    assert!(env.index().sample("data", Some(1), 10).unwrap().iter().all(|r| r.key != "k1"), "verify?origin=fill does not sample it");
}

/// Reconcile removes a filled copy that is gone from the fallback; with the tiered flow on, D holds the same
/// copy, so the removal must also tombstone it there: the key stays gone.
#[tokio::test]
async fn reconcile_removal_reaches_d_so_the_object_stays_gone() {
    let env = setup_fb("").await;
    let v = env.vault();
    let legacy = env.legacy.as_ref().unwrap().client();
    legacy
        .put_object()
        .bucket("legacy")
        .key("k2")
        .body(aws_sdk_s3::primitives::ByteStream::from(data(5000, 22)))
        .send()
        .await
        .unwrap();
    // A read-through fills k2 (promotion on read), and replication copies it to D.
    assert_eq!(get(v, "k2").await.unwrap(), data(5000, 22));
    wait_promotions(v).await;
    assert_eq!(env.index().get("data", "k2").unwrap().unwrap().origin, 1, "a filled row");
    s3vault::tiers::drain(v).await.unwrap();
    assert!(env.d_has("k2").await, "D holds the filled copy");

    // The old writer deletes it from the fallback; reconcile drops the stale filled copy.
    legacy.delete_object().bucket("legacy").key("k2").send().await.unwrap();
    let dry = reconcile(&env, true, None).await.unwrap();
    assert_eq!(dry.gone_in_fallback, 1);
    let real = reconcile(&env, false, Some(1)).await.unwrap();
    assert_eq!(real.removed, 1);

    assert!(matches!(get(v, "k2").await, Err(VaultError::NoSuchKey)), "the stale D copy is not served");
    s3vault::tiers::drain(v).await.unwrap();
    assert!(env.d_has("k2").await, "D is tombstoned, never deleted from");
    assert!(matches!(get(v, "k2").await, Err(VaultError::NoSuchKey)));
    assert_eq!(s3vault::tiers::drain(v).await.unwrap(), 0, "no job re-uploads the stale copy to B2");
}
