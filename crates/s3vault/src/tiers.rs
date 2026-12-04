//! The tiered flow: reads go to B2 and then D; the queue copies between them (P0 B2 writes from a D read,
//! P1 B2 to D replication and tombstones). Also the reconcile check.
//!
//! D holds the same encrypted objects under the same names as B2, so a D copy is byte-identical to B2's. A
//! D copy is served only when its sealed header matches the index row (generation and ETag); a newer tombstone
//! copy is a delete (404). The index row decides what a key is: a tombstone row answers 404 in every tier.

use crate::index::{LIVE, ObjRow, TOMBSTONE};
use crate::queue::{B2_PUT, D_PUT, Job, JobQueue, NewJob, P0, P1};
use crate::remote::{ByteStream, Remote, RemoteError};
use crate::streams::decrypt_stream;
use crate::vault::{BucketRt, GetResult, ObjInfo, TenantRt, Unlocked, VResult, Vault, VaultError, check_range};
use anyhow::anyhow;
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use s3vault_format::keys2::TenantKeys;
use s3vault_format::object::{self, HEAD_PROBE_LEN, Header, Layout, SealInfo};
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tracing::{info, warn};

const BUFFERED_READ_MAX: u64 = 8 << 20;
const CHUNK: usize = 64 * 1024;

/// Index origin of a row the tiered flow learned from a D copy (the same value a rebuild gives). Never 1:
/// origin 1 means "filled from the fallback", which `/reconcile` may remove and `/verify?origin=fill` samples.
const ORIGIN_TIERED: i64 = 2;

/// Where a read found (or did not find) the object.
enum Fetch {
    Hit(GetResult),
    /// The tier has no usable copy.
    Miss,
    /// The tier holds a newer tombstone: the key is deleted.
    Tombstone,
}

#[derive(PartialEq, Eq)]
enum Verdict {
    Match,
    Tombstone,
    Stale,
}

/// A D copy against the index row (generation and ETag). Without a row, any live header is accepted.
fn verdict(h: &Header, row: Option<&ObjRow>) -> Verdict {
    match row {
        None if h.tombstone => Verdict::Tombstone,
        None => Verdict::Match,
        Some(row) if h.tombstone => {
            if h.generation > row.generation {
                Verdict::Tombstone
            } else {
                Verdict::Stale
            }
        }
        Some(row) if h.generation == row.generation && h.etag == row.etag => Verdict::Match,
        Some(_) => Verdict::Stale,
    }
}

fn layout_of(size: u64, hlen: u32) -> Layout {
    Layout {
        header_sealed_len: hlen as u64,
        size,
    }
}

fn seal_of(kid: u32, salt: [u8; 32], hlen: u32, ad: [u8; 32]) -> SealInfo {
    SealInfo {
        kid,
        salt,
        header_sealed_len: hlen,
        ad,
    }
}

fn prefixed(remote: &Remote, name: &str) -> String {
    format!("{}{}", remote.prefix, name)
}

fn tier_err(label: &str, e: RemoteError) -> VaultError {
    match e {
        RemoteError::NotFound => VaultError::NoSuchKey,
        RemoteError::Unavailable(m) => VaultError::Unavailable(format!("{label}: {m}")),
    }
}

/// Open the sealed head at the start of `bytes` (exactly the head, or more).
fn open_head(keys: &TenantKeys, bytes: &[u8]) -> VResult<(Header, SealInfo)> {
    let need = object::needed_head_len(bytes)
        .map_err(|e| VaultError::Integrity(format!("object head: {e}")))?;
    if bytes.len() < need {
        return Err(VaultError::Integrity("object shorter than its header".into()));
    }
    object::open_head_v2(keys, &bytes[..need])
        .map_err(|e| VaultError::Integrity(format!("object head: {e}")))
}

/// The head of a tier object by a ranged read. None when the tier has no such object.
async fn probe_head(keys: &TenantKeys, remote: &Remote, full: &str) -> VResult<Option<(Header, SealInfo)>> {
    let mut b = match remote.get_bytes(full, Some((0, HEAD_PROBE_LEN as u64 - 1))).await {
        Ok((_, b)) => b,
        Err(RemoteError::NotFound) => return Ok(None),
        Err(e) => return Err(tier_err(&remote.label, e)),
    };
    let need = object::needed_head_len(&b).map_err(|e| VaultError::Integrity(format!("object head: {e}")))?;
    if b.len() < need {
        b = match remote.get_bytes(full, Some((0, need as u64 - 1))).await {
            Ok((_, b)) => b,
            Err(RemoteError::NotFound) => return Ok(None),
            Err(e) => return Err(tier_err(&remote.label, e)),
        };
    }
    open_head(keys, &b).map(Some)
}

/// One side of the reconcile check: missing, unreadable (its head does not open), or its header.
enum Side {
    Missing,
    Bad,
    Ok(Header),
}

async fn side(keys: &TenantKeys, remote: &Remote, full: &str) -> VResult<Side> {
    match probe_head(keys, remote, full).await {
        Ok(None) => Ok(Side::Missing),
        Ok(Some((h, _))) => Ok(Side::Ok(h)),
        Err(VaultError::Integrity(_)) => Ok(Side::Bad),
        Err(e) => Err(e),
    }
}

/// Download a whole tier object into the file at `path` (created new, mode 600). Returns its size, or None
/// when the tier has no such object. A failed download leaves no file behind.
async fn stage_from(remote: &Remote, full: &str, path: &Path) -> VResult<Option<u64>> {
    let (meta, mut s) = match remote.get_stream(full, None).await {
        Ok(x) => x,
        Err(RemoteError::NotFound) => return Ok(None),
        Err(e) => return Err(tier_err(&remote.label, e)),
    };
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .await?;
    let mut size = 0u64;
    let copy: VResult<()> = async {
        while let Some(c) = s.next().await {
            let c = c.map_err(|e| VaultError::Unavailable(format!("{}: read failed: {e}", remote.label)))?;
            f.write_all(&c).await?;
            size += c.len() as u64;
        }
        f.flush().await?;
        if size != meta.size {
            return Err(VaultError::Unavailable(format!(
                "{}: short read ({size} of {} bytes)",
                remote.label, meta.size
            )));
        }
        Ok(())
    }
    .await;
    drop(f);
    if let Err(e) = copy {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(Some(size))
}

/// Read up to `n` bytes from the start of a staged file.
async fn read_prefix(path: &Path, n: usize) -> std::io::Result<Vec<u8>> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        let k = f.read(&mut buf[got..]).await?;
        if k == 0 {
            break;
        }
        got += k;
    }
    buf.truncate(got);
    Ok(buf)
}

/// `len` bytes of an open file, from its current position, as a stream.
pub fn file_stream(f: tokio::fs::File, len: u64) -> ByteStream {
    Box::pin(futures::stream::try_unfold((f, len), |(mut f, left)| async move {
        if left == 0 {
            return Ok(None);
        }
        let n = left.min(CHUNK as u64) as usize;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf).await?;
        Ok(Some((Bytes::from(buf), (f, left - n as u64))))
    }))
}

/// Decrypt the ciphertext of chunks `first..=last` (`ct` holds exactly the span of those chunks) into the
/// plaintext range `[start, end)`. Small ranges are checked and buffered, so a bad copy is a clean error,
/// not a truncated body.
#[allow(clippy::too_many_arguments)]
async fn plain_body(
    keys: &TenantKeys,
    seal: SealInfo,
    layout: Layout,
    first: u64,
    last: u64,
    start: u64,
    end: u64,
    ct: ByteStream,
) -> VResult<ByteStream> {
    let cipher = object::body_cipher_v2(keys, &seal);
    let mut body = decrypt_stream(ct, cipher, layout, first, last, start, end);
    if end - start <= BUFFERED_READ_MAX {
        let mut buf = BytesMut::with_capacity((end - start) as usize);
        while let Some(c) = body.next().await {
            match c {
                Ok(c) => buf.extend_from_slice(&c),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    return Err(VaultError::Integrity(e.to_string()));
                }
                Err(e) => return Err(VaultError::Unavailable(format!("tier read: {e}"))),
            }
        }
        let bytes = buf.freeze();
        return Ok(Box::pin(futures::stream::once(async move { Ok(bytes) })));
    }
    Ok(body)
}

/// Row as the object's own header describes it (a D-only object, or the index row after a B2 write from D).
fn row_from_head(h: &Header, s: &SealInfo, origin: i64) -> ObjRow {
    ObjRow {
        bucket: h.bucket.clone(),
        key: h.key.clone(),
        state: if h.tombstone { TOMBSTONE } else { LIVE },
        size: h.size,
        etag: h.etag.clone(),
        sha256: h.sha256.clone(),
        content_type: h.content_type.clone(),
        meta: serde_json::to_string(&h.meta).unwrap_or_else(|_| "{}".into()),
        generation: h.generation,
        kid: s.kid,
        salt: s.salt,
        hlen: s.header_sealed_len,
        ad: s.ad,
        mtime_ms: h.mtime_ms,
        origin,
    }
}

/// Result of a reconcile check (B2 against D). Nothing is deleted or copied by the check.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TierCheck {
    pub checked: u64,
    pub same: u64,
    /// Indexed rows whose B2 object exists but D has none (not replicated yet, or lost on D).
    pub missing_in_d: u64,
    /// Unreadable on one side, or another generation, SHA-256 or tombstone state.
    pub differs: u64,
    /// Indexed rows whose B2 object is missing, whatever D holds. The check walks the index only: an object
    /// on D that no row names (a stray) is not reported.
    pub missing_in_b2: u64,
    /// Of `missing_in_b2`, those where D has a copy whose header opens (a read restores B2 from it).
    pub restorable_from_d: u64,
    /// Up to the requested number of differing keys.
    pub examples: Vec<String>,
}

impl Vault {
    /// Whether the tiered flow is on (the D tier is configured).
    pub fn tiers_on(&self) -> bool {
        self.cfg.tiers_on()
    }

    /// Called by `write_object` after B2 has acknowledged a write (tombstones included): queue the
    /// replication of the current B2 object to D (P1). Tombstones go the same way.
    pub(crate) fn queue_after_b2(&self, row: &ObjRow, t: &TenantRt, tombstone: bool, ct_len: u64) -> VResult<()> {
        if !self.tiers_on() {
            return Ok(());
        }
        let u = self.unlocked()?;
        let Some(q) = u.queue.clone() else {
            return Ok(());
        };
        let name = object::store_name_v2(&t.keys, &row.bucket, &row.key);
        q.enqueue(&NewJob {
            kind: D_PUT,
            prio: P1,
            bucket: row.bucket.clone(),
            key: row.key.clone(),
            name,
            etag: if tombstone { String::new() } else { row.etag.clone() },
            size: ct_len,
            src_tier: "b2",
            stage_path: None,
        })?;
        Ok(())
    }

    /// The read of a key in the tiered flow (`replication.read_order`, default B2 then D). Returns Ok(None)
    /// when no tier holds the object (the caller decides: 404, or the legacy fallback when there is no row). A
    /// tier that is down is remembered: with no answer, that is 503, never 404.
    pub(crate) async fn get_tiered(
        &self,
        u: &Unlocked,
        b: &BucketRt,
        t: &Arc<TenantRt>,
        key: &str,
        row: Option<ObjRow>,
        range: Option<s3s::dto::Range>,
    ) -> VResult<Option<GetResult>> {
        let name = object::store_name_v2(&t.keys, &b.name, key);
        let mut down: Option<VaultError> = None;
        for tier in self.cfg.replication.read_order.clone() {
            let r = match tier.as_str() {
                "b2" => match &row {
                    Some(r) => self.read_b2(t, b, r, &name, range.clone()).await,
                    // No row: B2 is not asked (the index is the record of its contents).
                    None => continue,
                },
                "d" => match &self.d {
                    Some(_) => self.read_d(u, t, b, key, row.as_ref(), &name, range.clone()).await,
                    None => continue,
                },
                _ => continue,
            };
            match r {
                Ok(Fetch::Hit(g)) => return Ok(Some(g)),
                Ok(Fetch::Tombstone) => return Err(VaultError::NoSuchKey),
                Ok(Fetch::Miss) => {}
                Err(e @ VaultError::Unavailable(_)) => {
                    warn!(bucket = %b.name, tier = %tier, "tier unavailable: {e}");
                    down.get_or_insert(e);
                }
                // A D copy that does not open is not ours (for example a plaintext legacy object): a miss.
                Err(VaultError::Integrity(m)) if row.is_none() && tier == "d" => {
                    warn!(bucket = %b.name, "D copy without a row does not open, skipped: {m}");
                }
                Err(e) => return Err(e),
            }
        }
        match down {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }

    /// B2 first: a ranged read of the object the index row describes. A missing object is a miss.
    async fn read_b2(
        &self,
        t: &Arc<TenantRt>,
        b: &BucketRt,
        row: &ObjRow,
        name: &str,
        range: Option<s3s::dto::Range>,
    ) -> VResult<Fetch> {
        let rng = check_range(range, row.size)?;
        let (start, end) = rng.unwrap_or((0, row.size));
        let info = ObjInfo::from_row(row);
        if row.size == 0 {
            return Ok(Fetch::Hit(GetResult {
                info,
                range: rng,
                body: Box::pin(futures::stream::empty()),
            }));
        }
        let layout = layout_of(row.size, row.hlen);
        let (first, last) = layout.chunks_for(start, end);
        let span = layout.ciphertext_span(first, last);
        let seal = seal_of(row.kid, row.salt, row.hlen, row.ad);
        let full = prefixed(&b.store, name);
        let ct = match b.store.get_stream(&full, Some(span)).await {
            Ok((_, s)) => s,
            Err(RemoteError::NotFound) => return Ok(Fetch::Miss),
            Err(e) => return Err(tier_err(&b.store.label, e)),
        };
        let body = plain_body(&t.keys, seal, layout, first, last, start, end, ct).await?;
        Ok(Fetch::Hit(GetResult { info, range: rng, body }))
    }

    /// D: the whole object into one staged file (a single download). The client is served from the file, and a
    /// P0 `b2_put` job takes the same file to B2 when B2 lacks the object.
    #[allow(clippy::too_many_arguments)]
    async fn read_d(
        &self,
        u: &Unlocked,
        t: &Arc<TenantRt>,
        b: &BucketRt,
        key: &str,
        row: Option<&ObjRow>,
        name: &str,
        range: Option<s3s::dto::Range>,
    ) -> VResult<Fetch> {
        let d = self.d.clone().ok_or_else(|| VaultError::Internal(anyhow!("no D tier")))?;
        let q = u
            .queue
            .clone()
            .ok_or_else(|| VaultError::Internal(anyhow!("tiered flow: queue not open")))?;
        let full = prefixed(&d, name);
        let stage = q.new_stage_path();
        let Some(size) = stage_from(&d, &full, &stage).await? else {
            return Ok(Fetch::Miss);
        };
        let head = read_prefix(&stage, HEAD_PROBE_LEN).await?;
        let (h, seal) = match open_head(&t.keys, &head) {
            Ok(x) => x,
            Err(e) => {
                let _ = std::fs::remove_file(&stage);
                return Err(e);
            }
        };
        match verdict(&h, row) {
            Verdict::Match => {}
            Verdict::Tombstone => {
                let _ = std::fs::remove_file(&stage);
                return Ok(Fetch::Tombstone);
            }
            Verdict::Stale => {
                // D lags B2 (another generation than the row): not served.
                let _ = std::fs::remove_file(&stage);
                return Ok(Fetch::Miss);
            }
        }
        let eff = match row {
            Some(r) => r.clone(),
            None => row_from_head(&h, &seal, ORIGIN_TIERED),
        };
        let rng = check_range(range, eff.size)?;
        let (start, end) = rng.unwrap_or((0, eff.size));
        let layout = layout_of(eff.size, eff.hlen);
        let body = if eff.size == 0 {
            Box::pin(futures::stream::empty()) as ByteStream
        } else {
            let (first, last) = layout.chunks_for(start, end);
            let span = layout.ciphertext_span(first, last);
            // Handles opened before the job is queued: a finished job removes the file by its path.
            let mut serve = tokio::fs::File::open(&stage).await?;
            serve.seek(std::io::SeekFrom::Start(span.0)).await?;
            plain_body(
                &t.keys,
                seal_of(eff.kid, eff.salt, eff.hlen, eff.ad),
                layout,
                first,
                last,
                start,
                end,
                file_stream(serve, span.1 - span.0 + 1), // the span is inclusive
            )
            .await?
        };
        let job = NewJob {
            kind: B2_PUT,
            prio: P0,
            bucket: b.name.clone(),
            key: key.to_string(),
            name: name.to_string(),
            etag: h.etag.clone(),
            size,
            src_tier: "d",
            stage_path: Some(stage.clone()),
        };
        if !q.enqueue(&job)? {
            // An equal job is queued: it has its own staged file.
            let _ = std::fs::remove_file(&stage);
        }
        Ok(Fetch::Hit(GetResult {
            info: ObjInfo::from_row(&eff),
            range: rng,
            body,
        }))
    }

    /// HEAD of a key with no index row: the D copy's header, when D has one.
    pub(crate) async fn head_d(&self, t: &TenantRt, bucket: &str, key: &str) -> VResult<Option<ObjInfo>> {
        let Some(d) = self.d.clone() else {
            return Ok(None);
        };
        let name = object::store_name_v2(&t.keys, bucket, key);
        match probe_head(&t.keys, &d, &prefixed(&d, &name)).await {
            Ok(Some((h, s))) if !h.tombstone => Ok(Some(ObjInfo::from_row(&row_from_head(&h, &s, ORIGIN_TIERED)))),
            Ok(_) => Ok(None),
            Err(VaultError::Integrity(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Run one queued job (the worker's and the tests' single step).
    pub(crate) async fn run_job(&self, job: &Job) -> VResult<()> {
        let b = self.bucket(&job.bucket)?;
        match job.kind.as_str() {
            D_PUT => {
                // Copies what B2 holds now (never a queued older copy), and never deletes on D.
                let d = self.d.as_ref().ok_or_else(|| VaultError::Internal(anyhow!("no D tier")))?;
                let src_full = prefixed(&b.store, &job.name);
                let dst_full = prefixed(d, &job.name);
                let meta = match b.store.head(&src_full).await {
                    Ok(m) => m,
                    Err(RemoteError::NotFound) => return Ok(()),
                    Err(e) => return Err(tier_err(&b.store.label, e)),
                };
                match d.head(&dst_full).await {
                    Ok(dm) if dm.size == meta.size && dm.etag == meta.etag => return Ok(()),
                    Ok(_) | Err(RemoteError::NotFound) => {}
                    Err(e) => return Err(tier_err(&d.label, e)),
                }
                self.repl_throttle.acquire(meta.size).await;
                let (_, s) = b
                    .store
                    .get_stream(&src_full, None)
                    .await
                    .map_err(|e| tier_err(&b.store.label, e))?;
                self.upload(d, &dst_full, s, meta.size).await?;
                Ok(())
            }
            B2_PUT => {
                // The bytes are the D copy read earlier (staged), or read again from D when the staged file is
                // gone. Written to B2 only when B2 lacks the object and the index still names this generation.
                let d = self.d.clone().ok_or_else(|| VaultError::Internal(anyhow!("no D tier")))?;
                let path = match &job.stage_path {
                    Some(p) if p.exists() => p.clone(),
                    Some(p) => match stage_from(&d, &prefixed(&d, &job.name), p).await? {
                        Some(_) => p.clone(),
                        None => return Ok(()), // gone from D as well: nothing to write
                    },
                    None => return Err(VaultError::Internal(anyhow!("b2_put without bytes"))),
                };
                let head = read_prefix(&path, HEAD_PROBE_LEN).await?;
                let u = self.unlocked()?;
                let (_, t) = self.tenant_of(&u, &job.bucket)?;
                let (h, seal) = open_head(&t.keys, &head)?;
                let _g = self.lock_key(&job.bucket, &job.key).await;
                let row = t.index.get(&job.bucket, &job.key)?;
                match &row {
                    Some(r) if r.state == TOMBSTONE => return Ok(()),
                    Some(r) if r.generation != h.generation || r.etag != h.etag => return Ok(()),
                    _ => {}
                }
                let full_b2 = prefixed(&b.store, &job.name);
                match b.store.head(&full_b2).await {
                    Ok(_) => return Ok(()),
                    Err(RemoteError::NotFound) => {}
                    Err(e) => return Err(tier_err(&b.store.label, e)),
                }
                let len = tokio::fs::metadata(&path).await?.len();
                let f = tokio::fs::File::open(&path).await?;
                self.upload(&b.store, &full_b2, file_stream(f, len), len).await?;
                if row.is_none() {
                    // A D-only object: the index learns it from the header (as a rebuild would).
                    t.index.upsert(&row_from_head(&h, &seal, ORIGIN_TIERED))?;
                }
                info!(bucket = %job.bucket, "B2 filled from D");
                Ok(())
            }
            other => Err(VaultError::Internal(anyhow!("unknown queue job {other}"))),
        }
    }

    /// Reconcile check: compare B2 with D for every indexed row of a bucket (generation, SHA-256 and tombstone state
    /// read from the sealed headers, no body transfer). Reports; never deletes, never copies.
    pub async fn reconcile_check(&self, bucket: &str, limit: usize) -> VResult<TierCheck> {
        let u = self.unlocked()?;
        let (b, t) = self.tenant_of(&u, bucket)?;
        let d = self
            .d
            .clone()
            .ok_or_else(|| VaultError::Internal(anyhow!("reconcile: no D tier configured")))?;
        let mut rep = TierCheck::default();
        let mut after = String::new();
        loop {
            let rows = t.index.list(bucket, "", &after, 500)?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                after = r.key.clone();
                rep.checked += 1;
                let name = object::store_name_v2(&t.keys, bucket, &r.key);
                let b2h = side(&t.keys, &b.store, &prefixed(&b.store, &name)).await?;
                let dh = side(&t.keys, &d, &prefixed(&d, &name)).await?;
                let outcome = match (b2h, dh) {
                    (Side::Missing, dside) => {
                        rep.missing_in_b2 += 1;
                        if matches!(dside, Side::Ok(_)) {
                            rep.restorable_from_d += 1;
                        }
                        continue;
                    }
                    (Side::Bad, _) | (_, Side::Bad) => {
                        rep.differs += 1;
                        Some(r.key.clone())
                    }
                    (Side::Ok(_), Side::Missing) => {
                        rep.missing_in_d += 1;
                        Some(r.key.clone())
                    }
                    (Side::Ok(hb), Side::Ok(hd)) => {
                        if hb.generation == hd.generation && hb.sha256 == hd.sha256 && hb.tombstone == hd.tombstone {
                            rep.same += 1;
                            None
                        } else {
                            rep.differs += 1;
                            Some(r.key.clone())
                        }
                    }
                };
                if let Some(k) = outcome
                    && rep.examples.len() < limit
                {
                    rep.examples.push(k);
                }
            }
            if rows.len() < 500 {
                break;
            }
        }
        Ok(rep)
    }
}

/// Start the queue workers (`replication.workers`). With two or more, the first one serves P0 only.
pub fn spawn_workers(vault: Arc<Vault>) {
    let n = vault.cfg.replication.workers;
    for i in 0..n {
        tokio::spawn(worker(vault.clone(), n >= 2 && i == 0));
    }
}

async fn worker(vault: Arc<Vault>, p0_only: bool) {
    loop {
        let Ok(u) = vault.unlocked() else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let Some(q) = u.queue.clone() else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let job = match q.claim(p0_only) {
            Ok(Some(j)) => j,
            Ok(None) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            Err(e) => {
                warn!("queue claim: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // A queue error is logged and the worker goes on (`drain` returns it instead).
        match step(&vault, &q, &job).await {
            Ok(_) => {}
            Err(e) => warn!("queue: {e}"),
        }
    }
}

/// Run every ready job now, in queue order, until none is ready (tests and maintenance). Returns the number
/// of jobs that completed; a failed job waits for its backoff and is not retried here.
pub async fn drain(vault: &Vault) -> VResult<usize> {
    let u = vault.unlocked()?;
    let q = u
        .queue
        .clone()
        .ok_or_else(|| VaultError::Internal(anyhow!("tiered flow is off")))?;
    let mut done = 0;
    // Unlike the worker, a queue error (claim, complete, fail) ends the drain with that error.
    while let Some(job) = q.claim(false)? {
        if step(vault, &q, &job).await? {
            done += 1;
        }
    }
    Ok(done)
}

/// Run one claimed job, then complete it, or fail it (back off and retry later). True when it completed.
async fn step(vault: &Vault, q: &JobQueue, job: &Job) -> anyhow::Result<bool> {
    match vault.run_job(job).await {
        Ok(()) => {
            q.complete(job)?;
            Ok(true)
        }
        Err(e) => {
            warn!(job = job.id, kind = %job.kind, "queue job failed, retried later: {e}");
            q.fail(job, &e.to_string())?;
            Ok(false)
        }
    }
}
