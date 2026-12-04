//! The tiered flow: reads go to B2 and then D; the queue copies between them.
//!
//! One SQLite database (`[replication] queue_db`, encrypted under the master's system key, because the rows
//! hold object names) holds every pending job. Two priorities: P0 for B2 writes from a D read (`b2_put`) and
//! P1 for B2 to D replication (`d_put`, tombstones included). A job is identified by its dedupe key (kind, bucket, key, ETag),
//! so one object is queued once. Rows survive a restart: a job that was running when the process stopped is
//! pending again on the next start. Ciphertext staged for a B2 write from a D read lives in `stage_dir` and is referenced
//! by its row; the staging file is removed when the job completes.
//!
//! Schema (`jobs`):
//!
//! ```sql
//! CREATE TABLE jobs (
//!   id          INTEGER PRIMARY KEY AUTOINCREMENT,
//!   kind        TEXT    NOT NULL CHECK (kind IN ('b2_put', 'd_put')),
//!   prio        INTEGER NOT NULL CHECK (prio IN (0, 1)),   -- 0 = P0, 1 = P1
//!   dedupe      TEXT    NOT NULL UNIQUE,                   -- kind, bucket, key, etag
//!   bucket      TEXT    NOT NULL,
//!   key         TEXT    NOT NULL,
//!   name        TEXT    NOT NULL,                          -- object name without the tier prefix
//!   etag        TEXT    NOT NULL,
//!   size        INTEGER NOT NULL,                          -- ciphertext bytes
//!   src_tier    TEXT    NOT NULL CHECK (src_tier IN ('b2', 'd')),  -- where the bytes come from if not staged
//!   stage_path  TEXT,                                      -- staged ciphertext (b2_put), or NULL
//!   state       TEXT    NOT NULL CHECK (state IN ('pending', 'running')),
//!   attempts    INTEGER NOT NULL DEFAULT 0,
//!   next_at     INTEGER NOT NULL,                          -- unix ms, earliest retry
//!   last_error  TEXT,
//!   created_ms  INTEGER NOT NULL
//! );
//! CREATE INDEX jobs_claim ON jobs (state, prio, next_at, id);
//! ```

use crate::index::open_connection;
use crate::vault::now_ms;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const P0: i64 = 0;
pub const P1: i64 = 1;

/// A job kind: a write to B2 from a D read (P0), or a replication of B2 to D (P1).
pub const B2_PUT: &str = "b2_put";
pub const D_PUT: &str = "d_put";

/// A job to enqueue.
#[derive(Debug, Clone)]
pub struct NewJob {
    pub kind: &'static str,
    pub prio: i64,
    pub bucket: String,
    pub key: String,
    pub name: String,
    pub etag: String,
    pub size: u64,
    pub src_tier: &'static str,
    pub stage_path: Option<PathBuf>,
}

/// A claimed job.
#[derive(Debug, Clone)]
pub struct Job {
    pub id: i64,
    pub kind: String,
    pub prio: i64,
    pub bucket: String,
    pub key: String,
    pub name: String,
    pub etag: String,
    pub size: u64,
    pub src_tier: String,
    pub stage_path: Option<PathBuf>,
    pub attempts: i64,
}

/// Queue totals (for status and tests).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub p0: u64,
    pub p1: u64,
    pub running: u64,
}

pub struct JobQueue {
    conn: Mutex<Connection>,
    pub stage_dir: PathBuf,
}

impl JobQueue {
    /// Open (or create) the queue. Jobs left `running` by a stopped process become pending again. Staged
    /// files no row refers to (a crash between staging and enqueue) are removed.
    pub fn open(path: &Path, key: &[u8; 32], stage_dir: &Path) -> Result<JobQueue> {
        let conn = open_connection(path, Some(key))?;
        conn.execute_batch(SCHEMA).context("queue schema")?;
        conn.execute("UPDATE jobs SET state = 'pending' WHERE state = 'running'", [])?;
        std::fs::create_dir_all(stage_dir)?;
        let q = JobQueue {
            conn: Mutex::new(conn),
            stage_dir: stage_dir.to_path_buf(),
        };
        q.remove_orphans()?;
        Ok(q)
    }

    fn remove_orphans(&self) -> Result<()> {
        let referenced: HashSet<PathBuf> = {
            let c = self.conn.lock().unwrap();
            let mut st = c.prepare("SELECT stage_path FROM jobs WHERE stage_path IS NOT NULL")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            rows.map(|p| p.map(PathBuf::from)).collect::<rusqlite::Result<_>>()?
        };
        for e in std::fs::read_dir(&self.stage_dir)?.flatten() {
            if !referenced.contains(&e.path()) {
                let _ = std::fs::remove_file(e.path());
            }
        }
        Ok(())
    }

    /// A fresh staging path in `stage_dir`.
    pub fn new_stage_path(&self) -> PathBuf {
        use rand::RngCore;
        let mut b = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut b);
        self.stage_dir.join(format!("{}.ct", hex::encode(b)))
    }

    fn dedupe(j: &NewJob) -> String {
        format!("{}\x1f{}\x1f{}\x1f{}", j.kind, j.bucket, j.key, j.etag)
    }

    /// Queue a job. Returns false when a job with the same dedupe key already waits or runs; its priority
    /// is raised to the new one when that is higher (P0 over P1). The caller then removes its staged file.
    pub fn enqueue(&self, j: &NewJob) -> Result<bool> {
        let c = self.conn.lock().unwrap();
        let dedupe = Self::dedupe(j);
        let n = c.execute(
            "INSERT OR IGNORE INTO jobs (kind, prio, dedupe, bucket, key, name, etag, size, src_tier,
                                         stage_path, state, attempts, next_at, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'pending', 0, ?11, ?11)",
            params![
                j.kind,
                j.prio,
                dedupe,
                j.bucket,
                j.key,
                j.name,
                j.etag,
                j.size as i64,
                j.src_tier,
                j.stage_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
                now_ms(),
            ],
        )?;
        if n == 0 {
            c.execute(
                "UPDATE jobs SET prio = MIN(prio, ?1) WHERE dedupe = ?2",
                params![j.prio, dedupe],
            )?;
        }
        Ok(n == 1)
    }

    /// Take the next ready job: P0 first, then P1, oldest first. `p0_only` serves P0 jobs alone.
    pub fn claim(&self, p0_only: bool) -> Result<Option<Job>> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction()?;
        let sql_filter = if p0_only { "AND prio = 0" } else { "" };
        let sql = format!(
            "SELECT id, kind, prio, bucket, key, name, etag, size, src_tier, stage_path, attempts
             FROM jobs WHERE state = 'pending' AND next_at <= ?1 {sql_filter}
             ORDER BY prio, id LIMIT 1"
        );
        let job = tx
            .query_row(&sql, params![now_ms()], |r| {
                Ok(Job {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    prio: r.get(2)?,
                    bucket: r.get(3)?,
                    key: r.get(4)?,
                    name: r.get(5)?,
                    etag: r.get(6)?,
                    size: r.get::<_, i64>(7)? as u64,
                    src_tier: r.get(8)?,
                    stage_path: r.get::<_, Option<String>>(9)?.map(PathBuf::from),
                    attempts: r.get(10)?,
                })
            })
            .optional()?;
        if let Some(j) = &job {
            tx.execute("UPDATE jobs SET state = 'running' WHERE id = ?1", params![j.id])?;
        }
        tx.commit()?;
        Ok(job)
    }

    /// A finished job leaves the queue; its staged file goes with it.
    pub fn complete(&self, job: &Job) -> Result<()> {
        self.conn
            .lock()
            .unwrap()
            .execute("DELETE FROM jobs WHERE id = ?1", params![job.id])?;
        if let Some(p) = &job.stage_path {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }

    /// A failed job waits `backoff_ms` (doubling per attempt, capped at one minute) and stays queued.
    pub fn fail(&self, job: &Job, err: &str) -> Result<()> {
        let attempts = job.attempts + 1;
        let backoff = (1000u64 << attempts.min(6)).min(60_000) as i64;
        self.conn.lock().unwrap().execute(
            "UPDATE jobs SET state = 'pending', attempts = ?1, next_at = ?2, last_error = ?3 WHERE id = ?4",
            params![attempts, now_ms() + backoff, err, job.id],
        )?;
        Ok(())
    }

    pub fn counts(&self) -> Result<Counts> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT prio, state, count(*) FROM jobs GROUP BY prio, state")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
        let mut out = Counts::default();
        for r in rows {
            let (prio, state, n) = r?;
            if state == "running" {
                out.running += n as u64;
            } else if prio == P0 {
                out.p0 += n as u64;
            } else {
                out.p1 += n as u64;
            }
        }
        Ok(out)
    }

    /// All queued jobs, oldest first (status and tests).
    pub fn all(&self) -> Result<Vec<Job>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare(
            "SELECT id, kind, prio, bucket, key, name, etag, size, src_tier, stage_path, attempts
             FROM jobs ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(Job {
                id: r.get(0)?,
                kind: r.get(1)?,
                prio: r.get(2)?,
                bucket: r.get(3)?,
                key: r.get(4)?,
                name: r.get(5)?,
                etag: r.get(6)?,
                size: r.get::<_, i64>(7)? as u64,
                src_tier: r.get(8)?,
                stage_path: r.get::<_, Option<String>>(9)?.map(PathBuf::from),
                attempts: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS jobs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  kind        TEXT    NOT NULL CHECK (kind IN ('b2_put', 'd_put')),
  prio        INTEGER NOT NULL CHECK (prio IN (0, 1)),
  dedupe      TEXT    NOT NULL UNIQUE,
  bucket      TEXT    NOT NULL,
  key         TEXT    NOT NULL,
  name        TEXT    NOT NULL,
  etag        TEXT    NOT NULL,
  size        INTEGER NOT NULL,
  src_tier    TEXT    NOT NULL CHECK (src_tier IN ('b2', 'd')),
  stage_path  TEXT,
  state       TEXT    NOT NULL CHECK (state IN ('pending', 'running')),
  attempts    INTEGER NOT NULL DEFAULT 0,
  next_at     INTEGER NOT NULL,
  last_error  TEXT,
  created_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_claim ON jobs (state, prio, next_at, id);
";
