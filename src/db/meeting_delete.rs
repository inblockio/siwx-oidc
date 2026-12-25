//! The job of erasing one meeting room. It lives in Redis so that it survives a restart.
//!
//! | Key | Holds |
//! |---|---|
//! | `meeting:delete:job/{sha256(room_id)}` | HASH: `id` (random, per job), `room_id`, `caller` (username), `creator` (Matrix user id), `state`, `leave_asked`, `empty_since`, `purge_id`, `tries`, `created_at`, `changed_at` |
//! | `meeting:delete:due` | ZSET `sha -> when the worker looks next`, unfinished jobs only |
//! | `meeting:delete:by_caller/{username}` | SET of the sha of this person's jobs |
//! | `meeting:delete:lease/{sha}` | the worker's owner token, with a `PX` lifetime |
//! | `meeting:delete:rate/{username}/{hour}`, `meeting:delete:rate-all/{hour}` | new jobs in one hour of Redis `TIME` |
//! | `meeting:delete:stuck/{job id}` | set for the hour after the worker warned about this job |
//!
//! States: `asked` to `closing` (with `leave_asked`, before the first call to Synapse) to
//! `erased`, or `asked` to `refused`. An unfinished job has no time limit; a finished one
//! stays 7 days. Every change is one script that checks the state it expects, on Redis
//! `TIME`. The scripts build keys from prefixes in `ARGV`, which fits the single Redis
//! this service runs against. The room id is in the job and in no log.

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use bb8_redis::redis::{cmd, FromRedisValue};
use sha2::{Digest, Sha256};
use tracing::warn;

use super::RedisClient;

pub const DUE_KEY: &str = "meeting:delete:due";
const JOB_PREFIX: &str = "meeting:delete:job/";
const BY_CALLER_PREFIX: &str = "meeting:delete:by_caller/";
const LEASE_PREFIX: &str = "meeting:delete:lease/";

/// The worker leaves a new job to the request that made it for this long.
pub const ASKED_GRACE_SECS: u64 = 120;
/// How long a claim holds.
pub const LEASE_MS: u64 = 120_000;
/// How long an erased or refused job is kept.
pub const FINISHED_TTL_SECS: u64 = 7 * 24 * 3600;
/// Backoff after a failure, as in the guest reaper: `min(base * 2^(n-1), cap)`.
pub const BACKOFF_BASE_SECS: u64 = 15;
pub const BACKOFF_CAP_SECS: u64 = 900;
/// How many due entries one claim looks at.
const CLAIM_SCAN: usize = 256;

fn sha(room_id: &str) -> String {
    hex::encode(Sha256::digest(room_id))
}
pub fn job_key(room_id: &str) -> String {
    format!("{JOB_PREFIX}{}", sha(room_id))
}
pub fn lease_key(room_id: &str) -> String {
    format!("{LEASE_PREFIX}{}", sha(room_id))
}
pub fn by_caller_key(username: &str) -> String {
    format!("{BY_CALLER_PREFIX}{username}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Asked,
    Closing,
    Erased,
    Refused,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Asked => "asked",
            JobState::Closing => "closing",
            JobState::Erased => "erased",
            JobState::Refused => "refused",
        }
    }
}

/// One job as Redis holds it. The fields are private: a job comes only from Redis, so
/// `leave_asked` cannot be made up.
#[derive(Clone, PartialEq, Eq)]
pub struct Job {
    id: String,
    room_id: String,
    caller: String,
    creator: String,
    state: JobState,
    leave_asked: bool,
    empty_since: Option<i64>,
    purge_id: Option<String>,
    tries: u64,
    created_at: i64,
    changed_at: i64,
}

/// Without the room id, so that a logged job does not name it.
impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("state", &self.state)
            .field("leave_asked", &self.leave_asked)
            .field("tries", &self.tries)
            .finish_non_exhaustive()
    }
}

impl Job {
    /// Random per job: a later job of the same room has another.
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn room_id(&self) -> &str {
        &self.room_id
    }
    /// The username of who asked.
    pub fn caller(&self) -> &str {
        &self.caller
    }
    /// The Matrix user id of who made the room.
    pub fn creator(&self) -> &str {
        &self.creator
    }
    pub fn state(&self) -> JobState {
        self.state
    }
    pub fn leave_asked(&self) -> bool {
        self.leave_asked
    }
    /// Since when nobody local is joined (Redis time, seconds).
    pub fn empty_since(&self) -> Option<i64> {
        self.empty_since
    }
    /// The delete task of the last purge.
    pub fn purge_id(&self) -> Option<&str> {
        self.purge_id.as_deref()
    }
    /// How many failures so far.
    pub fn tries(&self) -> u64 {
        self.tries
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }
    pub fn changed_at(&self) -> i64 {
        self.changed_at
    }

    fn from_hash(mut h: HashMap<String, String>) -> Result<Self> {
        let state = match h.get("state").map(String::as_str) {
            Some("asked") => JobState::Asked,
            Some("closing") => JobState::Closing,
            Some("erased") => JobState::Erased,
            Some("refused") => JobState::Refused,
            _ => return Err(anyhow!("meeting delete job: unknown state")),
        };
        let mut text = |field: &str| {
            h.remove(field)
                .ok_or_else(|| anyhow!("meeting delete job: no {field}"))
        };
        let id = text("id")?;
        let room_id = text("room_id")?;
        let caller = text("caller")?;
        let creator = text("creator")?;
        let number = |v: String| v.parse::<i64>().context("meeting delete job: not a number");
        let created_at = number(text("created_at")?)?;
        let changed_at = number(text("changed_at")?)?;
        Ok(Self {
            id,
            room_id,
            caller,
            creator,
            state,
            leave_asked: h.contains_key("leave_asked"),
            empty_since: h.remove("empty_since").map(number).transpose()?,
            purge_id: h.remove("purge_id"),
            tries: h
                .remove("tries")
                .map(number)
                .transpose()?
                .map_or(0, |n| n.max(0) as u64),
            created_at,
            changed_at,
        })
    }
}

/// What a request puts in.
pub struct NewJob<'a> {
    pub room_id: &'a str,
    /// The username of who asks.
    pub caller: &'a str,
    /// The Matrix user id of who made the room.
    pub creator: &'a str,
}

/// What [`create`] found.
#[derive(Debug)]
pub enum Created {
    New(Job),
    /// A job that is not refused stands already; nothing was written.
    Standing(Job),
}

/// `KEYS`: 1 job, 2 due set, 3 the caller's set. `ARGV`: 1 sha, 2 room id, 3 caller,
/// 4 creator, 5 grace seconds, 6 caller-set prefix, 7 job id. Writes only if there is no job or a
/// refused one. Returns `{1 if written, the job that stands}`.
const CREATE: &str = r#"
local state = redis.call('HGET', KEYS[1], 'state')
if state and state ~= 'refused' then return {0, redis.call('HGETALL', KEYS[1])} end
local old = redis.call('HGET', KEYS[1], 'caller')
if old then redis.call('SREM', ARGV[6] .. old, ARGV[1]) end
local now = tonumber(redis.call('TIME')[1])
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'id', ARGV[7], 'room_id', ARGV[2], 'caller', ARGV[3], 'creator', ARGV[4],
  'state', 'asked', 'created_at', now, 'changed_at', now)
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[5]), ARGV[1])
redis.call('SADD', KEYS[3], ARGV[1])
return {1, redis.call('HGETALL', KEYS[1])}
"#;

/// `KEYS`: 1 job, 2 due set. `ARGV`: 1 sha, 2 job id. Only over `asked` and only its own
/// job: a request that comes late revives no refused job and touches no newer one.
const MARK_ASKED: &str = r#"
if redis.call('HGET', KEYS[1], 'state') ~= 'asked' then return 0 end
if redis.call('HGET', KEYS[1], 'id') ~= ARGV[2] then return 0 end
local now = tonumber(redis.call('TIME')[1])
redis.call('HSET', KEYS[1], 'state', 'closing', 'leave_asked', '1', 'changed_at', now)
redis.call('ZADD', KEYS[2], now, ARGV[1])
return 1
"#;

/// End a job. `KEYS`: 1 job, 2 due set, 3 lease. `ARGV`: 1 sha, 2 the state it must be
/// in, 3 the state it gets, 4 seconds it is kept, 5 the job id it must have, empty for
/// any. A job with `leave_asked` is never refused.
const END: &str = r#"
if redis.call('HGET', KEYS[1], 'state') ~= ARGV[2] then return 0 end
if ARGV[5] ~= '' and redis.call('HGET', KEYS[1], 'id') ~= ARGV[5] then return 0 end
if ARGV[3] == 'refused' and redis.call('HEXISTS', KEYS[1], 'leave_asked') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'state', ARGV[3], 'changed_at', redis.call('TIME')[1])
redis.call('EXPIRE', KEYS[1], ARGV[4])
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('DEL', KEYS[3])
return 1
"#;

/// `KEYS`: 1 job. `ARGV`: 1 `1` if nobody local is joined. Returns for how many seconds
/// the room has been empty, or -1.
const NOTE_EMPTY: &str = r#"
if redis.call('HGET', KEYS[1], 'state') ~= 'closing' then return -1 end
if ARGV[1] ~= '1' then
  redis.call('HDEL', KEYS[1], 'empty_since')
  return -1
end
local now = tonumber(redis.call('TIME')[1])
redis.call('HSETNX', KEYS[1], 'empty_since', now)
return math.max(0, now - tonumber(redis.call('HGET', KEYS[1], 'empty_since')))
"#;

/// `KEYS`: 1 job. `ARGV`: 1 delete id.
const NOTE_PURGE: &str = r#"
if redis.call('HGET', KEYS[1], 'state') ~= 'closing' then return 0 end
redis.call('HSET', KEYS[1], 'purge_id', ARGV[1])
return 1
"#;

/// `KEYS`: 1 due set. `ARGV`: 1 owner, 2 lease ms, 3 batch, 4 how many due entries to
/// look at, 5 lease prefix, 6 job prefix. A leased entry is skipped; an entry without an
/// unfinished job is dropped. Returns the claimed jobs.
const CLAIM_DUE: &str = r#"
local now = tonumber(redis.call('TIME')[1])
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, tonumber(ARGV[4]))
local out = {}
for _, id in ipairs(due) do
  if #out >= tonumber(ARGV[3]) then break end
  local job = ARGV[6] .. id
  local state = redis.call('HGET', job, 'state')
  if state ~= 'asked' and state ~= 'closing' then
    redis.call('ZREM', KEYS[1], id)
  elseif redis.call('SET', ARGV[5] .. id, ARGV[1], 'NX', 'PX', ARGV[2]) then
    out[#out + 1] = redis.call('HGETALL', job)
  end
end
return out
"#;

/// Give a lease back. `KEYS`: 1 lease. `ARGV`: 1 owner.
const RELEASE: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"#;

/// `KEYS`: 1 lease, 2 due set. `ARGV`: 1 owner, 2 sha, 3 seconds. `XX`: a finished job
/// does not come back into the due set.
const DEFER: &str = r#"
local now = tonumber(redis.call('TIME')[1])
redis.call('ZADD', KEYS[2], 'XX', now + tonumber(ARGV[3]), ARGV[2])
if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) end
return 1
"#;

/// A failed step. `KEYS`: 1 lease, 2 due set, 3 job. `ARGV`: 1 owner, 2 sha, 3 base
/// seconds, 4 cap seconds. Returns `{tries, delay}`, `{0, 0}` for a finished job.
const FAILED: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) end
local state = redis.call('HGET', KEYS[3], 'state')
if state ~= 'asked' and state ~= 'closing' then return {0, 0} end
local n = redis.call('HINCRBY', KEYS[3], 'tries', 1)
local delay = math.min(tonumber(ARGV[3]) * (2 ^ (math.min(n, 30) - 1)), tonumber(ARGV[4]))
redis.call('ZADD', KEYS[2], 'XX', tonumber(redis.call('TIME')[1]) + delay, ARGV[2])
return {n, delay}
"#;

/// `KEYS`: 1 the caller's set. `ARGV`: 1 job prefix, 2 caller. Entries whose job is gone
/// (or is somebody else's now) are dropped.
const BY_CALLER: &str = r#"
local out = {}
for _, id in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  if redis.call('HGET', ARGV[1] .. id, 'caller') == ARGV[2] then
    out[#out + 1] = redis.call('HGETALL', ARGV[1] .. id)
  else
    redis.call('SREM', KEYS[1], id)
  end
end
return out
"#;

/// New jobs an hour, per person and for the whole server.
pub const NEW_PER_CALLER_HOUR: u64 = 20;
pub const NEW_PER_SERVER_HOUR: u64 = 60;
/// The server-wide counter of new jobs: the key of one hour is this and the hour.
pub const RATE_ALL_KEY: &str = "meeting:delete:rate-all/";

/// The person's counter, likewise without its hour.
pub fn rate_key(username: &str) -> String {
    format!("meeting:delete:rate/{username}/")
}

/// `KEYS`: the person's counter, the server's, both without the hour. `ARGV`: their
/// limits. One key per hour of Redis `TIME`, as the invite quota has it. Returns
/// `{1, hour}` after counting one in both, or `{0, seconds}` to the next full hour.
const TAKE_SLOT: &str = r#"
local now = tonumber(redis.call('TIME')[1])
local hour = math.floor(now / 3600)
for i = 1, 2 do
  if tonumber(redis.call('GET', KEYS[i] .. hour) or '0') >= tonumber(ARGV[i]) then
    return {0, math.max((hour + 1) * 3600 - now, 1)}
  end
end
for i = 1, 2 do
  local key = KEYS[i] .. hour
  redis.call('INCR', key)
  if redis.call('TTL', key) < 0 then redis.call('EXPIRE', key, 3600) end
end
return {1, hour}
"#;

/// `KEYS`: as above. `ARGV`: the hour the slot was counted in.
const RETURN_SLOT: &str = r#"
for i = 1, 2 do
  local key = KEYS[i] .. ARGV[1]
  if tonumber(redis.call('GET', key) or '0') > 0 then redis.call('DECR', key) end
end
return 1
"#;

/// What [`take_slot`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Counted, in this hour.
    Taken(u64),
    /// Over a limit and nothing counted: to be asked again after so many seconds.
    Wait(u64),
}

/// Count one new job of `username` before it is made.
pub async fn take_slot(db: &RedisClient, username: &str) -> Result<Slot> {
    let (taken, n): (u64, u64) = eval(
        db,
        TAKE_SLOT,
        &[&rate_key(username), RATE_ALL_KEY],
        &[
            &NEW_PER_CALLER_HOUR.to_string(),
            &NEW_PER_SERVER_HOUR.to_string(),
        ],
    )
    .await?;
    Ok(if taken == 1 {
        Slot::Taken(n)
    } else {
        Slot::Wait(n)
    })
}

/// Give back the slot counted in `hour`: no new job came of it.
pub async fn return_slot(db: &RedisClient, username: &str, hour: u64) -> Result<()> {
    let keys = [&rate_key(username), RATE_ALL_KEY];
    eval(db, RETURN_SLOT, &keys, &[&hour.to_string()]).await
}

/// Run one script.
async fn eval<T: FromRedisValue>(
    db: &RedisClient,
    script: &str,
    keys: &[&str],
    args: &[&str],
) -> Result<T> {
    let mut conn = db
        .pool
        .get()
        .await
        .map_err(|e| anyhow!("Redis pool: {e}"))?;
    cmd("EVAL")
        .arg(script)
        .arg(keys.len())
        .arg(keys)
        .arg(args)
        .query_async(&mut *conn)
        .await
        .map_err(|e| anyhow!("meeting delete job: {e}"))
}

/// An unreadable job is logged and left out, so that it holds up no other.
fn jobs(hashes: Vec<HashMap<String, String>>) -> Vec<Job> {
    let read = |h: HashMap<String, String>| {
        let id = h.get("id").cloned().unwrap_or_default();
        Job::from_hash(h)
            .map_err(|e| warn!(job = %id, error = %e, "meeting delete: a job cannot be read"))
            .ok()
    };
    hashes.into_iter().filter_map(read).collect()
}

/// Write a new job in `asked`, unless one stands that is not refused.
pub async fn create(db: &RedisClient, new: &NewJob<'_>) -> Result<Created> {
    let (written, hash): (u8, HashMap<String, String>) = eval(
        db,
        CREATE,
        &[&job_key(new.room_id), DUE_KEY, &by_caller_key(new.caller)],
        &[
            &sha(new.room_id),
            new.room_id,
            new.caller,
            new.creator,
            &ASKED_GRACE_SECS.to_string(),
            BY_CALLER_PREFIX,
            &uuid::Uuid::new_v4().simple().to_string(),
        ],
    )
    .await?;
    let job = Job::from_hash(hash)?;
    Ok(if written == 1 {
        Created::New(job)
    } else {
        Created::Standing(job)
    })
}

/// The room's job, if there is one.
pub async fn get(db: &RedisClient, room_id: &str) -> Result<Option<Job>> {
    let mut conn = db
        .pool
        .get()
        .await
        .map_err(|e| anyhow!("Redis pool: {e}"))?;
    let hash: HashMap<String, String> = cmd("HGETALL")
        .arg(job_key(room_id))
        .query_async(&mut *conn)
        .await
        .map_err(|e| anyhow!("meeting delete job: {e}"))?;
    if hash.is_empty() {
        return Ok(None);
    }
    Job::from_hash(hash).map(Some)
}

/// `asked` to `closing`, with `leave_asked`. Call it before the first call to Synapse,
/// and call Synapse only on `true`. `false` also when the job that stands is not `job_id`.
pub async fn mark_asked(db: &RedisClient, room_id: &str, job_id: &str) -> Result<bool> {
    eval(
        db,
        MARK_ASKED,
        &[&job_key(room_id), DUE_KEY],
        &[&sha(room_id), job_id],
    )
    .await
}

async fn end(
    db: &RedisClient,
    room_id: &str,
    from: JobState,
    to: JobState,
    job_id: &str,
) -> Result<bool> {
    eval(
        db,
        END,
        &[&job_key(room_id), DUE_KEY, &lease_key(room_id)],
        &[
            &sha(room_id),
            from.as_str(),
            to.as_str(),
            &FINISHED_TTL_SECS.to_string(),
            job_id,
        ],
    )
    .await
}

/// `asked` to `refused` for the job `job_id`. Never once `leave_asked` stands.
pub async fn refuse(db: &RedisClient, room_id: &str, job_id: &str) -> Result<bool> {
    end(db, room_id, JobState::Asked, JobState::Refused, job_id).await
}

/// `closing` to `erased`.
pub async fn finish(db: &RedisClient, room_id: &str) -> Result<bool> {
    end(db, room_id, JobState::Closing, JobState::Erased, "").await
}

/// Note whether anybody local is joined, for a `closing` job: the first "nobody" sets
/// `empty_since`, later ones keep it, "somebody" clears it. Returns for how many seconds
/// the room has been empty.
pub async fn note_empty(db: &RedisClient, room_id: &str, nobody: bool) -> Result<Option<u64>> {
    let secs: i64 = eval(
        db,
        NOTE_EMPTY,
        &[&job_key(room_id)],
        &[if nobody { "1" } else { "0" }],
    )
    .await?;
    Ok(u64::try_from(secs).ok())
}

/// Keep the delete task of a purge, for a `closing` job.
pub async fn note_purge(db: &RedisClient, room_id: &str, delete_id: &str) -> Result<bool> {
    eval(db, NOTE_PURGE, &[&job_key(room_id)], &[delete_id]).await
}

/// Lease up to `batch` due jobs for `owner`, for [`LEASE_MS`].
pub async fn claim_due(db: &RedisClient, owner: &str, batch: usize) -> Result<Vec<Job>> {
    Ok(jobs(
        eval(
            db,
            CLAIM_DUE,
            &[DUE_KEY],
            &[
                owner,
                &LEASE_MS.to_string(),
                &batch.to_string(),
                &CLAIM_SCAN.to_string(),
                LEASE_PREFIX,
                JOB_PREFIX,
            ],
        )
        .await?,
    ))
}

/// Give the lease back; the job stays due.
pub async fn release(db: &RedisClient, room_id: &str, owner: &str) -> Result<()> {
    eval(db, RELEASE, &[&lease_key(room_id)], &[owner]).await
}

/// Look again in `secs` seconds, without counting a failure, and give the lease back.
pub async fn defer(db: &RedisClient, room_id: &str, owner: &str, secs: u64) -> Result<()> {
    eval(
        db,
        DEFER,
        &[&lease_key(room_id), DUE_KEY],
        &[owner, &sha(room_id), &secs.to_string()],
    )
    .await
}

/// Count a failed step, back off and give the lease back. Returns `(tries, delay secs)`.
pub async fn failed(db: &RedisClient, room_id: &str, owner: &str) -> Result<(u64, u64)> {
    eval(
        db,
        FAILED,
        &[&lease_key(room_id), DUE_KEY, &job_key(room_id)],
        &[
            owner,
            &sha(room_id),
            &BACKOFF_BASE_SECS.to_string(),
            &BACKOFF_CAP_SECS.to_string(),
        ],
    )
    .await
}

/// This person's jobs, newest first: the unfinished ones and those finished in the last
/// 7 days.
pub async fn by_caller(db: &RedisClient, username: &str) -> Result<Vec<Job>> {
    let mut found = jobs(
        eval(
            db,
            BY_CALLER,
            &[&by_caller_key(username)],
            &[JOB_PREFIX, username],
        )
        .await?,
    );
    found.sort_by_key(|j| std::cmp::Reverse(j.created_at));
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests share the due set, so they take turns.
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct Env {
        db: RedisClient,
        room: String,
        caller: String,
        _turn: tokio::sync::MutexGuard<'static, ()>,
    }

    async fn env() -> Option<Env> {
        let turn = TURN.lock().await;
        let db = crate::test_support::redis().await?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let env = Env {
            db,
            room: format!("!{id}:example.org"),
            caller: format!("u{id}"),
            _turn: turn,
        };
        raw::<()>(&env.db, &["DEL", DUE_KEY]).await;
        Some(env)
    }

    async fn raw<T: FromRedisValue>(db: &RedisClient, parts: &[&str]) -> T {
        let mut conn = db.pool.get().await.unwrap();
        cmd(parts[0])
            .arg(&parts[1..])
            .query_async(&mut *conn)
            .await
            .unwrap()
    }

    async fn now(db: &RedisClient) -> i64 {
        let (secs, _): (String, String) = raw(db, &["TIME"]).await;
        secs.parse().unwrap()
    }

    impl Env {
        fn new_job(&self) -> NewJob<'_> {
            NewJob {
                room_id: &self.room,
                caller: &self.caller,
                creator: "@host:example.org",
            }
        }
        async fn create(&self) -> Created {
            create(&self.db, &self.new_job()).await.unwrap()
        }
        async fn closing(&self) {
            self.create().await;
            assert!(mark_asked(&self.db, &self.room, &self.id().await)
                .await
                .unwrap());
        }
        /// The id of the job that stands, empty if none does.
        async fn id(&self) -> String {
            let job = get(&self.db, &self.room).await.unwrap();
            job.map_or_else(String::new, |j| j.id().to_string())
        }
        async fn job(&self) -> Job {
            get(&self.db, &self.room).await.unwrap().expect("a job")
        }
        async fn ttl(&self) -> i64 {
            raw(&self.db, &["TTL", &job_key(&self.room)]).await
        }
        async fn due_at(&self) -> Option<i64> {
            raw(&self.db, &["ZSCORE", DUE_KEY, &sha(&self.room)]).await
        }
        async fn make_due(&self) {
            raw::<()>(&self.db, &["ZADD", DUE_KEY, "0", &sha(&self.room)]).await;
        }
        /// The claimed jobs of this test's room.
        async fn claim(&self, owner: &str) -> usize {
            claim_due(&self.db, owner, 16)
                .await
                .unwrap()
                .iter()
                .filter(|j| j.room_id() == self.room)
                .count()
        }
    }

    #[tokio::test]
    async fn one_unreadable_job_holds_up_no_other() {
        let Some(mut e) = env().await else { return };
        e.closing().await;
        e.make_due().await;
        raw::<()>(&e.db, &["HDEL", &job_key(&e.room), "created_at"]).await;
        let good = format!("!good{}", e.room);
        let broken = std::mem::replace(&mut e.room, good);
        e.closing().await;
        e.make_due().await;
        assert_eq!(e.claim("one").await, 1);
        let mine = by_caller(&e.db, &e.caller).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].room_id(), e.room);
        let due: Option<i64> = raw(&e.db, &["ZSCORE", DUE_KEY, &sha(&broken)]).await;
        assert!(due.is_some(), "kept for whoever repairs it");
    }

    #[tokio::test]
    async fn a_returned_slot_is_taken_from_its_own_hour_only() {
        let Some(e) = env().await else { return };
        let Slot::Taken(hour) = take_slot(&e.db, &e.caller).await.unwrap() else {
            panic!("over a limit");
        };
        let prefixes = [rate_key(&e.caller), RATE_ALL_KEY.to_string()];
        let of = |hour: u64| prefixes.clone().map(|p| format!("{p}{hour}"));
        // The hour is over: its counters are gone, a neighbouring one has counted one.
        for key in of(hour) {
            assert_eq!(raw::<u64>(&e.db, &["DEL", &key]).await, 1, "{key}");
        }
        for key in of(hour + 1) {
            raw::<()>(&e.db, &["SET", &key, "1"]).await;
        }
        return_slot(&e.db, &e.caller, hour).await.unwrap();
        for key in of(hour + 1) {
            let n: u64 = raw(&e.db, &["GET", &key]).await;
            assert_eq!(n, 1, "the other hour's count: {key}");
            raw::<()>(&e.db, &["DEL", &key]).await;
        }
        for key in of(hour) {
            let n: u64 = raw(&e.db, &["EXISTS", &key]).await;
            assert_eq!(n, 0, "no key comes into being: {key}");
        }
    }

    #[tokio::test]
    async fn create_writes_an_asked_job_once() {
        let Some(e) = env().await else { return };
        let Created::New(job) = e.create().await else {
            panic!("the first is new");
        };
        assert_eq!(job.state(), JobState::Asked);
        assert_eq!(job.room_id(), e.room);
        assert_eq!(job.caller(), e.caller);
        assert_eq!(job.creator(), "@host:example.org");
        assert!(!job.leave_asked());
        assert_eq!(
            (job.empty_since(), job.purge_id(), job.tries()),
            (None, None, 0)
        );
        assert!((now(&e.db).await - job.created_at()).abs() <= 2);
        let Created::Standing(again) = e.create().await else {
            panic!("the second stands");
        };
        assert_eq!(again, job);
        assert!(!format!("{job:?}").contains(&e.room), "no room id in a log");
    }

    #[tokio::test]
    async fn twenty_creates_at_once_give_one_job() {
        let Some(e) = env().await else { return };
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (db, room, caller) = (e.db.clone(), e.room.clone(), e.caller.clone());
            set.spawn(async move {
                let new = NewJob {
                    room_id: &room,
                    caller: &caller,
                    creator: "@host:example.org",
                };
                create(&db, &new).await.unwrap()
            });
        }
        let results = set.join_all().await;
        let new = results
            .iter()
            .filter(|r| matches!(r, Created::New(_)))
            .count();
        assert_eq!((results.len(), new), (20, 1));
    }

    #[tokio::test]
    async fn only_a_refused_job_is_written_over() {
        let Some(e) = env().await else { return };
        e.closing().await;
        assert!(matches!(e.create().await, Created::Standing(j) if j.state() == JobState::Closing));
        assert!(finish(&e.db, &e.room).await.unwrap());
        assert!(matches!(e.create().await, Created::Standing(j) if j.state() == JobState::Erased));

        raw::<()>(&e.db, &["DEL", &job_key(&e.room)]).await;
        e.create().await;
        assert!(refuse(&e.db, &e.room, &e.id().await).await.unwrap());
        let other = format!("{}-second", e.caller);
        let second = NewJob {
            caller: &other,
            ..e.new_job()
        };
        let Created::New(job) = create(&e.db, &second).await.unwrap() else {
            panic!("a refused job is written over");
        };
        assert_eq!(
            (job.state(), job.caller()),
            (JobState::Asked, other.as_str())
        );
        assert!(by_caller(&e.db, &e.caller).await.unwrap().is_empty());
        assert_eq!(by_caller(&e.db, &other).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_slow_request_does_not_revive_a_refused_job() {
        let Some(e) = env().await else { return };
        e.create().await;
        assert!(refuse(&e.db, &e.room, &e.id().await).await.unwrap());
        assert!(!mark_asked(&e.db, &e.room, &e.id().await).await.unwrap());
        let job = e.job().await;
        assert_eq!((job.state(), job.leave_asked()), (JobState::Refused, false));
        assert_eq!(e.due_at().await, None);
    }

    /// A request that hung: its job was refused and a second request made a new one.
    async fn late_and_newer(e: &Env) -> (String, Job) {
        e.create().await;
        let late = e.id().await;
        assert!(refuse(&e.db, &e.room, &late).await.unwrap());
        e.create().await;
        (late, e.job().await)
    }

    #[tokio::test]
    async fn a_late_request_does_not_touch_a_newer_job_by_mark_asked() {
        let Some(e) = env().await else { return };
        let (late, newer) = late_and_newer(&e).await;
        assert_ne!(late, newer.id());
        assert!(!mark_asked(&e.db, &e.room, &late).await.unwrap());
        assert_eq!(e.job().await, newer);
    }

    #[tokio::test]
    async fn a_late_request_does_not_touch_a_newer_job_by_refuse() {
        let Some(e) = env().await else { return };
        let (late, newer) = late_and_newer(&e).await;
        assert!(!refuse(&e.db, &e.room, &late).await.unwrap());
        assert_eq!(e.job().await, newer);
    }

    #[tokio::test]
    async fn mark_asked_only_while_asked_and_then_never_refused() {
        let Some(e) = env().await else { return };
        assert!(
            !mark_asked(&e.db, &e.room, &e.id().await).await.unwrap(),
            "no job"
        );
        assert!(get(&e.db, &e.room).await.unwrap().is_none());
        e.closing().await;
        let job = e.job().await;
        assert_eq!((job.state(), job.leave_asked()), (JobState::Closing, true));
        assert!(e.due_at().await.unwrap() <= now(&e.db).await);
        assert!(!mark_asked(&e.db, &e.room, &e.id().await).await.unwrap());
        assert!(!refuse(&e.db, &e.room, &e.id().await).await.unwrap());
        assert_eq!(e.job().await.state(), JobState::Closing);
        // The mark alone forbids refusing, whatever the state says.
        raw::<()>(&e.db, &["HSET", &job_key(&e.room), "state", "asked"]).await;
        assert!(!refuse(&e.db, &e.room, &e.id().await).await.unwrap());
    }

    #[tokio::test]
    async fn note_empty_sets_keeps_and_clears() {
        let Some(e) = env().await else { return };
        e.create().await;
        assert_eq!(note_empty(&e.db, &e.room, true).await.unwrap(), None);
        assert_eq!(e.job().await.empty_since(), None, "not while asked");
        assert!(mark_asked(&e.db, &e.room, &e.id().await).await.unwrap());
        assert_eq!(note_empty(&e.db, &e.room, true).await.unwrap(), Some(0));
        let since = e.job().await.empty_since().expect("set");
        assert!((now(&e.db).await - since).abs() <= 2);
        let old = (since - 100).to_string();
        raw::<()>(&e.db, &["HSET", &job_key(&e.room), "empty_since", &old]).await;
        let secs = note_empty(&e.db, &e.room, true).await.unwrap().unwrap();
        assert!((100..=102).contains(&secs), "kept: {secs}");
        assert_eq!(e.job().await.empty_since(), Some(since - 100));
        assert_eq!(note_empty(&e.db, &e.room, false).await.unwrap(), None);
        assert_eq!(e.job().await.empty_since(), None);
    }

    #[tokio::test]
    async fn purge_and_finish_only_from_closing() {
        let Some(e) = env().await else { return };
        e.create().await;
        assert!(!note_purge(&e.db, &e.room, "d1").await.unwrap());
        assert!(!finish(&e.db, &e.room).await.unwrap());
        assert!(mark_asked(&e.db, &e.room, &e.id().await).await.unwrap());
        assert!(note_purge(&e.db, &e.room, "d1").await.unwrap());
        assert!(note_purge(&e.db, &e.room, "d2").await.unwrap());
        assert_eq!(e.job().await.purge_id(), Some("d2"));
        assert_eq!(e.claim("a").await, 1);
        assert!(finish(&e.db, &e.room).await.unwrap());
        assert_eq!(e.job().await.state(), JobState::Erased);
        assert_eq!(e.due_at().await, None);
        let held: bool = raw(&e.db, &["EXISTS", &lease_key(&e.room)]).await;
        assert!(!held);
        assert!(!finish(&e.db, &e.room).await.unwrap());
        assert!(!note_purge(&e.db, &e.room, "d3").await.unwrap());
        // A late worker cannot bring a finished job back.
        defer(&e.db, &e.room, "a", 0).await.unwrap();
        assert_eq!(failed(&e.db, &e.room, "a").await.unwrap(), (0, 0));
        assert_eq!(e.due_at().await, None);
    }

    #[tokio::test]
    async fn only_a_finished_job_has_a_time_limit() {
        let Some(e) = env().await else { return };
        let week = FINISHED_TTL_SECS as i64;
        e.create().await;
        assert_eq!(e.ttl().await, -1);
        assert!(mark_asked(&e.db, &e.room, &e.id().await).await.unwrap());
        assert_eq!(e.ttl().await, -1);
        note_empty(&e.db, &e.room, true).await.unwrap();
        assert_eq!(e.ttl().await, -1);
        note_purge(&e.db, &e.room, "d1").await.unwrap();
        assert_eq!(e.ttl().await, -1);
        assert_eq!(e.claim("a").await, 1);
        assert_eq!(e.ttl().await, -1);
        release(&e.db, &e.room, "a").await.unwrap();
        assert_eq!(e.ttl().await, -1);
        defer(&e.db, &e.room, "a", 5).await.unwrap();
        assert_eq!(e.ttl().await, -1);
        failed(&e.db, &e.room, "a").await.unwrap();
        assert_eq!(e.ttl().await, -1);
        finish(&e.db, &e.room).await.unwrap();
        assert!((week - 5..=week).contains(&e.ttl().await));

        raw::<()>(&e.db, &["DEL", &job_key(&e.room)]).await;
        e.create().await;
        refuse(&e.db, &e.room, &e.id().await).await.unwrap();
        assert!((week - 5..=week).contains(&e.ttl().await));
        e.create().await;
        assert_eq!(e.ttl().await, -1, "written over a refused one");
    }

    #[tokio::test]
    async fn a_due_job_is_leased_to_one_owner() {
        let Some(e) = env().await else { return };
        e.create().await;
        let wait = e.due_at().await.unwrap() - now(&e.db).await;
        assert!((118..=120).contains(&wait), "left to its request: {wait}");
        assert_eq!(e.claim("a").await, 0);
        e.make_due().await;
        let (a, b) = tokio::join!(e.claim("a"), e.claim("b"));
        assert_eq!(a + b, 1);
        let owner = if a == 1 { "a" } else { "b" };
        let ms: i64 = raw(&e.db, &["PTTL", &lease_key(&e.room)]).await;
        assert!((115_000..=120_000).contains(&ms), "{ms}");
        release(&e.db, &e.room, "not-the-owner").await.unwrap();
        assert_eq!(e.claim("c").await, 0);
        release(&e.db, &e.room, owner).await.unwrap();
        assert_eq!(e.claim("c").await, 1);
        defer(&e.db, &e.room, "c", 60).await.unwrap();
        assert_eq!(e.claim("d").await, 0);
        let wait = e.due_at().await.unwrap() - now(&e.db).await;
        assert!((58..=60).contains(&wait), "{wait}");
        e.make_due().await;
        assert_eq!(e.claim("d").await, 1, "defer gave the lease back");
        assert_eq!(e.job().await.tries(), 0);
    }

    #[tokio::test]
    async fn failures_back_off_as_the_guest_reaper_does() {
        let Some(e) = env().await else { return };
        e.closing().await;
        let want = [15, 30, 60, 120, 240, 480, 900, 900];
        for (n, delay) in (1u64..).zip(want) {
            e.make_due().await;
            assert_eq!(e.claim("a").await, 1);
            assert_eq!(failed(&e.db, &e.room, "a").await.unwrap(), (n, delay));
            let wait = e.due_at().await.unwrap() - now(&e.db).await;
            assert!((delay as i64 - 2..=delay as i64).contains(&wait), "{wait}");
            assert_eq!(e.claim("b").await, 0);
        }
        assert_eq!(e.job().await.tries(), 8);
    }

    #[tokio::test]
    async fn a_due_entry_without_a_job_is_dropped() {
        let Some(e) = env().await else { return };
        e.make_due().await;
        assert_eq!(e.claim("a").await, 0);
        assert_eq!(e.due_at().await, None);
    }

    #[tokio::test]
    async fn by_caller_lists_only_this_persons_jobs_that_are_still_kept() {
        let Some(e) = env().await else { return };
        e.create().await;
        let second_room = format!("{}-2", e.room);
        let second = NewJob {
            room_id: &second_room,
            ..e.new_job()
        };
        create(&e.db, &second).await.unwrap();
        let stranger = format!("{}-other", e.caller);
        assert!(by_caller(&e.db, &stranger).await.unwrap().is_empty());
        assert_eq!(by_caller(&e.db, &e.caller).await.unwrap().len(), 2);
        // The second one has run out.
        raw::<()>(&e.db, &["DEL", &job_key(&second_room)]).await;
        let mine = by_caller(&e.db, &e.caller).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].room_id(), e.room);
        let size: u64 = raw(&e.db, &["SCARD", &by_caller_key(&e.caller)]).await;
        assert_eq!(size, 1);
    }
}
