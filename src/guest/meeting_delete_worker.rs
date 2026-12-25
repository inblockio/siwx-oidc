//! The worker that finishes every accepted deletion of a meeting, also after a restart.
//!
//! It runs whether or not deletions or guests are switched on. Each claim of a job does
//! one thing, decided on what was read in that claim, never on remembered steps. The
//! steps are those of `spec/tla/MeetingDelete.tla`.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use siwx_oidc::db::meeting_delete::{self as job, Job, JobState};
use siwx_oidc::db::RedisClient;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{info, warn};

use super::audit::{
    meeting_delete_accepted, meeting_delete_erased, meeting_delete_refused, meeting_delete_stuck,
};
use super::meeting_delete::{end_all_guest_links, end_guest_links, judge_room, Failed};
use super::meeting_judge::{ErasableRoom, Refusal};
use crate::config::Config;
use crate::synapse_client::{DeleteKind, DeleteStatus, SynapseClient};

/// How often one job is warned about.
const STUCK_EVERY_SECS: u64 = 3600;

/// The times of the worker. The tests use short ones.
#[derive(Clone)]
pub struct WorkerPolicy {
    pub tick: Duration,
    /// How many jobs are worked on at once.
    pub batch: usize,
    /// How soon a waiting job is looked at again.
    pub look_secs: u64,
    /// How soon after a task was started.
    pub after_start_secs: u64,
    /// How long nobody may be joined before the purge.
    pub empty_wait_secs: u64,
    /// From this age on a closed job that is not erased is warned about.
    pub stuck_after_secs: u64,
    /// On stop, how long a step in flight may finish.
    pub shutdown_grace: Duration,
}

impl Default for WorkerPolicy {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(5),
            batch: 8,
            look_secs: 5,
            after_start_secs: 3,
            empty_wait_secs: 60,
            stuck_after_secs: 900,
            shutdown_grace: Duration::from_secs(5),
        }
    }
}

#[derive(Clone)]
pub struct DeleteWorker {
    pub redis: RedisClient,
    pub synapse: Arc<SynapseClient>,
    pub server_name: String,
    pub old_rooms_before_ms: Option<i64>,
    pub policy: WorkerPolicy,
    /// This instance's lease token.
    pub owner: String,
}

impl DeleteWorker {
    /// `None` without Synapse or server name. No switch is read: what was accepted is
    /// finished.
    pub fn from_config(
        config: &Config,
        redis: RedisClient,
        synapse: Option<Arc<SynapseClient>>,
    ) -> Option<Self> {
        Some(Self {
            redis,
            synapse: synapse?,
            server_name: config.matrix_server_name.clone()?,
            // An invalid value stops the start elsewhere; without one no old room passes.
            old_rooms_before_ms: config.meeting_delete_old_rooms_before_ms().unwrap_or(None),
            policy: WorkerPolicy::default(),
            owner: uuid::Uuid::new_v4().simple().to_string(),
        })
    }

    /// Tick until `stop` is set. A step in flight gets [`WorkerPolicy::shutdown_grace`].
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        info!(owner = %self.owner, "meeting delete worker started");
        loop {
            if *stop.borrow() {
                break;
            }
            self.tick(&stop).await;
            tokio::select! {
                () = tokio::time::sleep(self.policy.tick) => {}
                () = stopped(&mut stop) => break,
            }
        }
        info!("meeting delete worker stopped");
    }

    /// Claim the due jobs and take one step for each. Returns how many were claimed.
    pub async fn tick(&self, stop: &watch::Receiver<bool>) -> usize {
        let mut stopping = stop.clone();
        let claimed = tokio::select! {
            claimed = job::claim_due(&self.redis, &self.owner, self.policy.batch) => claimed,
            // Redis may not answer. A lease that was just taken expires.
            () = stopped(&mut stopping) => return 0,
        };
        let claimed = match claimed {
            Ok(claimed) => claimed,
            Err(e) => {
                warn!(error = %e, "meeting delete worker: the jobs cannot be read");
                return 0;
            }
        };
        let mut tasks = JoinSet::new();
        for job in &claimed {
            let (worker, job) = (self.clone(), job.clone());
            tasks.spawn(async move { worker.handle(&job).await });
        }
        let mut abandon = stop.clone();
        let deadline = async {
            stopped(&mut abandon).await;
            tokio::time::sleep(self.policy.shutdown_grace).await;
        };
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                joined = tasks.join_next() => {
                    if joined.is_none() {
                        break;
                    }
                }
                () = &mut deadline => {
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    // Releases only what this instance still holds.
                    for job in &claimed {
                        self.release(job).await;
                    }
                    break;
                }
            }
        }
        claimed.len()
    }

    async fn release(&self, job: &Job) {
        if let Err(e) = job::release(&self.redis, job.room_id(), &self.owner).await {
            warn!(error = %e, "meeting delete worker: a lease was not given back, it expires");
        }
    }

    /// One step of one claimed job, and what becomes of the claim.
    async fn handle(&self, job: &Job) {
        let next = match job.state() {
            JobState::Asked => self.asked(job).await,
            JobState::Closing => self.closing(job).await,
            JobState::Erased | JobState::Refused => Ok(Next::Release),
        };
        let stored = match next {
            Ok(Next::Again(secs)) => {
                job::defer(&self.redis, job.room_id(), &self.owner, secs).await
            }
            Ok(Next::Release) => return self.release(job).await,
            Ok(Next::Over) => return,
            Err(step) => job::failed(&self.redis, job.room_id(), &self.owner)
                .await
                .map(|(tries, delay_secs)| {
                    warn!(
                        step,
                        tries, delay_secs, "meeting delete worker: tried again later"
                    );
                }),
        };
        if let Err(e) = stored {
            warn!(error = %e, "meeting delete worker: the next look was not stored");
        }
    }

    /// The request did not finish: judge once more, and go on or refuse.
    async fn asked(&self, job: &Job) -> Step {
        let room = job.room_id();
        let judged = judge_room(
            &self.synapse,
            &self.server_name,
            room,
            job.creator(),
            self.old_rooms_before_ms,
        )
        .await;
        let judged = match judged {
            Ok(judged) => judged,
            // Not readable is not a no.
            Err(Failed {
                why: Refusal::Unavailable,
                ..
            }) => return Err("judge"),
            Err(Failed { why, creator }) => {
                return self.refuse(job, why.code(), creator.as_deref()).await
            }
        };
        // The request may have stopped before it ended the guest links.
        match end_guest_links(&self.redis, &self.server_name, room, &judged.state).await {
            Ok(()) => {}
            Err((StatusCode::CONFLICT, code)) => {
                return self.refuse(job, code, Some(job.creator())).await
            }
            Err(_) => return Err("guest_links"),
        }
        if !job::mark_asked(&self.redis, room, job.id())
            .await
            .map_err(|_| "store")?
        {
            return Ok(Next::Release);
        }
        meeting_delete_accepted(job.caller(), room, job.creator());
        self.start(&judged.room, DeleteKind::Leave).await?;
        Ok(Next::Again(self.policy.after_start_secs))
    }

    async fn refuse(&self, job: &Job, code: &'static str, creator: Option<&str>) -> Step {
        if !job::refuse(&self.redis, job.room_id(), job.id())
            .await
            .map_err(|_| "store")?
        {
            return Ok(Next::Release);
        }
        meeting_delete_refused(code, job.caller(), Some(job.room_id()), creator);
        Ok(Next::Over)
    }

    /// The five rules, on what is read now.
    async fn closing(&self, job: &Job) -> Step {
        let room = job.room_id();
        // The errors of Synapse are not logged: they can carry the URL, which names the room.
        let tasks = self.synapse.room_delete_tasks(room).await;
        let kicks_failed = tasks
            .iter()
            .flatten()
            .map(|t| t.failed_to_kick_users)
            .max()
            .unwrap_or(0);
        self.warn_if_stuck(job, kicks_failed).await;
        let tasks = tasks.map_err(|_| "tasks")?;
        // An answer that is missing or odd never means that nobody is in.
        let joined = self
            .synapse
            .room_joined_count(room)
            .await
            .map_err(|_| "members")?;
        let empty_secs = match joined {
            Some(n) => job::note_empty(&self.redis, room, n == 0)
                .await
                .map_err(|_| "store")?,
            None => None,
        };
        let running = tasks.iter().any(|t| {
            matches!(
                t.status,
                DeleteStatus::Scheduled | DeleteStatus::Active | DeleteStatus::Other
            )
        });
        if running {
            return Ok(Next::Again(self.policy.look_secs));
        }
        let ours = tasks
            .iter()
            .find(|t| Some(t.delete_id.as_str()) == job.purge_id())
            .map(|t| t.status);
        let ended_badly =
            |s: DeleteStatus| matches!(s, DeleteStatus::Failed | DeleteStatus::Cancelled);
        // A complete purge whose room is still there erased nothing.
        let erased_nothing = joined.is_some() && ours == Some(DeleteStatus::Complete);
        if ours.is_some_and(ended_badly) || erased_nothing {
            // Forgotten, so that this failure counts once.
            job::note_purge(&self.redis, room, "")
                .await
                .map_err(|_| "store")?;
            return Err("purge_task");
        }
        let erasable = ErasableRoom::from_job(job).ok_or("job")?;
        match joined {
            None if ours == Some(DeleteStatus::Complete) => {
                if job::finish(&self.redis, room).await.map_err(|_| "store")? {
                    let secs = age_secs(job);
                    meeting_delete_erased(job.caller(), room, job.creator(), secs);
                }
                Ok(Next::Over)
            }
            None => self.purge(&erasable).await,
            Some(0) => {
                let left = self
                    .policy
                    .empty_wait_secs
                    .saturating_sub(empty_secs.unwrap_or(0));
                if left > 0 {
                    // Looked at meanwhile, so that who comes back is put out soon.
                    Ok(Next::Again(left.min(self.policy.look_secs)))
                } else {
                    self.purge(&erasable).await
                }
            }
            Some(_) => {
                self.start(&erasable, DeleteKind::Leave).await?;
                // A leave that did not get everybody out is repeated less and less often.
                if kicks_failed > 0 || tasks.iter().any(|t| ended_badly(t.status)) {
                    Err("leave_incomplete")
                } else {
                    Ok(Next::Again(self.policy.after_start_secs))
                }
            }
        }
    }

    async fn start(&self, room: &ErasableRoom, kind: DeleteKind) -> Result<String, &'static str> {
        self.synapse
            .start_room_delete(room, kind)
            .await
            .map_err(|_| "start")
    }

    async fn purge(&self, room: &ErasableRoom) -> Step {
        // A link may have been made since the links were ended: end them again, and
        // erase nothing while that fails.
        if let Err(e) = end_all_guest_links(&self.redis, room.room_id()).await {
            warn!(error = %e, "meeting delete worker: ending the guest links failed");
            return Err("guest_links");
        }
        let id = self.start(room, DeleteKind::Purge).await?;
        job::note_purge(&self.redis, room.room_id(), &id)
            .await
            .map_err(|_| "store")?;
        Ok(Next::Again(self.policy.after_start_secs))
    }

    /// Once an hour per job, over all instances.
    async fn warn_if_stuck(&self, job: &Job, failed_to_kick_users: usize) {
        let secs = age_secs(job);
        if u64::try_from(secs).unwrap_or(0) < self.policy.stuck_after_secs {
            return;
        }
        let key = format!("meeting:delete:stuck/{}", job.id());
        match self.redis.set_nx_ex_raw(&key, "1", STUCK_EVERY_SECS).await {
            Ok(true) => meeting_delete_stuck(
                job.caller(),
                job.room_id(),
                job.creator(),
                secs,
                failed_to_kick_users,
            ),
            Ok(false) => {}
            Err(e) => warn!(error = %e, "meeting delete worker: the warning was not noted"),
        }
    }
}

/// What becomes of the claim after a step that went well.
enum Next {
    /// Look again in so many seconds.
    Again(u64),
    /// Somebody else changed the job: only give the lease back.
    Release,
    /// The job is finished.
    Over,
}

/// An error names the step that failed; the job then backs off.
type Step = Result<Next, &'static str>;

/// Seconds since the request.
fn age_secs(job: &Job) -> i64 {
    (chrono::Utc::now().timestamp() - job.created_at()).max(0)
}

/// Resolves when the stop flag is set (or its sender is gone).
async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|stop| *stop).await;
}

#[cfg(test)]
mod tests {
    //! Against a real Redis and a Synapse stand-in that keeps a state: whether the room
    //! exists, how many are joined, and tasks that run for a few reads.
    use super::super::meeting_delete::tests::{invite_state, invite_with_guest};
    use super::*;
    use crate::synapse_client::SynapseClient;
    use serde_json::{json, Value};
    use siwx_oidc::db::guest_invites::by_room_key;
    use siwx_oidc::db::guest_records::DUE_KEY as GUEST_DUE_KEY;
    use siwx_oidc::db::meeting_delete::NewJob;
    use siwx_oidc::test_support::LogCapture;
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::net::TcpListener;

    const SERVER: &str = "example.org";
    const HOST: &str = "host";

    struct Task {
        id: String,
        purge: bool,
        reads_left: u32,
        status: &'static str,
        failed_to_kick: u64,
    }

    #[derive(Default)]
    struct World {
        exists: bool,
        ended: bool,
        joined: Value,
        tasks: Vec<Task>,
        /// Every delete asked for and accepted: is it a purge, and when.
        deletes: Vec<(bool, Instant)>,
        /// Deletes asked for while a task was running.
        overlaps: usize,
        down: bool,
        /// The next tasks end so, instead of `complete`.
        next_end: Vec<&'static str>,
        /// The next deletes are answered with this: 400 starts nothing, 504 starts the
        /// task and loses the answer.
        next_answer: Vec<u16>,
        /// So many purges end `complete` and leave the room there.
        kept: usize,
        /// How many cannot be made to leave.
        unkickable: u64,
        /// How long every delete status read takes.
        hold: Duration,
        /// Invites whose state is noted in `at_purge` when a purge is asked for.
        watch: Vec<String>,
        at_purge: Vec<String>,
        /// The next state read finds the request ahead: it marks this job as asked.
        request_marks: Option<(RedisClient, String)>,
    }

    impl World {
        fn finish_tasks(&mut self) {
            for i in 0..self.tasks.len() {
                let t = &mut self.tasks[i];
                if t.status != "active" {
                    continue;
                }
                if t.reads_left > 0 {
                    t.reads_left -= 1;
                    continue;
                }
                let end = if self.next_end.is_empty() {
                    "complete"
                } else {
                    self.next_end.remove(0)
                };
                t.status = end;
                if end != "complete" {
                    continue;
                }
                if t.purge {
                    if self.kept > 0 {
                        self.kept -= 1;
                        continue;
                    }
                    self.exists = false;
                    self.joined = json!(0);
                } else {
                    t.failed_to_kick = self.unkickable;
                    self.joined = json!(self.unkickable);
                }
            }
        }

        fn purges(&self) -> usize {
            self.deletes.iter().filter(|d| d.0).count()
        }

        fn leaves(&self) -> usize {
            self.deletes.len() - self.purges()
        }

        fn kinds(&self) -> Vec<bool> {
            self.deletes.iter().map(|d| d.0).collect()
        }
    }

    fn events(room: &str, ended: bool) -> Value {
        let h = format!("@{HOST}:{SERVER}");
        let ev = |kind: &str, key: &str, content: Value| {
            json!({"type": kind, "state_key": key, "sender": h, "content": content,
                   "room_id": room, "origin_server_ts": 1_000_000})
        };
        json!([
            ev(
                "m.room.create",
                "",
                json!({"room_version": "11", "m.federate": false,
                       "io.inblock.meet": {"version": 1}})
            ),
            ev("m.room.member", &h, json!({"membership": "join"})),
            ev(
                "m.room.power_levels",
                "",
                json!({"users": {h.clone(): 100}})
            ),
            ev("m.room.join_rules", "", json!({"join_rule": "invite"})),
            ev("io.inblock.meet", "", json!({"ended": ended})),
        ])
    }

    async fn mock(world: Arc<Mutex<World>>, room: String) -> String {
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (world, room) = (world.clone(), room.clone());
            async move {
                let path = req.uri().path().to_string();
                let method = req.method().clone();
                let body = axum::body::to_bytes(req.into_body(), 1 << 16)
                    .await
                    .unwrap();
                let reply =
                    |code: u16, v: Value| (StatusCode::from_u16(code).unwrap(), v.to_string());
                let unknown = || reply(404, json!({"errcode": "M_NOT_FOUND"}));
                let hold = world.lock().unwrap().hold;
                if path.ends_with("/delete_status") {
                    tokio::time::sleep(hold).await;
                }
                if path.ends_with("/state") {
                    let marks = world.lock().unwrap().request_marks.take();
                    if let Some((redis, id)) = marks {
                        assert!(job::mark_asked(&redis, &room, &id).await.unwrap());
                    }
                }
                if method == "DELETE" && String::from_utf8_lossy(&body).contains("\"purge\":true") {
                    let watch = world.lock().unwrap().watch.clone();
                    for id in watch {
                        let state = invite_state(&id).await;
                        world.lock().unwrap().at_purge.push(state);
                    }
                }
                let mut w = world.lock().unwrap();
                if !path.starts_with("/_synapse/admin/") {
                    return reply(200, json!({}));
                }
                if w.down {
                    return reply(502, json!({}));
                }
                if method == "DELETE" {
                    if w.tasks.iter().any(|t| t.status == "active") {
                        w.overlaps += 1;
                        return reply(400, json!({"errcode": "M_UNKNOWN"}));
                    }
                    let answer = if w.next_answer.is_empty() {
                        200
                    } else {
                        w.next_answer.remove(0)
                    };
                    if answer == 400 {
                        return reply(400, json!({"errcode": "M_UNKNOWN"}));
                    }
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    let purge = body["purge"].as_bool().unwrap();
                    let id = format!("d{}", w.deletes.len());
                    w.deletes.push((purge, Instant::now()));
                    w.tasks.push(Task {
                        id: id.clone(),
                        purge,
                        reads_left: 1,
                        status: "active",
                        failed_to_kick: 0,
                    });
                    return reply(answer, json!({ "delete_id": id }));
                }
                if path.ends_with("/delete_status") {
                    w.finish_tasks();
                    if w.tasks.is_empty() {
                        return unknown();
                    }
                    let results: Vec<Value> = w
                        .tasks
                        .iter()
                        .map(|t| {
                            let kicked: Vec<String> =
                                (0..t.failed_to_kick).map(|n| n.to_string()).collect();
                            json!({"delete_id": t.id, "status": t.status,
                                   "shutdown_room": {"failed_to_kick_users": kicked}})
                        })
                        .collect();
                    return reply(200, json!({ "results": results }));
                }
                if !w.exists {
                    return unknown();
                }
                if path.ends_with("/state") {
                    // Synapse keeps no current state of a room that nobody local is in.
                    let state = match w.joined.as_u64() {
                        Some(0) => json!([]),
                        _ => events(&room, w.ended),
                    };
                    return reply(200, json!({ "state": state }));
                }
                if path.ends_with("/members") {
                    let names: Vec<String> = (0..w.joined.as_u64().unwrap_or(0))
                        .map(|n| format!("@m{n}:{SERVER}"))
                        .collect();
                    let mut members = json!({ "members": names });
                    if !w.joined.is_null() {
                        members["total"] = w.joined.clone();
                    }
                    return reply(200, members);
                }
                // The count in the details is a statistic of Synapse, and here it hangs.
                reply(
                    200,
                    json!({"room_id": room, "public": false, "joined_local_members": 1}),
                )
            }
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    struct Env {
        redis: RedisClient,
        world: Arc<Mutex<World>>,
        synapse: Arc<SynapseClient>,
        room: String,
        worker: DeleteWorker,
        stop: watch::Sender<bool>,
        _turn: tokio::sync::MutexGuard<'static, ()>,
    }

    fn config() -> Config {
        Config {
            matrix_server_name: Some(SERVER.into()),
            base_url: url::Url::parse("https://id.example.org").unwrap(),
            ..Config::default()
        }
    }

    async fn env() -> Option<Env> {
        let turn = crate::guest::TURN_ON_DB_8.lock().await;
        let redis = siwx_oidc::test_support::redis_db(8).await?;
        redis.flush_db_for_test().await;
        let room = format!("!{}:{SERVER}", uuid::Uuid::new_v4().simple());
        let world = Arc::new(Mutex::new(World {
            exists: true,
            ended: true,
            joined: json!(1),
            ..World::default()
        }));
        let url = mock(world.clone(), room.clone()).await;
        let synapse = Arc::new(SynapseClient::new(&url, "secret").with_admin_mint(
            redis.clone(),
            "admin".into(),
            300,
        ));
        // Both switches are off.
        let mut worker =
            DeleteWorker::from_config(&config(), redis.clone(), Some(synapse.clone())).unwrap();
        worker.policy = short();
        Some(Env {
            redis,
            world,
            synapse,
            room,
            worker,
            stop: watch::channel(false).0,
            _turn: turn,
        })
    }

    fn short() -> WorkerPolicy {
        WorkerPolicy {
            tick: Duration::from_millis(50),
            look_secs: 0,
            after_start_secs: 0,
            empty_wait_secs: 2,
            shutdown_grace: Duration::from_millis(200),
            ..WorkerPolicy::default()
        }
    }

    impl Env {
        /// A job in `asked`, as a request that crashed leaves it.
        async fn asked(&self) -> Job {
            let creator = format!("@{HOST}:{SERVER}");
            let new = NewJob {
                room_id: &self.room,
                caller: HOST,
                creator: &creator,
            };
            match job::create(&self.redis, &new).await.unwrap() {
                job::Created::New(job) => job,
                job::Created::Standing(_) => panic!("a job stands"),
            }
        }

        /// A job in `closing`: the request got as far as asking for the leave.
        async fn closing(&self) {
            let j = self.asked().await;
            assert!(job::mark_asked(&self.redis, &self.room, j.id())
                .await
                .unwrap());
        }

        fn world(&self) -> std::sync::MutexGuard<'_, World> {
            self.world.lock().unwrap()
        }

        async fn job(&self) -> Job {
            job::get(&self.redis, &self.room).await.unwrap().unwrap()
        }

        async fn due_now(&self) {
            job::defer(&self.redis, &self.room, "test", 0)
                .await
                .unwrap();
        }

        async fn tick(&self) -> usize {
            self.worker.tick(&self.stop.subscribe()).await
        }

        /// One step, whatever the job waits for.
        async fn step(&self) {
            self.due_now().await;
            self.tick().await;
        }

        /// Step until `done` or for at most six seconds.
        async fn until(&self, what: &str, done: impl Fn(&World) -> bool) {
            let start = Instant::now();
            while !done(&self.world()) {
                assert!(start.elapsed() < Duration::from_secs(6), "never: {what}");
                self.step().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        async fn until_erased(&self) {
            let start = Instant::now();
            while self.job().await.state() != JobState::Erased {
                assert!(start.elapsed() < Duration::from_secs(8), "never erased");
                self.step().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(!self.world().exists);
            assert_eq!(self.world().overlaps, 0);
        }

        async fn steps(&self, n: usize) {
            for _ in 0..n {
                self.step().await;
            }
        }
    }

    fn gap(w: &World, from: usize, to: usize) -> Duration {
        w.deletes[to].1.duration_since(w.deletes[from].1)
    }

    #[tokio::test]
    async fn a_guest_link_made_after_the_leave_ends_before_the_purge() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.until("a leave", |w| w.leaves() == 1).await;
        // Hosts that no state of the room will name; a localpart may hold a slash.
        let mut late = Vec::new();
        for host in ["latecomer", "late/comer"] {
            late.push(invite_with_guest(&e.redis, &e.room, host).await);
        }
        e.world().watch = late.iter().map(|(id, _)| id.clone()).collect();
        e.until("a purge", |w| w.purges() == 1).await;
        assert_eq!(e.world().at_purge, ["revoked", "revoked"]);
        for (_, guest) in &late {
            let due = e.redis.zscore_for_test(GUEST_DUE_KEY, guest).await;
            assert!(due.is_some_and(|d| d < 9e9), "moved to now: {due:?}");
        }
    }

    #[tokio::test]
    async fn guest_links_that_cannot_be_ended_hold_back_the_purge() {
        let Some(e) = env().await else { return };
        e.closing().await;
        let key = by_room_key("broken", &e.room);
        e.redis.set_raw(&key, "not a set").await.unwrap();
        let start = Instant::now();
        while e.job().await.tries() == 0 && e.world().purges() == 0 {
            assert!(start.elapsed() < Duration::from_secs(6), "no step failed");
            e.step().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(e.world().purges(), 0, "no purge while a link may live");
        assert!(e.job().await.tries() > 0);
        e.redis.del_raw(&key).await.unwrap();
        e.until_erased().await;
    }

    #[tokio::test]
    async fn a_refusal_that_finds_the_job_gone_on_gives_the_lease_back() {
        let Some(e) = env().await else { return };
        let j = e.asked().await;
        {
            let mut w = e.world();
            w.ended = false;
            w.request_marks = Some((e.redis.clone(), j.id().to_string()));
        }
        e.step().await;
        assert_eq!(e.job().await.state(), JobState::Closing);
        let claimed = job::claim_due(&e.redis, "another", 16).await.unwrap();
        assert_eq!(claimed.len(), 1, "the lease is free at once");
    }

    #[tokio::test]
    async fn the_good_way_from_the_request_to_erased() {
        let Some(e) = env().await else { return };
        let log = LogCapture::start();
        let mut config = config();
        config.meeting_delete_enabled = true;
        config.guest_enabled = true;
        let app = super::super::routes::router(&config, e.redis.clone(), Some(e.synapse.clone()));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let token = format!("mat_{}", uuid::Uuid::new_v4().simple());
        let meta = siwx_oidc::db::TokenMetadata {
            username: HOST.into(),
            device_id: String::new(),
            scope: format!("openid {}", crate::admin_token::MATRIX_API_SCOPE),
            client_id: "c".into(),
            iat: 0,
            exp: i64::MAX,
            did: "did:key:zHost".into(),
            name: "n".into(),
            kind: Some(siwx_oidc::db::TokenKind::Access),
            grant_kind: None,
        };
        siwx_oidc::db::DBClient::set_token(&e.redis, &token, &meta, 300)
            .await
            .unwrap();
        let answer = reqwest::Client::new()
            .post(format!("http://{addr}/guest/meetings/delete"))
            .bearer_auth(&token)
            .header("content-type", "application/json")
            .body(json!({"room_id": e.room, "confirm_irreversible": true}).to_string())
            .send()
            .await
            .unwrap();
        let status = answer.status().as_u16();
        assert_eq!(status, 202, "{}", answer.text().await.unwrap());
        e.until_erased().await;
        {
            let w = e.world();
            assert_eq!(w.kinds(), [false, true], "one leave, then one purge");
            assert!(
                gap(&w, 0, 1) >= Duration::from_secs(1),
                "{:?}",
                gap(&w, 0, 1)
            );
        }
        let out = log.output();
        let named: Vec<&str> = out.lines().filter(|l| l.contains(&e.room)).collect();
        assert_eq!(named.len(), 2, "{out}");
        for (line, step) in named.iter().zip(["accepted", "erased"]) {
            assert!(line.contains("meeting_delete"), "{line}");
            assert!(line.contains(step), "{line}");
        }
        assert!(named[1].contains("secs="), "{}", named[1]);
        // Finished: nothing is left to claim.
        assert_eq!(e.tick().await, 0);
    }

    #[tokio::test]
    async fn somebody_who_comes_back_is_put_out_and_the_wait_starts_anew() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().joined = json!(0);
        e.step().await;
        assert!(e.job().await.empty_since().is_some());
        tokio::time::sleep(Duration::from_millis(1100)).await;
        e.world().joined = json!(1);
        e.step().await;
        assert!(e.job().await.empty_since().is_none());
        assert_eq!(e.world().kinds(), [false]);
        e.until_erased().await;
        let w = e.world();
        assert_eq!(w.kinds(), [false, true]);
        assert!(
            gap(&w, 0, 1) >= Duration::from_secs(1),
            "{:?}",
            gap(&w, 0, 1)
        );
    }

    #[tokio::test]
    async fn a_purge_that_failed_or_was_cancelled_is_tried_again_later() {
        for end in ["failed", "cancelled"] {
            let Some(e) = env().await else { return };
            e.closing().await;
            e.world().joined = json!(0);
            e.world().next_end = vec![end];
            e.until("first purge", |w| w.purges() == 1).await;
            // One read while it runs, one that sees the end.
            e.step().await;
            e.step().await;
            assert_eq!(e.job().await.tries(), 1, "{end}");
            assert_eq!(e.tick().await, 0, "not due before the backoff");
            e.until_erased().await;
            assert_eq!(e.world().purges(), 2, "{end}");
            assert_eq!(e.job_tries().await, 1, "one failure counts once");
        }
    }

    #[tokio::test]
    async fn a_purge_that_leaves_the_room_there_is_tried_again_later() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().joined = json!(0);
        e.world().kept = 1;
        e.until("first purge", |w| w.purges() == 1).await;
        e.step().await;
        e.step().await;
        assert_eq!(e.job_tries().await, 1);
        assert_eq!(e.tick().await, 0, "not due before the backoff");
        assert_eq!(e.world().purges(), 1);
        e.until_erased().await;
        assert_eq!(e.world().purges(), 2);
        assert_eq!(e.job_tries().await, 1, "it counts once");
    }

    #[tokio::test]
    async fn a_leave_that_failed_is_tried_again_and_backs_off() {
        for end in ["failed", "cancelled"] {
            let Some(e) = env().await else { return };
            e.closing().await;
            e.world().next_end = vec![end];
            e.until("second leave", |w| w.leaves() == 2).await;
            assert_eq!(e.job_tries().await, 1, "{end}");
            assert_eq!(e.tick().await, 0, "not due before the backoff");
            e.until_erased().await;
            assert_eq!(e.world().kinds(), [false, false, true], "{end}");
        }
    }

    #[tokio::test]
    async fn the_guest_links_end_when_the_request_crashed_before_it_did() {
        let Some(e) = env().await else { return };
        let (id, guest) = invite_with_guest(&e.redis, &e.room, HOST).await;
        e.asked().await;
        e.step().await;
        assert_eq!(e.job().await.state(), JobState::Closing);
        assert_eq!(invite_state(&id).await, "revoked");
        let due = e.redis.zscore_for_test(GUEST_DUE_KEY, &guest).await;
        assert!(due.is_some_and(|d| d < 9e9), "moved to now: {due:?}");
    }

    #[tokio::test]
    async fn at_most_eight_jobs_are_worked_on_at_once() {
        let Some(mut e) = env().await else { return };
        for n in 0..10 {
            e.room = format!("!many{n}:{SERVER}");
            e.closing().await;
            e.due_now().await;
        }
        assert_eq!(e.tick().await, 8);
    }

    impl Env {
        async fn job_tries(&self) -> u64 {
            self.job().await.tries()
        }
    }

    #[tokio::test]
    async fn a_refused_start_counts_and_is_tried_again() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().next_answer = vec![400];
        e.step().await;
        assert_eq!(e.job_tries().await, 1);
        assert_eq!(e.tick().await, 0, "not due before the backoff");
        e.until_erased().await;
        assert_eq!(e.world().kinds(), [false, true]);
    }

    #[tokio::test]
    async fn synapse_down_for_a_while_only_delays() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().down = true;
        e.steps(3).await;
        assert_eq!(e.job_tries().await, 3);
        assert_eq!(e.job().await.state(), JobState::Closing);
        assert!(e.world().deletes.is_empty());
        e.world().down = false;
        e.until_erased().await;
    }

    #[tokio::test]
    async fn an_answer_lost_after_the_purge_was_accepted_leads_to_one_more_purge() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().joined = json!(0);
        e.world().next_answer = vec![504];
        e.until("first purge", |w| w.purges() == 1).await;
        assert!(e.job().await.purge_id().is_none());
        e.until_erased().await;
        assert_eq!(e.world().purges(), 2);
    }

    #[tokio::test]
    async fn a_status_list_lost_in_a_restart_leads_to_one_more_purge() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().joined = json!(0);
        e.until("first purge", |w| w.purges() == 1).await;
        {
            let mut w = e.world();
            w.tasks.clear();
            w.exists = false;
        }
        e.until_erased().await;
        assert_eq!(e.world().purges(), 2);
    }

    #[tokio::test]
    async fn somebody_who_cannot_be_made_to_leave_blocks_the_purge_and_backs_off() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().unkickable = 1;
        e.until("a second leave", |w| w.leaves() == 2).await;
        assert!(e.job_tries().await >= 1);
        e.until("a third leave", |w| w.leaves() == 3).await;
        assert!(e.job_tries().await >= 2);
        assert_eq!(e.tick().await, 0, "not due before the backoff");
        assert_eq!(e.world().purges(), 0);
    }

    #[tokio::test]
    async fn two_workers_start_one_task_at_a_time() {
        let Some(e) = env().await else { return };
        e.closing().await;
        let mut other = e.worker.clone();
        other.owner = "other".into();
        let stop = e.stop.subscribe();
        let start = Instant::now();
        while e.job().await.state() != JobState::Erased {
            assert!(start.elapsed() < Duration::from_secs(8), "never erased");
            tokio::join!(e.worker.tick(&stop), other.tick(&stop));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let w = e.world();
        assert_eq!(w.kinds(), [false, true]);
        assert_eq!(w.overlaps, 0);
    }

    #[tokio::test]
    async fn an_asked_job_of_a_crashed_request_is_finished() {
        let Some(e) = env().await else { return };
        e.asked().await;
        assert_eq!(e.tick().await, 0, "the request has two minutes");
        e.step().await;
        assert_eq!(e.job().await.state(), JobState::Closing);
        assert!(e.job().await.leave_asked());
        assert_eq!(e.world().kinds(), [false]);
        e.until_erased().await;
    }

    #[tokio::test]
    async fn an_asked_job_of_a_meeting_opened_again_is_refused() {
        let Some(e) = env().await else { return };
        e.asked().await;
        e.world().ended = false;
        e.step().await;
        assert_eq!(e.job().await.state(), JobState::Refused);
        assert!(e.world().deletes.is_empty());
    }

    #[tokio::test]
    async fn an_asked_job_is_kept_while_synapse_is_down() {
        let Some(e) = env().await else { return };
        e.asked().await;
        e.world().down = true;
        e.steps(3).await;
        assert_eq!(e.job().await.state(), JobState::Asked);
        assert_eq!(e.job_tries().await, 3);
        e.world().down = false;
        e.until_erased().await;
    }

    #[tokio::test]
    async fn without_the_joined_count_nothing_is_purged() {
        for joined in [Value::Null, json!("0"), json!(-1)] {
            let Some(e) = env().await else { return };
            e.closing().await;
            e.world().joined = joined.clone();
            e.steps(4).await;
            assert!(e.world().deletes.is_empty(), "{joined}");
            assert_eq!(e.job_tries().await, 4, "{joined}");
            assert!(e.job().await.empty_since().is_none(), "{joined}");
        }
    }

    #[tokio::test]
    async fn a_stop_in_the_middle_gives_the_lease_back() {
        let Some(e) = env().await else { return };
        e.closing().await;
        e.world().hold = Duration::from_secs(30);
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(e.worker.clone().run(stopped));
        let lease = job::lease_key(&e.room);
        let start = Instant::now();
        while e.redis.get_raw(&lease).await.unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(3), "never claimed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("stops")
            .unwrap();
        assert!(e.redis.get_raw(&lease).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_stop_does_not_wait_for_a_redis_that_does_not_answer() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", silent.local_addr().unwrap());
        let redis = RedisClient::new(&url.parse().unwrap()).await.unwrap();
        let synapse = Arc::new(SynapseClient::new("http://127.0.0.1:1", "secret"));
        let worker = DeleteWorker::from_config(&config(), redis, Some(synapse)).unwrap();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(worker.run(stopped));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!task.is_finished());
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("stops at once")
            .unwrap();
    }

    #[tokio::test]
    async fn a_job_that_takes_too_long_is_warned_about_once_an_hour() {
        let Some(mut e) = env().await else { return };
        e.worker.policy.stuck_after_secs = 0;
        e.closing().await;
        e.world().unkickable = 1;
        let log = LogCapture::start();
        e.until("a second leave", |w| w.leaves() == 2).await;
        let out = log.output();
        let stuck: Vec<&str> = out.lines().filter(|l| l.contains("stuck")).collect();
        assert_eq!(stuck.len(), 1, "{out}");
        for part in ["WARN", "meeting_delete", "failed_to_kick_users=0", &e.room] {
            assert!(stuck[0].contains(part), "{part} in {}", stuck[0]);
        }
    }

    #[tokio::test]
    async fn without_synapse_or_server_name_there_is_no_worker() {
        let Some(e) = env().await else { return };
        let synapse = Some(e.synapse.clone());
        assert!(DeleteWorker::from_config(&config(), e.redis.clone(), None).is_none());
        assert!(DeleteWorker::from_config(&Config::default(), e.redis.clone(), synapse).is_none());
    }
}
