//! `POST /guest/meetings/delete`: a host asks for a meeting room to be erased, and `GET`
//! on the same path lists the caller's own deletions.
//!
//! The room is judged twice on live reads ([`super::meeting_judge`]): before the job is
//! written, and again after the guest links are ended. Only then is `leave_asked` written
//! and Synapse asked to make everybody leave. The erasing itself is the worker's, which
//! ends the guest links once more before every purge.

use std::collections::BTreeSet;

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use siwx_oidc::db::guest_invites::by_room_key;
use siwx_oidc::db::meeting_delete::{self as job, Created, Job, JobState, NewJob, Slot};
use siwx_oidc::db::{RedisClient, TokenMetadata};
use tracing::warn;

use super::audit::{meeting_delete_accepted, meeting_delete_refused};
use super::invite::{authorise_account, unavailable, GuestState};
use super::layers::error;
use super::meeting_judge::{judge, parse_request, scope_allows, ErasableRoom, Refusal, RoomFacts};
use crate::synapse_client::{matrix_user_id, DeleteKind, SynapseClient};

/// The most local members and former members whose guest links one request ends.
const MAX_MEMBERS: usize = 1000;

/// Who may ask: a live access token with the Matrix client scope, not the admin token and
/// not a guest. On purpose without `guest_hosts`, the guest kill switch and the banned
/// hosts: those three decide who may make guest links, and a host without that right must
/// still be able to delete the meeting. What the caller may delete is the judge's.
#[allow(clippy::result_large_err)]
async fn authorise_deleter(
    state: &GuestState,
    headers: &HeaderMap,
) -> Result<TokenMetadata, Response> {
    let meta = authorise_account(state, headers, "meeting_delete").await?;
    if !scope_allows(&meta.scope) {
        meeting_delete_refused("scope", &meta.username, None, None);
        return Err(error(StatusCode::FORBIDDEN, "scope"));
    }
    Ok(meta)
}

/// One request about one room, once the caller is known.
struct Request<'a> {
    redis: &'a RedisClient,
    synapse: &'a SynapseClient,
    server_name: &'a str,
    caller: &'a str,
    mxid: String,
    room_id: String,
    old_rooms_before_ms: Option<i64>,
}

/// A room that passed, with what was read about it.
pub(super) struct Judged {
    pub(super) room: ErasableRoom,
    pub(super) state: Value,
}

/// Why it did not pass, and who made the room if that was read.
pub(super) struct Failed {
    pub(super) why: Refusal,
    pub(super) creator: Option<String>,
}

/// Judge the room for `mxid` on reads made now. The request and the worker share it.
pub(super) async fn judge_room(
    synapse: &SynapseClient,
    server_name: &str,
    room_id: &str,
    mxid: &str,
    old_rooms_before_ms: Option<i64>,
) -> Result<Judged, Failed> {
    let failed = |why| Failed { why, creator: None };
    // The errors are not logged: a transport error can carry the URL, which names the room.
    let state = match synapse.room_state(room_id).await {
        Ok(Some(events)) => Value::Array(events),
        Ok(None) => return Err(failed(Refusal::NotFound)),
        Err(_) => return Err(failed(Refusal::Unavailable)),
    };
    let creator = state.as_array().and_then(|events| {
        let create = events.iter().find(|e| e["type"] == "m.room.create")?;
        create["sender"].as_str().map(str::to_string)
    });
    let details = match synapse.room_details(room_id).await {
        Ok(Some(details)) => details,
        Ok(None) => return Err(failed(Refusal::NotFound)),
        Err(_) => return Err(failed(Refusal::Unavailable)),
    };
    let facts = RoomFacts {
        room_id,
        server_name,
        state: &state,
        details: &details,
    };
    match judge(&facts, mxid, old_rooms_before_ms) {
        Ok(room) => Ok(Judged { room, state }),
        Err(why) => Err(Failed { why, creator }),
    }
}

/// End the guest links of this room of every local member and former member, and move
/// their guests' deadline to now.
pub(super) async fn end_guest_links(
    redis: &RedisClient,
    server_name: &str,
    room_id: &str,
    state: &Value,
) -> Result<(), (StatusCode, &'static str)> {
    let members: BTreeSet<&str> = state
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["type"] == "m.room.member")
        .filter_map(|e| e["state_key"].as_str()?.strip_prefix('@')?.split_once(':'))
        .filter(|(_, server)| *server == server_name)
        .map(|(localpart, _)| localpart)
        .collect();
    if members.len() > MAX_MEMBERS {
        return Err((StatusCode::CONFLICT, "too_many_members"));
    }
    let failed = |e: anyhow::Error| {
        warn!(error = %e, "meeting delete: ending the guest links failed");
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    };
    end_links_of(redis, members, room_id).await.map_err(failed)
}

/// End the guest links of this room of every host that has any, as Redis knows them.
/// For the time after the leave, when the room's state names nobody any more.
pub(super) async fn end_all_guest_links(redis: &RedisClient, room_id: &str) -> anyhow::Result<()> {
    let hosts = redis.hosts_with_invites_for_room(room_id).await?;
    end_links_of(redis, hosts.iter().map(String::as_str), room_id).await
}

async fn end_links_of<'a>(
    redis: &RedisClient,
    hosts: impl IntoIterator<Item = &'a str>,
    room_id: &str,
) -> anyhow::Result<()> {
    for host in hosts {
        let ids = redis.smembers_raw(&by_room_key(host, room_id)).await?;
        if ids.is_empty() {
            continue;
        }
        redis.revoke_guest_invites_for_room(host, room_id).await?;
        redis.move_guest_deadlines_to_now(&ids).await?;
    }
    Ok(())
}

impl Request<'_> {
    fn refused(&self, status: StatusCode, code: &'static str, creator: Option<&str>) -> Response {
        meeting_delete_refused(code, self.caller, Some(&self.room_id), creator);
        error(status, code)
    }

    /// Judge the room on reads made now.
    async fn judge_now(&self) -> Result<Judged, Failed> {
        judge_room(
            self.synapse,
            self.server_name,
            &self.room_id,
            &self.mxid,
            self.old_rooms_before_ms,
        )
        .await
    }

    /// The answer about a job that stands: its state to whoever asked for it, and to
    /// anybody else what an unknown room gets.
    fn standing(&self, job: &Job) -> Response {
        if job.caller() == self.caller {
            accepted(job.state())
        } else {
            self.refused(StatusCode::NOT_FOUND, "not_found", None)
        }
    }

    /// Refuse the job made by this request, and answer why.
    async fn refuse_job(
        &self,
        job: &Job,
        status: StatusCode,
        code: &'static str,
        creator: Option<&str>,
    ) -> Response {
        match job::refuse(self.redis, &self.room_id, job.id()).await {
            Ok(true) => {}
            // The worker went on: say where the job is, nothing was refused.
            Ok(false) => {
                if let Ok(Some(stands)) = job::get(self.redis, &self.room_id).await {
                    if stands.state() != JobState::Refused {
                        return self.standing(&stands);
                    }
                }
            }
            // A job left in `asked` is judged again by the worker.
            Err(e) => warn!(error = %e, "meeting delete: refusing the job failed"),
        }
        self.refused(status, code, creator)
    }

    async fn give_back_slot(&self, hour: u64) {
        if let Err(e) = job::return_slot(self.redis, self.caller, hour).await {
            warn!(error = %e, "meeting delete: returning a counted slot failed");
        }
    }

    async fn run(&self) -> Response {
        match job::get(self.redis, &self.room_id).await {
            Ok(Some(job)) if job.state() != JobState::Refused => return self.standing(&job),
            Ok(_) => {}
            Err(e) => return store_failed(e),
        }
        let hour = match job::take_slot(self.redis, self.caller).await {
            Ok(Slot::Taken(hour)) => hour,
            Ok(Slot::Wait(wait)) => {
                let answer = self.refused(StatusCode::TOO_MANY_REQUESTS, "rate_limited", None);
                return ([(header::RETRY_AFTER, wait.to_string())], answer).into_response();
            }
            Err(e) => return store_failed(e),
        };
        // Until a job is written, nothing counts.
        let first = match self.judge_now().await {
            Ok(judged) => judged,
            Err(Failed { why, creator }) => {
                self.give_back_slot(hour).await;
                return self.refused(why.status(), why.code(), creator.as_deref());
            }
        };
        // The judge passes only the room's creator.
        let creator = self.mxid.as_str();
        let new = NewJob {
            room_id: &self.room_id,
            caller: self.caller,
            creator,
        };
        let job = match job::create(self.redis, &new).await {
            Ok(Created::New(job)) => job,
            Ok(Created::Standing(job)) => {
                self.give_back_slot(hour).await;
                return self.standing(&job);
            }
            Err(e) => {
                self.give_back_slot(hour).await;
                return store_failed(e);
            }
        };
        let ended = end_guest_links(self.redis, self.server_name, &self.room_id, &first.state);
        if let Err((status, code)) = ended.await {
            return self.refuse_job(&job, status, code, Some(creator)).await;
        }
        let second = match self.judge_now().await {
            Ok(judged) => judged,
            Err(Failed { why, .. }) => {
                return self
                    .refuse_job(&job, why.status(), why.code(), Some(creator))
                    .await;
            }
        };
        match job::mark_asked(self.redis, &self.room_id, job.id()).await {
            Ok(true) => {}
            Ok(false) => {
                return match job::get(self.redis, &self.room_id).await {
                    Ok(Some(stands)) => self.standing(&stands),
                    Ok(None) => unavailable(),
                    Err(e) => store_failed(e),
                };
            }
            Err(e) => return store_failed(e),
        }
        meeting_delete_accepted(self.caller, &self.room_id, creator);
        if self
            .synapse
            .start_room_delete(&second.room, DeleteKind::Leave)
            .await
            .is_err()
        {
            warn!("meeting delete: the leave was not accepted; the worker goes on");
        }
        accepted(JobState::Closing)
    }
}

fn accepted(state: JobState) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(json!({ "state": state.as_str() })),
    )
        .into_response()
}

fn store_failed(e: anyhow::Error) -> Response {
    warn!(error = %e, "meeting delete: store unavailable");
    unavailable()
}

/// `POST /guest/meetings/delete`.
pub async fn delete(State(state): State<GuestState>, headers: HeaderMap, body: Bytes) -> Response {
    let config = &state.config;
    if !config.meeting_delete_enabled {
        return error(StatusCode::SERVICE_UNAVAILABLE, "disabled");
    }
    let meta = match authorise_deleter(&state, &headers).await {
        Ok(meta) => meta,
        Err(r) => return r,
    };
    let (Some(server_name), Some(synapse)) = (
        config.matrix_server_name.as_deref(),
        state.synapse.as_deref(),
    ) else {
        return unavailable();
    };
    let room_id = match parse_request(&body, server_name) {
        Ok(room_id) => room_id,
        Err(why) => {
            meeting_delete_refused(why.code(), &meta.username, None, None);
            return error(why.status(), why.code());
        }
    };
    let Ok(old_rooms_before_ms) = config.meeting_delete_old_rooms_before_ms() else {
        return unavailable();
    };
    Request {
        redis: &state.redis,
        synapse,
        server_name,
        caller: &meta.username,
        mxid: matrix_user_id(&meta.username, server_name),
        room_id,
        old_rooms_before_ms,
    }
    .run()
    .await
}

/// `GET /guest/meetings/delete`: the caller's own jobs. Also while the switch is off: a
/// started deletion must stay visible.
pub async fn list(State(state): State<GuestState>, headers: HeaderMap) -> Response {
    let meta = match authorise_deleter(&state, &headers).await {
        Ok(meta) => meta,
        Err(r) => return r,
    };
    match job::by_caller(&state.redis, &meta.username).await {
        Ok(jobs) => {
            let jobs: Vec<Value> = jobs
                .iter()
                .map(|j| {
                    json!({
                        "room_id": j.room_id(),
                        "state": j.state().as_str(),
                        "since": j.changed_at(),
                    })
                })
                .collect();
            Json(json!({ "jobs": jobs })).into_response()
        }
        Err(e) => store_failed(e),
    }
}

#[cfg(test)]
pub(super) mod tests {
    //! Over a real socket against a real Redis and a Synapse stand-in that counts every
    //! delete it is asked for.
    use super::*;
    use crate::admin_token::MATRIX_API_SCOPE;
    use crate::config::Config;
    use crate::synapse_client::SynapseClient;
    use serde_json::{json, Value};
    use siwx_oidc::db::guest_invites::{by_room_key, guest_account_key, invite_key, CONTROL_KEY};
    use siwx_oidc::db::guest_records::{by_invite_key, DUE_KEY as GUEST_DUE_KEY};
    use siwx_oidc::db::meeting_delete::{self as job, JobState, NewJob};
    use siwx_oidc::db::{DBClient, RedisClient, TokenKind, TokenMetadata};
    use siwx_oidc::guest_invite::ADMIN_SUBJECT;
    use siwx_oidc::test_support::LogCapture;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    const SERVER: &str = "example.org";
    const PATH: &str = "/guest/meetings/delete";

    /// What happens to the world when Synapse's state is read for the second time.
    #[derive(Clone, Copy, PartialEq)]
    enum Meanwhile {
        Nothing,
        Reopened,
        JobReplaced,
        /// The worker takes the job on, and the meeting is opened again.
        WorkerAhead,
    }

    struct Mock {
        room: String,
        state: Vec<Value>,
        details: Value,
        unknown: bool,
        /// Which read fails ("state" or "details"), with what.
        fail: Option<(&'static str, u16, &'static str)>,
        meanwhile: Meanwhile,
        caller: String,
        state_reads: usize,
        deletes: Vec<Value>,
        delete_status: u16,
    }

    fn nonce() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn mxid(localpart: &str) -> String {
        format!("@{localpart}:{SERVER}")
    }

    fn ev(room: &str, kind: &str, key: &str, sender: &str, content: Value) -> Value {
        json!({"type": kind, "state_key": key, "sender": sender, "content": content,
               "room_id": room, "origin_server_ts": 1_000_000})
    }

    /// An ended, marked meeting of `host`.
    fn meeting(room: &str, host: &str) -> Vec<Value> {
        let h = mxid(host);
        vec![
            ev(
                room,
                "m.room.create",
                "",
                &h,
                json!({"room_version": "11", "m.federate": false,
                       "io.inblock.meet": {"version": 1}}),
            ),
            ev(room, "m.room.member", &h, &h, json!({"membership": "join"})),
            ev(
                room,
                "m.room.power_levels",
                "",
                &h,
                json!({"users": {h.clone(): 100}}),
            ),
            ev(
                room,
                "m.room.join_rules",
                "",
                &h,
                json!({"join_rule": "invite"}),
            ),
            ev(room, "io.inblock.meet", "", &h, json!({"ended": true})),
        ]
    }

    fn member(room: &str, localpart: &str, membership: &str) -> Value {
        let user = mxid(localpart);
        ev(
            room,
            "m.room.member",
            &user,
            &user,
            json!({"membership": membership}),
        )
    }

    struct Env {
        base: String,
        redis: RedisClient,
        mock: Arc<Mutex<Mock>>,
        client: reqwest::Client,
        room: String,
        host: String,
        token: String,
        _turn: tokio::sync::MutexGuard<'static, ()>,
    }

    async fn token_for(
        redis: &RedisClient,
        user: &str,
        did: &str,
        scope: &str,
        exp: i64,
    ) -> String {
        let token = format!("mat_{}", nonce());
        let meta = TokenMetadata {
            username: user.into(),
            device_id: String::new(),
            scope: scope.into(),
            client_id: "c".into(),
            iat: 0,
            exp,
            did: did.into(),
            name: "n".into(),
            kind: Some(TokenKind::Access),
            grant_kind: None,
        };
        redis.set_token(&token, &meta, 300).await.unwrap();
        token
    }

    async fn seed(redis: &RedisClient, user: &str) -> String {
        let scope = format!("openid {MATRIX_API_SCOPE}");
        token_for(redis, user, "did:key:zHost", &scope, i64::MAX).await
    }

    async fn synapse(mock: Arc<Mutex<Mock>>, redis: RedisClient) -> String {
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (mock, redis) = (mock.clone(), redis.clone());
            async move {
                let path = req.uri().path().to_string();
                let method = req.method().clone();
                let body = axum::body::to_bytes(req.into_body(), 1 << 16)
                    .await
                    .unwrap();
                let reply =
                    |code: u16, v: Value| (StatusCode::from_u16(code).unwrap(), v.to_string());
                if path.starts_with("/_synapse/admin/v2/rooms/") && method == "DELETE" {
                    let mut m = mock.lock().unwrap();
                    m.deletes.push(serde_json::from_slice(&body).unwrap());
                    return reply(m.delete_status, json!({"delete_id": "d1"}));
                }
                let Some(rest) = path.strip_prefix("/_synapse/admin/v1/rooms/") else {
                    return reply(200, json!({}));
                };
                let read = if rest.ends_with("/state") {
                    "state"
                } else {
                    "details"
                };
                let (room, caller, replace, ahead) = {
                    let mut m = mock.lock().unwrap();
                    let (mut replace, mut ahead) = (false, false);
                    if read == "state" {
                        m.state_reads += 1;
                        ahead = m.state_reads == 2 && m.meanwhile == Meanwhile::WorkerAhead;
                        if ahead || m.state_reads == 2 && m.meanwhile == Meanwhile::Reopened {
                            for e in &mut m.state {
                                if e["type"] == "io.inblock.meet" {
                                    e["content"] = json!({"ended": false});
                                }
                            }
                        }
                        replace = m.state_reads == 2 && m.meanwhile == Meanwhile::JobReplaced;
                    }
                    (m.room.clone(), m.caller.clone(), replace, ahead)
                };
                if ahead {
                    let j = job::get(&redis, &room).await.unwrap().unwrap();
                    assert!(job::mark_asked(&redis, &room, j.id()).await.unwrap());
                }
                if replace {
                    let old = job::get(&redis, &room).await.unwrap().unwrap();
                    assert!(job::refuse(&redis, &room, old.id()).await.unwrap());
                    let creator = mxid(&caller);
                    let new = NewJob {
                        room_id: &room,
                        caller: &caller,
                        creator: &creator,
                    };
                    job::create(&redis, &new).await.unwrap();
                }
                let m = mock.lock().unwrap();
                if let Some((which, code, text)) = m.fail {
                    if which == read {
                        return (StatusCode::from_u16(code).unwrap(), text.to_string());
                    }
                }
                if m.unknown {
                    return reply(404, json!({"errcode": "M_NOT_FOUND"}));
                }
                match read {
                    "state" => reply(200, json!({"state": m.state})),
                    _ => reply(200, m.details.clone()),
                }
            }
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// The keys of a counter of new jobs: of the last, this and the next hour.
    fn hour_keys(prefix: &str) -> [String; 3] {
        let now = chrono::Utc::now().timestamp() / 3600;
        [now - 1, now, now + 1].map(|hour| format!("{prefix}{hour}"))
    }

    async fn env_with(edit: impl Fn(&mut Config)) -> Option<Env> {
        let turn = crate::guest::TURN_ON_DB_8.lock().await;
        let redis = siwx_oidc::test_support::redis_db(8).await?;
        for key in hour_keys(job::RATE_ALL_KEY) {
            redis.del_raw(&key).await.unwrap();
        }
        redis.del_raw(CONTROL_KEY).await.unwrap();
        let host = format!("host{}", nonce());
        let room = format!("!{}:{SERVER}", nonce());
        let mock = Arc::new(Mutex::new(Mock {
            room: room.clone(),
            state: meeting(&room, &host),
            details: json!({"room_id": room, "public": false}),
            unknown: false,
            fail: None,
            meanwhile: Meanwhile::Nothing,
            caller: host.clone(),
            state_reads: 0,
            deletes: Vec::new(),
            delete_status: 200,
        }));
        let url = synapse(mock.clone(), redis.clone()).await;
        let synapse =
            SynapseClient::new(&url, "secret").with_admin_mint(redis.clone(), "admin".into(), 300);
        let mut config = Config {
            guest_enabled: true,
            meeting_delete_enabled: true,
            base_url: url::Url::parse("https://id.example.org").unwrap(),
            matrix_server_name: Some(SERVER.into()),
            ..Config::default()
        };
        edit(&mut config);
        let app = super::super::routes::router(&config, redis.clone(), Some(Arc::new(synapse)));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let token = seed(&redis, &host).await;
        Some(Env {
            base: format!("http://{addr}"),
            redis,
            mock,
            client: reqwest::Client::new(),
            room,
            host,
            token,
            _turn: turn,
        })
    }

    async fn env() -> Option<Env> {
        env_with(|_| {}).await
    }

    impl Env {
        async fn send(&self, token: &str, body: String) -> reqwest::Response {
            self.client
                .post(format!("{}{PATH}", self.base))
                .bearer_auth(token)
                .header("content-type", "application/json")
                .header("origin", "https://meet.example.org")
                .body(body)
                .send()
                .await
                .unwrap()
        }
        fn body(&self) -> String {
            json!({"room_id": self.room, "confirm_irreversible": true}).to_string()
        }
        /// Status and the body's bytes.
        async fn delete_as(&self, token: &str) -> (u16, String) {
            let r = self.send(token, self.body()).await;
            (r.status().as_u16(), r.text().await.unwrap())
        }
        async fn delete(&self) -> (u16, String) {
            self.delete_as(&self.token).await
        }
        async fn list_as(&self, token: &str) -> (u16, Value) {
            let r = self
                .client
                .get(format!("{}{PATH}", self.base))
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
        }
        fn deletes(&self) -> Vec<Value> {
            self.mock.lock().unwrap().deletes.clone()
        }
        fn reads(&self) -> usize {
            self.mock.lock().unwrap().state_reads
        }
        async fn job_state(&self) -> Option<JobState> {
            job::get(&self.redis, &self.room)
                .await
                .unwrap()
                .map(|j| j.state())
        }
        async fn counted(&self) -> (u64, u64) {
            let mut counts = [0u64; 2];
            let prefixes = [job::rate_key(&self.host), job::RATE_ALL_KEY.into()];
            for (count, prefix) in counts.iter_mut().zip(prefixes) {
                for key in hour_keys(&prefix) {
                    let v = self.redis.get_raw(&key).await.unwrap();
                    *count += v.map_or(0, |v| v.parse::<u64>().unwrap());
                }
            }
            (counts[0], counts[1])
        }
    }

    fn code(status: u16, code: &str) -> (u16, String) {
        (status, json!({ "error": code }).to_string())
    }

    fn state_of(state: &str) -> (u16, String) {
        (202, json!({ "state": state }).to_string())
    }

    #[tokio::test]
    async fn a_switched_off_is_503_before_the_token_is_read_and_the_list_stays() {
        let Some(e) = env_with(|c| c.meeting_delete_enabled = false).await else {
            return;
        };
        assert_eq!(e.delete_as("mat_unknown").await, code(503, "disabled"));
        assert_eq!(e.delete().await, code(503, "disabled"));
        assert_eq!(
            (e.reads(), e.deletes().len(), e.job_state().await),
            (0, 0, None)
        );
        assert_eq!(e.list_as(&e.token).await, (200, json!({"jobs": []})));
    }

    #[tokio::test]
    async fn b_only_a_signed_in_account_with_the_matrix_scope() {
        let Some(e) = env().await else { return };
        let full = format!("openid {MATRIX_API_SCOPE}");
        let user = &e.host;
        let expired = token_for(&e.redis, user, "did:key:z", &full, 1).await;
        let admin = token_for(&e.redis, user, ADMIN_SUBJECT, &full, i64::MAX).await;
        let narrow = token_for(&e.redis, user, "did:key:z", "openid", i64::MAX).await;
        let guest = format!("g{}", nonce());
        e.redis
            .hset_raw_for_test(&guest_account_key(&guest), "state", "active")
            .await;
        let guest = seed(&e.redis, &guest).await;
        for (token, want) in [
            ("mat_unknown", code(401, "invalid_token")),
            (expired.as_str(), code(401, "invalid_token")),
            (admin.as_str(), code(403, "admin_token")),
            (guest.as_str(), code(403, "guest_token")),
            (narrow.as_str(), code(403, "scope")),
        ] {
            assert_eq!(e.delete_as(token).await, want);
            assert_eq!(e.list_as(token).await.0, want.0, "the list: {}", want.1);
        }
        assert_eq!(
            (e.reads(), e.deletes().len(), e.job_state().await),
            (0, 0, None)
        );
    }

    /// On purpose: who may make guest links says nothing about who may delete their room.
    #[tokio::test]
    async fn b_no_guest_host_list_kill_switch_or_ban() {
        use siwx_oidc::db::guest_invites::BANNED_HOSTS_KEY;
        let Some(e) = env_with(|c| c.guest_hosts = vec!["somebody-else".into()]).await else {
            return;
        };
        e.redis
            .hset_raw_for_test(CONTROL_KEY, "disabled", "1")
            .await;
        e.redis.sadd_raw(BANNED_HOSTS_KEY, &e.host).await.unwrap();
        let got = e.delete().await;
        e.redis.del_raw(CONTROL_KEY).await.unwrap();
        e.redis.del_raw(BANNED_HOSTS_KEY).await.unwrap();
        assert_eq!(got, state_of("closing"));
    }

    #[tokio::test]
    async fn c_a_body_that_is_not_the_request_is_refused_before_any_read() {
        let Some(e) = env().await else { return };
        let room = &e.room;
        for (body, want) in [
            (json!({"room_id": room}).to_string(), "bad_request"),
            (
                json!({"room_id": room, "confirm_irreversible": false}).to_string(),
                "bad_request",
            ),
            (
                json!({"room_id": room, "confirm_irreversible": true, "x": 1}).to_string(),
                "bad_request",
            ),
            (json!([room, true]).to_string(), "bad_request"),
            (
                json!({"room_id": "../x", "confirm_irreversible": true}).to_string(),
                "bad_room_id",
            ),
        ] {
            let r = e.send(&e.token, body.clone()).await;
            let got = (r.status().as_u16(), r.text().await.unwrap());
            assert_eq!(got, code(400, want), "{body}");
        }
        let r = e.send(&e.token, format!("{{{}", " ".repeat(5000))).await;
        assert_eq!(r.status().as_u16(), 413);
        assert_eq!(
            (e.reads(), e.deletes().len(), e.job_state().await),
            (0, 0, None)
        );
    }

    #[tokio::test]
    async fn d_the_same_request_again_starts_nothing_and_others_learn_nothing() {
        let Some(e) = env().await else { return };
        assert_eq!(e.delete().await, state_of("closing"));
        let reads = e.reads();
        assert_eq!(e.delete().await, state_of("closing"));
        let other = seed(&e.redis, &format!("o{}", nonce())).await;
        let theirs = e.delete_as(&other).await;
        assert_eq!((e.reads(), e.deletes().len()), (reads, 1));
        assert_eq!(e.counted().await, (1, 1));

        e.mock.lock().unwrap().unknown = true;
        let room = format!("!{}:{SERVER}", nonce());
        let body = json!({"room_id": room, "confirm_irreversible": true}).to_string();
        let r = e.send(&other, body).await;
        let unknown = (r.status().as_u16(), r.text().await.unwrap());
        assert_eq!(theirs, unknown);
        assert_eq!(unknown, code(404, "not_found"));
    }

    #[tokio::test]
    async fn e_the_limits_count_new_jobs_and_say_when_to_come_back() {
        let Some(e) = env().await else { return };
        for (prefix, at) in [
            (job::rate_key(&e.host), "20"),
            (job::RATE_ALL_KEY.into(), "60"),
        ] {
            let keys = hour_keys(&prefix);
            for key in &keys {
                e.redis.set_raw(key, at).await.unwrap();
            }
            let r = e.send(&e.token, e.body()).await;
            assert_eq!(r.status().as_u16(), 429);
            let wait: u64 = r.headers()["retry-after"]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=3600).contains(&wait), "{wait}");
            assert_eq!(r.headers()["access-control-allow-origin"], "*");
            for key in &keys {
                e.redis.del_raw(key).await.unwrap();
            }
        }
        assert_eq!(
            (e.reads(), e.deletes().len(), e.job_state().await),
            (0, 0, None)
        );
    }

    #[tokio::test]
    async fn e_a_request_that_makes_no_job_is_not_counted() {
        let Some(e) = env().await else { return };
        e.mock.lock().unwrap().unknown = true;
        assert_eq!(e.delete().await, code(404, "not_found"));
        assert_eq!(e.counted().await, (0, 0));
    }

    #[tokio::test]
    async fn e_limits_that_cannot_be_read_refuse() {
        let Some(e) = env().await else { return };
        for key in hour_keys(&job::rate_key(&e.host)) {
            e.redis.sadd_raw(&key, "not a counter").await.unwrap();
        }
        assert_eq!(e.delete().await, code(503, "unavailable"));
        assert_eq!(
            (e.reads(), e.deletes().len(), e.job_state().await),
            (0, 0, None)
        );
    }

    #[tokio::test]
    async fn f_an_unknown_room_and_a_failed_read_make_no_job() {
        let Some(e) = env().await else { return };
        e.mock.lock().unwrap().unknown = true;
        assert_eq!(e.delete().await, code(404, "not_found"));
        e.mock.lock().unwrap().unknown = false;
        for fail in [
            ("state", 500, "{}"),
            ("state", 429, "{}"),
            ("state", 200, "not json"),
            ("details", 500, "{}"),
            ("details", 200, "not json"),
        ] {
            e.mock.lock().unwrap().fail = Some(fail);
            assert_eq!(e.delete().await, code(503, "unavailable"), "{fail:?}");
        }
        assert_eq!((e.deletes().len(), e.job_state().await), (0, None));
        assert_eq!(e.counted().await, (0, 0));
    }

    /// Somebody writes the marker into a team room: the marker alone never counts.
    #[tokio::test]
    async fn f_a_forged_marker_in_a_team_room_is_refused() {
        let Some(e) =
            env_with(|c| c.meeting_delete_old_rooms_before = Some("1970-01-01T00:00:01Z".into()))
                .await
        else {
            return;
        };
        // Made after the date (the create event says 1000 seconds after 1970).
        e.mock.lock().unwrap().state[0]["content"]
            .as_object_mut()
            .unwrap()
            .remove("io.inblock.meet");
        assert_eq!(e.delete().await, code(409, "not_a_meeting"));
        assert_eq!((e.deletes().len(), e.job_state().await), (0, None));
    }

    #[tokio::test]
    async fn f_an_old_room_of_its_only_administrator_is_accepted() {
        let Some(e) =
            env_with(|c| c.meeting_delete_old_rooms_before = Some("2000-01-01T00:00:00Z".into()))
                .await
        else {
            return;
        };
        e.mock.lock().unwrap().state[0]["content"]
            .as_object_mut()
            .unwrap()
            .remove("io.inblock.meet");
        assert_eq!(e.delete().await, state_of("closing"));
    }

    /// One invite of `host` for the room with one live guest. Returns the invite id and
    /// the guest.
    pub(in crate::guest) async fn invite_with_guest(
        redis: &RedisClient,
        room: &str,
        host: &str,
    ) -> (String, String) {
        let (id, guest) = (nonce(), format!("guest{}", nonce()));
        redis.sadd_raw(&by_room_key(host, room), &id).await.unwrap();
        for (field, value) in [("host", host), ("state", "active")] {
            redis
                .hset_raw_for_test(&invite_key(&id), field, value)
                .await;
        }
        let record = guest_account_key(&guest);
        for (field, value) in [("state", "active"), ("deadline", "9999999999")] {
            redis.hset_raw_for_test(&record, field, value).await;
        }
        redis.sadd_raw(&by_invite_key(&id), &guest).await.unwrap();
        (id, guest)
    }

    pub(in crate::guest) async fn invite_state(id: &str) -> String {
        let url = siwx_oidc::test_support::redis_db_url(8);
        let client = bb8_redis::redis::Client::open(url.as_str()).unwrap();
        let mut conn = client.get_multiplexed_async_connection().await.unwrap();
        bb8_redis::redis::cmd("HGET")
            .arg(invite_key(id))
            .arg("state")
            .query_async(&mut conn)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn g_the_guest_links_of_every_member_and_former_member_end() {
        let Some(e) = env().await else { return };
        let others: Vec<String> = ["invite", "leave", "ban"]
            .iter()
            .map(|membership| {
                let user = format!("m{}", nonce());
                let event = member(&e.room, &user, membership);
                e.mock.lock().unwrap().state.push(event);
                user
            })
            .collect();
        let mut invites = vec![invite_with_guest(&e.redis, &e.room, &e.host).await];
        for user in &others {
            invites.push(invite_with_guest(&e.redis, &e.room, user).await);
        }
        assert_eq!(e.delete().await, state_of("closing"));
        for (id, guest) in invites {
            assert_eq!(invite_state(&id).await, "revoked");
            let due = e.redis.zscore_for_test(GUEST_DUE_KEY, &guest).await;
            assert!(due.is_some_and(|d| d < 9e9), "moved to now: {due:?}");
        }
    }

    #[tokio::test]
    async fn g_a_revoke_that_fails_refuses_the_job() {
        let Some(e) = env().await else { return };
        e.redis
            .set_raw(&by_room_key(&e.host, &e.room), "not a set")
            .await
            .unwrap();
        assert_eq!(e.delete().await, code(503, "unavailable"));
        assert_eq!(
            (e.deletes().len(), e.job_state().await),
            (0, Some(JobState::Refused))
        );
    }

    #[tokio::test]
    async fn g_a_room_with_too_many_members_is_refused() {
        let Some(e) = env().await else { return };
        // The host and 1000 more.
        for i in 0..1000 {
            let event = member(&e.room, &format!("m{i}"), "leave");
            e.mock.lock().unwrap().state.push(event);
        }
        assert_eq!(e.delete().await, code(409, "too_many_members"));
        assert_eq!(
            (e.deletes().len(), e.job_state().await),
            (0, Some(JobState::Refused))
        );
    }

    #[tokio::test]
    async fn h_a_meeting_opened_again_between_the_two_reads_is_refused() {
        let Some(e) = env().await else { return };
        e.mock.lock().unwrap().meanwhile = Meanwhile::Reopened;
        assert_eq!(e.delete().await, code(409, "meeting_open"));
        assert_eq!(e.reads(), 2);
        assert_eq!(
            (e.deletes().len(), e.job_state().await),
            (0, Some(JobState::Refused))
        );
    }

    #[tokio::test]
    async fn h_a_job_the_worker_took_on_is_not_told_as_refused() {
        let Some(e) = env().await else { return };
        let log = LogCapture::start();
        e.mock.lock().unwrap().meanwhile = Meanwhile::WorkerAhead;
        assert_eq!(e.delete().await, state_of("closing"));
        assert_eq!(
            (e.deletes().len(), e.job_state().await),
            (0, Some(JobState::Closing))
        );
        let out = log.output();
        let refusal = out
            .lines()
            .any(|l| l.contains(&e.room) && l.contains("refused"));
        assert!(!refusal, "{out}");
    }

    #[tokio::test]
    async fn i_a_request_whose_job_was_replaced_answers_with_the_one_that_stands() {
        let Some(e) = env().await else { return };
        e.mock.lock().unwrap().meanwhile = Meanwhile::JobReplaced;
        assert_eq!(e.delete().await, state_of("asked"));
        assert_eq!(
            (e.deletes().len(), e.job_state().await),
            (0, Some(JobState::Asked))
        );
    }

    #[tokio::test]
    async fn k_one_leave_is_asked_for_and_the_answer_is_closing() {
        let Some(e) = env().await else { return };
        assert_eq!(e.delete().await, state_of("closing"));
        assert_eq!(e.deletes(), [json!({"block": false, "purge": false})]);
        assert_eq!(e.reads(), 2, "judged twice");
        assert_eq!(e.job_state().await, Some(JobState::Closing));
        assert_eq!(e.counted().await, (1, 1));
    }

    #[tokio::test]
    async fn k_a_leave_that_fails_still_answers_closing() {
        let Some(e) = env().await else { return };
        e.mock.lock().unwrap().delete_status = 500;
        assert_eq!(e.delete().await, state_of("closing"));
        assert_eq!(e.deletes().len(), 1);
        assert_eq!(e.job_state().await, Some(JobState::Closing));
    }

    #[tokio::test]
    async fn twenty_equal_requests_at_once_give_one_job_and_one_leave() {
        let Some(e) = env().await else { return };
        let e = Arc::new(e);
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let e = e.clone();
            set.spawn(async move { e.delete().await });
        }
        for (status, body) in set.join_all().await {
            assert_eq!(status, 202, "{body}");
        }
        assert_eq!(e.deletes().len(), 1);
        assert_eq!(e.counted().await, (1, 1));
        let (_, list) = e.list_as(&e.token).await;
        assert_eq!(list["jobs"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_list_shows_the_callers_own_jobs_and_nothing_else() {
        let Some(e) = env().await else { return };
        assert_eq!(e.delete().await, state_of("closing"));
        let (status, list) = e.list_as(&e.token).await;
        assert_eq!(status, 200);
        let jobs = list["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0]["room_id"], json!(e.room));
        assert_eq!(jobs[0]["state"], "closing");
        assert!(jobs[0]["since"].as_i64().unwrap() > 1_700_000_000);
        assert_eq!(jobs[0].as_object().unwrap().len(), 3);
        let other = seed(&e.redis, &format!("o{}", nonce())).await;
        assert_eq!(e.list_as(&other).await, (200, json!({"jobs": []})));
    }

    /// The deletion events name the room, no other line does, and none holds the token.
    #[tokio::test]
    async fn only_the_deletion_event_names_the_room() {
        let Some(e) = env().await else { return };
        let log = LogCapture::start();
        e.mock.lock().unwrap().meanwhile = Meanwhile::Reopened;
        assert_eq!(e.delete().await.0, 409);
        {
            let mut m = e.mock.lock().unwrap();
            m.state = meeting(&e.room, &e.host);
            m.delete_status = 500;
        }
        assert_eq!(e.delete().await.0, 202);
        let out = log.output();
        let named: Vec<&str> = out.lines().filter(|l| l.contains(&e.room)).collect();
        assert_eq!(named.len(), 2, "{out}");
        for (line, step) in named.iter().zip(["refused", "accepted"]) {
            for part in [
                "meeting_delete",
                step,
                e.host.as_str(),
                mxid(&e.host).as_str(),
            ] {
                assert!(line.contains(part), "{part} in {line}");
            }
        }
        assert!(named[0].contains("meeting_open"), "{}", named[0]);
        assert!(!out.contains(&e.token));
    }
}
