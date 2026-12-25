//! Who may delete which meeting room. Pure functions: the handler reads Synapse and the
//! token store, these decide. Whatever is missing or of the wrong type refuses.

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use siwx_oidc::db::meeting_delete::Job;
use siwx_oidc::guest_room_audit::valid_room_id;

use crate::admin_token::MATRIX_API_SCOPE;

/// The unstable MSC2967 spelling of [`MATRIX_API_SCOPE`], accepted like the stable one.
const MATRIX_API_SCOPE_UNSTABLE: &str = "urn:matrix:org.matrix.msc2967.client:api:*";

/// Largest request body.
const MAX_BODY_BYTES: usize = 4096;

/// Both the create content key of the mark and the type of the state marker.
const MEETING: &str = "io.inblock.meet";

/// The power a host has.
const HOST_LEVEL: i64 = 100;

/// The only room version the portal has ever made meetings in.
const ROOM_VERSION: &str = "11";

/// Why a request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadRequest,
    BadRoomId,
    NotFound,
    NotHost,
    RoomVersion,
    NotAMeeting,
    Federates,
    RoomType,
    Upgraded,
    JoinRule,
    Alias,
    Public,
    RemoteMembers,
    MeetingOpen,
    /// Synapse answered something that cannot be judged.
    Unavailable,
}

impl Refusal {
    /// The fixed code the caller sees.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::BadRequest => "bad_request",
            Refusal::BadRoomId => "bad_room_id",
            Refusal::NotFound => "not_found",
            Refusal::NotHost => "not_host",
            Refusal::RoomVersion => "room_version",
            Refusal::NotAMeeting => "not_a_meeting",
            Refusal::Federates => "room_federates",
            Refusal::RoomType => "room_type",
            Refusal::Upgraded => "room_upgraded",
            Refusal::JoinRule => "room_join_rule",
            Refusal::Alias => "room_alias",
            Refusal::Public => "room_public",
            Refusal::RemoteMembers => "remote_members",
            Refusal::MeetingOpen => "meeting_open",
            Refusal::Unavailable => "unavailable",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            Refusal::BadRequest | Refusal::BadRoomId => StatusCode::BAD_REQUEST,
            Refusal::NotFound => StatusCode::NOT_FOUND,
            Refusal::NotHost => StatusCode::FORBIDDEN,
            Refusal::RoomVersion
            | Refusal::NotAMeeting
            | Refusal::Federates
            | Refusal::RoomType
            | Refusal::Upgraded
            | Refusal::JoinRule
            | Refusal::Alias
            | Refusal::Public
            | Refusal::RemoteMembers
            | Refusal::MeetingOpen => StatusCode::CONFLICT,
            Refusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// The request body `{room_id, confirm_irreversible}`. Returns the room id.
pub fn parse_request(body: &[u8], server_name: &str) -> Result<String, Refusal> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        room_id: String,
        confirm_irreversible: bool,
    }
    // serde would also take a two-element array for the struct.
    if body.len() > MAX_BODY_BYTES || body.trim_ascii_start().first() != Some(&b'{') {
        return Err(Refusal::BadRequest);
    }
    let body: Body = serde_json::from_slice(body).map_err(|_| Refusal::BadRequest)?;
    if !body.confirm_irreversible {
        return Err(Refusal::BadRequest);
    }
    if !valid_room_id(&body.room_id, server_name) {
        return Err(Refusal::BadRoomId);
    }
    Ok(body.room_id)
}

/// Whether the token's scope carries the Matrix client API, as a whole scope.
pub fn scope_allows(scope: &str) -> bool {
    scope
        .split(' ')
        .any(|s| s == MATRIX_API_SCOPE || s == MATRIX_API_SCOPE_UNSTABLE)
}

/// What Synapse's admin API says about one room.
pub struct RoomFacts<'a> {
    /// The room that was asked about.
    pub room_id: &'a str,
    pub server_name: &'a str,
    /// The `state` array of `GET /_synapse/admin/v1/rooms/{id}/state`.
    pub state: &'a Value,
    /// The body of `GET /_synapse/admin/v1/rooms/{id}`.
    pub details: &'a Value,
}

/// A room that may be erased. Only [`judge`] makes one, or a job whose leave was asked
/// for, which is a room [`judge`] passed twice.
#[derive(Debug)]
pub struct ErasableRoom {
    room_id: String,
}

impl ErasableRoom {
    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    /// The room of a job that may no longer be refused; `None` before that.
    #[allow(dead_code)] // The worker is the first user.
    pub fn from_job(job: &Job) -> Option<Self> {
        job.leave_asked().then(|| Self {
            room_id: job.room_id().to_string(),
        })
    }

    /// For the tests of the calls to Synapse.
    #[cfg(test)]
    pub(crate) fn for_test(room_id: &str) -> Self {
        Self {
            room_id: room_id.to_string(),
        }
    }
}

/// Whether `caller` (a Matrix user id) may delete the room. The first failed check ends it.
/// `old_rooms_before_ms`: rooms made before this may be erased without the mark.
pub fn judge(
    facts: &RoomFacts<'_>,
    caller: &str,
    old_rooms_before_ms: Option<i64>,
) -> Result<ErasableRoom, Refusal> {
    let state = State::parse(facts.state, facts.room_id)?;

    // B1: a member who is joined now. Anyone else learns nothing about the room.
    let member = state.one("m.room.member", caller)?;
    if member.and_then(|e| e["content"]["membership"].as_str()) != Some("join") {
        return Err(Refusal::NotFound);
    }

    // B2: the creator, with an explicit integer 100 of their own.
    let create = state
        .one("m.room.create", "")?
        .ok_or(Refusal::Unavailable)?;
    if create["sender"].as_str() != Some(caller) {
        return Err(Refusal::NotHost);
    }
    let power = state
        .one("m.room.power_levels", "")?
        .map(|e| &e["content"])
        .ok_or(Refusal::NotHost)?;
    if !level(&power["users"][caller]).is_some_and(|l| l >= HOST_LEVEL) {
        return Err(Refusal::NotHost);
    }
    // Absent means 0. Whatever it is, it gives nobody the right to delete.
    if let Some(default) = power.get("users_default") {
        if !level(default).is_some_and(|l| l < HOST_LEVEL) {
            return Err(Refusal::NotHost);
        }
    }

    // B3
    let content = &create["content"];
    if content["room_version"].as_str() != Some(ROOM_VERSION) {
        return Err(Refusal::RoomVersion);
    }

    // B4: the mark in the create event, which nobody can replace.
    // B5: without it, only an old room that nobody else runs and that was ended as a meeting.
    let marked = level(&content[MEETING]["version"]) == Some(1);
    let marker = state.one(MEETING, "")?;
    if !marked {
        let sole = power["users"].as_object().is_some_and(|users| {
            users
                .iter()
                .all(|(user, l)| user == caller || level(l).is_some_and(|l| l < HOST_LEVEL))
        });
        let old = matches!(
            (level(&create["origin_server_ts"]), old_rooms_before_ms),
            (Some(made), Some(before)) if made < before
        );
        if !(sole && old && marker.is_some()) {
            return Err(Refusal::NotAMeeting);
        }
    }

    // B6
    if content.get("m.federate") != Some(&Value::Bool(false)) {
        return Err(Refusal::Federates);
    }
    if content.get("type").is_some() {
        return Err(Refusal::RoomType);
    }
    if content.get("predecessor").is_some() || state.one("m.room.tombstone", "")?.is_some() {
        return Err(Refusal::Upgraded);
    }
    let join_rule = state
        .one("m.room.join_rules", "")?
        .and_then(|e| e["content"]["join_rule"].as_str());
    // An open or knock door passes here and is refused as an open meeting in B8.
    let closed = match join_rule {
        Some("invite") => true,
        Some("knock" | "public") => false,
        _ => return Err(Refusal::JoinRule),
    };
    if let Some(alias) = state.one("m.room.canonical_alias", "")? {
        if !alias["content"].as_object().is_some_and(|c| c.is_empty()) {
            return Err(Refusal::Alias);
        }
    }
    if facts.details["room_id"].as_str() != Some(facts.room_id) {
        return Err(Refusal::Unavailable);
    }
    match facts.details["public"].as_bool() {
        Some(false) => {}
        Some(true) => return Err(Refusal::Public),
        None => return Err(Refusal::Unavailable),
    }

    // B7: nobody from another server is in, invited or knocking.
    let remote = state.0.iter().any(|e| {
        e["type"] == "m.room.member"
            && e["state_key"]
                .as_str()
                .and_then(|user| user.split_once(':'))
                .is_none_or(|(_, server)| server != facts.server_name)
            && !matches!(e["content"]["membership"].as_str(), Some("leave" | "ban"))
    });
    if remote {
        return Err(Refusal::RemoteMembers);
    }

    // B8: ended, and the door still shut.
    let ended = marker.is_some_and(|e| e["content"]["ended"] == Value::Bool(true));
    if !(ended && closed) {
        return Err(Refusal::MeetingOpen);
    }

    Ok(ErasableRoom {
        room_id: facts.room_id.to_string(),
    })
}

/// The state array of the room that was asked about: every entry names it and has a
/// string `type` and `state_key`.
struct State<'a>(&'a [Value]);

impl<'a> State<'a> {
    fn parse(state: &'a Value, room_id: &str) -> Result<Self, Refusal> {
        let events = state.as_array().ok_or(Refusal::Unavailable)?;
        if events.iter().any(|e| {
            !e["type"].is_string()
                || !e["state_key"].is_string()
                || e["room_id"].as_str() != Some(room_id)
        }) {
            return Err(Refusal::Unavailable);
        }
        Ok(Self(events))
    }

    /// The one event of this type and key. Two of them cannot be judged.
    fn one(&self, kind: &str, key: &str) -> Result<Option<&'a Value>, Refusal> {
        let mut found = self
            .0
            .iter()
            .filter(|e| e["type"] == kind && e["state_key"] == key);
        let first = found.next();
        match found.next() {
            None => Ok(first),
            Some(_) => Err(Refusal::Unavailable),
        }
    }
}

/// An integer as written: no strings, no floats.
fn level(v: &Value) -> Option<i64> {
    v.as_i64()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERVER: &str = "example.org";
    const ROOM: &str = "!abc:example.org";
    const HOST: &str = "@host:example.org";
    const OTHER: &str = "@other:example.org";
    const REMOTE: &str = "@far:elsewhere.net";
    /// The date before which unmarked rooms may be erased.
    const CUTOFF: i64 = 1_000_000;

    fn ev(kind: &str, key: &str, content: Value) -> Value {
        json!({"type": kind, "state_key": key, "sender": HOST, "content": content,
               "origin_server_ts": CUTOFF + 5, "room_id": ROOM})
    }

    #[derive(Clone)]
    struct Room {
        state: Value,
        details: Value,
    }

    impl Room {
        fn events(&mut self) -> &mut Vec<Value> {
            self.state.as_array_mut().unwrap()
        }

        fn event(&mut self, kind: &str, key: &str) -> &mut Value {
            self.events()
                .iter_mut()
                .find(|e| e["type"] == kind && e["state_key"] == key)
                .unwrap()
        }

        fn content(&mut self, kind: &str) -> &mut Value {
            &mut self.event(kind, "")["content"]
        }

        fn drop_event(&mut self, kind: &str) {
            self.events().retain(|e| e["type"] != kind);
        }

        fn add(&mut self, event: Value) {
            self.events().push(event);
        }

        fn member(&mut self, user: &str, membership: &str) {
            self.add(ev("m.room.member", user, json!({"membership": membership})));
        }

        fn power(&mut self, user: &str, level: Value) {
            self.content("m.room.power_levels")["users"][user] = level;
        }

        fn created_at(&mut self, ts: i64) {
            self.event("m.room.create", "")["origin_server_ts"] = json!(ts);
        }

        fn unmark(&mut self) {
            self.content("m.room.create")
                .as_object_mut()
                .unwrap()
                .remove(MEETING);
        }

        fn judge(&self, caller: &str, before: Option<i64>) -> Result<String, &'static str> {
            let facts = RoomFacts {
                room_id: ROOM,
                server_name: SERVER,
                state: &self.state,
                details: &self.details,
            };
            judge(&facts, caller, before)
                .map(|r| r.room_id().to_string())
                .map_err(Refusal::code)
        }
    }

    /// An ended meeting with the mark, made after the cutoff.
    fn marked() -> Room {
        let state = json!([
            ev(
                "m.room.create",
                "",
                json!({"room_version": "11", "m.federate": false, MEETING: {"version": 1}}),
            ),
            ev("m.room.member", HOST, json!({"membership": "join"})),
            ev("m.room.member", OTHER, json!({"membership": "join"})),
            ev(
                "m.room.power_levels",
                "",
                json!({"users": {HOST: 100}, "users_default": 0}),
            ),
            ev("m.room.join_rules", "", json!({"join_rule": "invite"})),
            ev(MEETING, "", json!({"ended": true})),
        ]);
        Room {
            state,
            details: json!({"room_id": ROOM, "public": false}),
        }
    }

    /// An ended meeting from before the mark existed.
    fn old() -> Room {
        let mut room = marked();
        room.unmark();
        room.created_at(CUTOFF - 1);
        room
    }

    type Change = fn(&mut Room);

    fn check(base: fn() -> Room, table: &[(&str, Change, Result<(), &str>)]) {
        for (name, change, expected) in table {
            let mut room = base();
            change(&mut room);
            let got = room.judge(HOST, Some(CUTOFF));
            let want = expected.map(|()| ROOM.to_string());
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn good_rooms_pass() {
        assert_eq!(marked().judge(HOST, Some(CUTOFF)), Ok(ROOM.to_string()));
        assert_eq!(marked().judge(HOST, None), Ok(ROOM.to_string()));
        assert_eq!(old().judge(HOST, Some(CUTOFF)), Ok(ROOM.to_string()));
    }

    #[test]
    fn b1_only_a_joined_member_learns_about_the_room() {
        let nf = Err("not_found");
        check(
            marked,
            &[
                (
                    "left",
                    |r| r.event("m.room.member", HOST)["content"] = json!({"membership": "leave"}),
                    nf,
                ),
                (
                    "invited",
                    |r| r.event("m.room.member", HOST)["content"] = json!({"membership": "invite"}),
                    nf,
                ),
                (
                    "banned",
                    |r| r.event("m.room.member", HOST)["content"] = json!({"membership": "ban"}),
                    nf,
                ),
                (
                    "no member event",
                    |r| r.events().retain(|e| e["state_key"] != HOST),
                    nf,
                ),
                (
                    "membership not a string",
                    |r| r.event("m.room.member", HOST)["content"] = json!({"membership": ["join"]}),
                    nf,
                ),
                ("empty state", |r| r.state = json!([]), nf),
            ],
        );
        // Same answer for a stranger, whatever else is wrong with the room.
        let mut room = marked();
        room.details = Value::Null;
        room.drop_event("m.room.create");
        assert_eq!(
            room.judge("@mallory:example.org", Some(CUTOFF)),
            Err("not_found")
        );
        assert_eq!(Refusal::NotFound.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn b2_only_the_creator_with_an_explicit_100() {
        let nh = Err("not_host");
        check(
            marked,
            &[
                ("99", |r| r.power(HOST, json!(99)), nh),
                ("100", |r| r.power(HOST, json!(100)), Ok(())),
                ("101", |r| r.power(HOST, json!(101)), Ok(())),
                ("string", |r| r.power(HOST, json!("100")), nh),
                ("float", |r| r.power(HOST, json!(100.0)), nh),
                ("null", |r| r.power(HOST, Value::Null), nh),
                (
                    "missing",
                    |r| r.content("m.room.power_levels")["users"] = json!({}),
                    nh,
                ),
                (
                    "no users map",
                    |r| *r.content("m.room.power_levels") = json!({}),
                    nh,
                ),
                (
                    "no power event",
                    |r| r.drop_event("m.room.power_levels"),
                    nh,
                ),
                (
                    "only through the default",
                    |r| {
                        *r.content("m.room.power_levels") =
                            json!({"users": {}, "users_default": 100})
                    },
                    nh,
                ),
                (
                    "default 100",
                    |r| r.content("m.room.power_levels")["users_default"] = json!(100),
                    nh,
                ),
                (
                    "default 99",
                    |r| r.content("m.room.power_levels")["users_default"] = json!(99),
                    Ok(()),
                ),
                (
                    "default a string",
                    |r| r.content("m.room.power_levels")["users_default"] = json!("0"),
                    nh,
                ),
                (
                    "default missing",
                    |r| {
                        r.content("m.room.power_levels")
                            .as_object_mut()
                            .unwrap()
                            .remove("users_default");
                    },
                    Ok(()),
                ),
                (
                    "created by somebody else",
                    |r| r.event("m.room.create", "")["sender"] = json!(OTHER),
                    nh,
                ),
                (
                    "no create sender",
                    |r| {
                        r.event("m.room.create", "")
                            .as_object_mut()
                            .unwrap()
                            .remove("sender");
                    },
                    nh,
                ),
            ],
        );
        assert_eq!(Refusal::NotHost.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn b2_a_second_person_at_100_in_a_marked_room() {
        let mut room = marked();
        room.power(OTHER, json!(100));
        assert_eq!(room.judge(OTHER, Some(CUTOFF)), Err("not_host"));
        assert_eq!(room.judge(HOST, Some(CUTOFF)), Ok(ROOM.to_string()));
    }

    #[test]
    fn b3_room_version_11_only() {
        let rv = Err("room_version");
        check(
            marked,
            &[
                (
                    "1",
                    |r| r.content("m.room.create")["room_version"] = json!("1"),
                    rv,
                ),
                (
                    "10",
                    |r| r.content("m.room.create")["room_version"] = json!("10"),
                    rv,
                ),
                (
                    "12",
                    |r| r.content("m.room.create")["room_version"] = json!("12"),
                    rv,
                ),
                (
                    "12 with additional creators",
                    |r| {
                        r.content("m.room.create")["room_version"] = json!("12");
                        r.content("m.room.create")["additional_creators"] = json!([OTHER]);
                    },
                    rv,
                ),
                (
                    "number",
                    |r| r.content("m.room.create")["room_version"] = json!(11),
                    rv,
                ),
                (
                    "missing",
                    |r| {
                        r.content("m.room.create")
                            .as_object_mut()
                            .unwrap()
                            .remove("room_version");
                    },
                    rv,
                ),
            ],
        );
    }

    #[test]
    fn b4_the_mark() {
        let no = Err("not_a_meeting");
        // The good marked room was made after the cutoff, so without the mark it stays.
        check(
            marked,
            &[
                ("no mark", |r| r.unmark(), no),
                (
                    "version a string",
                    |r| r.content("m.room.create")[MEETING] = json!({"version": "1"}),
                    no,
                ),
                (
                    "version 2",
                    |r| r.content("m.room.create")[MEETING] = json!({"version": 2}),
                    no,
                ),
                (
                    "version a float",
                    |r| r.content("m.room.create")[MEETING] = json!({"version": 1.0}),
                    no,
                ),
                (
                    "version missing",
                    |r| r.content("m.room.create")[MEETING] = json!({}),
                    no,
                ),
                (
                    "mark not an object",
                    |r| r.content("m.room.create")[MEETING] = json!(true),
                    no,
                ),
                (
                    "another admin does not matter",
                    |r| r.power(OTHER, json!(100)),
                    Ok(()),
                ),
                (
                    "another's odd level does not matter",
                    |r| r.power(OTHER, json!("100")),
                    Ok(()),
                ),
            ],
        );
    }

    #[test]
    fn b5_old_rooms_and_the_forged_marker() {
        let no = Err("not_a_meeting");
        check(
            old,
            &[
                ("made at the limit", |r| r.created_at(CUTOFF), no),
                ("made after it", |r| r.created_at(CUTOFF + 1), no),
                ("one before", |r| r.created_at(CUTOFF - 1), Ok(())),
                (
                    "time a string",
                    |r| r.event("m.room.create", "")["origin_server_ts"] = json!("1"),
                    no,
                ),
                (
                    "time missing",
                    |r| {
                        r.event("m.room.create", "")
                            .as_object_mut()
                            .unwrap()
                            .remove("origin_server_ts");
                    },
                    no,
                ),
                ("second admin", |r| r.power(OTHER, json!(100)), no),
                ("second above 100", |r| r.power(OTHER, json!(9000)), no),
                ("second at 99", |r| r.power(OTHER, json!(99)), Ok(())),
                ("second a string", |r| r.power(OTHER, json!("100")), no),
                (
                    "absent user at 100",
                    |r| r.power("@gone:example.org", json!(100)),
                    no,
                ),
                ("no state marker", |r| r.drop_event(MEETING), no),
                (
                    "marker under a state key",
                    |r| r.event(MEETING, "")["state_key"] = json!("x"),
                    no,
                ),
            ],
        );
        assert_eq!(old().judge(HOST, None), Err("not_a_meeting"));
        // The state marker never makes a room a meeting: made after the date, no mark.
        for sender in [OTHER, HOST] {
            let mut room = marked();
            room.unmark();
            room.event(MEETING, "")["sender"] = json!(sender);
            assert_eq!(
                room.judge(HOST, Some(CUTOFF)),
                Err("not_a_meeting"),
                "{sender}"
            );
        }
    }

    #[test]
    fn b6_one_class_each() {
        check(
            marked,
            &[
                (
                    "federate true",
                    |r| r.content("m.room.create")["m.federate"] = json!(true),
                    Err("room_federates"),
                ),
                (
                    "federate a string",
                    |r| r.content("m.room.create")["m.federate"] = json!("false"),
                    Err("room_federates"),
                ),
                (
                    "federate missing",
                    |r| {
                        r.content("m.room.create")
                            .as_object_mut()
                            .unwrap()
                            .remove("m.federate");
                    },
                    Err("room_federates"),
                ),
                (
                    "space",
                    |r| r.content("m.room.create")["type"] = json!("m.space"),
                    Err("room_type"),
                ),
                (
                    "type null",
                    |r| r.content("m.room.create")["type"] = Value::Null,
                    Err("room_type"),
                ),
                (
                    "upgraded",
                    |r| {
                        r.content("m.room.create")["predecessor"] =
                            json!({"room_id": "!x:example.org"})
                    },
                    Err("room_upgraded"),
                ),
                (
                    "replaced by a newer room",
                    |r| {
                        r.add(ev(
                            "m.room.tombstone",
                            "",
                            json!({"replacement_room": "!x:example.org"}),
                        ))
                    },
                    Err("room_upgraded"),
                ),
                (
                    "restricted",
                    |r| r.content("m.room.join_rules")["join_rule"] = json!("restricted"),
                    Err("room_join_rule"),
                ),
                (
                    "knock_restricted",
                    |r| r.content("m.room.join_rules")["join_rule"] = json!("knock_restricted"),
                    Err("room_join_rule"),
                ),
                (
                    "private",
                    |r| r.content("m.room.join_rules")["join_rule"] = json!("private"),
                    Err("room_join_rule"),
                ),
                (
                    "join rule not a string",
                    |r| r.content("m.room.join_rules")["join_rule"] = json!(1),
                    Err("room_join_rule"),
                ),
                (
                    "no join rules",
                    |r| r.drop_event("m.room.join_rules"),
                    Err("room_join_rule"),
                ),
                (
                    "alias",
                    |r| {
                        r.add(ev(
                            "m.room.canonical_alias",
                            "",
                            json!({"alias": "#a:example.org"}),
                        ))
                    },
                    Err("room_alias"),
                ),
                (
                    "alt alias",
                    |r| {
                        r.add(ev(
                            "m.room.canonical_alias",
                            "",
                            json!({"alt_aliases": ["#a:example.org"]}),
                        ))
                    },
                    Err("room_alias"),
                ),
                (
                    "removed alias",
                    |r| r.add(ev("m.room.canonical_alias", "", json!({}))),
                    Ok(()),
                ),
                (
                    "public",
                    |r| r.details["public"] = json!(true),
                    Err("room_public"),
                ),
            ],
        );
    }

    #[test]
    fn b7_remote_members() {
        let remote = Err("remote_members");
        check(
            marked,
            &[
                ("joined", |r| r.member(REMOTE, "join"), remote),
                ("invited", |r| r.member(REMOTE, "invite"), remote),
                ("knocking", |r| r.member(REMOTE, "knock"), remote),
                ("unknown membership", |r| r.member(REMOTE, "?"), remote),
                (
                    "no membership",
                    |r| r.add(ev("m.room.member", REMOTE, json!({}))),
                    remote,
                ),
                ("no server part", |r| r.member("@odd", "join"), remote),
                (
                    "look-alike server",
                    |r| r.member("@a:example.org.evil", "join"),
                    remote,
                ),
                ("left", |r| r.member(REMOTE, "leave"), Ok(())),
                ("banned", |r| r.member(REMOTE, "ban"), Ok(())),
            ],
        );
    }

    #[test]
    fn b8_ended_and_closed() {
        let open = Err("meeting_open");
        let table: &[(&str, Change, Result<(), &str>)] = &[
            (
                "running",
                |r| r.content(MEETING)["ended"] = json!(false),
                open,
            ),
            (
                "ended a string",
                |r| r.content(MEETING)["ended"] = json!("true"),
                open,
            ),
            ("ended missing", |r| *r.content(MEETING) = json!({}), open),
            ("no marker", |r| r.drop_event(MEETING), open),
            (
                "ended, knock door",
                |r| r.content("m.room.join_rules")["join_rule"] = json!("knock"),
                open,
            ),
            (
                "ended, open door",
                |r| r.content("m.room.join_rules")["join_rule"] = json!("public"),
                open,
            ),
            (
                "running, knock door",
                |r| {
                    r.content(MEETING)["ended"] = json!(false);
                    r.content("m.room.join_rules")["join_rule"] = json!("knock");
                },
                open,
            ),
        ];
        check(marked, table);
        // An old room without the state marker is not a meeting at all (tested with B5).
        check(old, &table[..3]);
        check(old, &table[4..]);
    }

    #[test]
    fn broken_answers_are_unavailable() {
        let un = Err("unavailable");
        check(
            marked,
            &[
                ("state not an array", |r| r.state = json!({}), un),
                ("state null", |r| r.state = Value::Null, un),
                ("event not an object", |r| r.add(json!(1)), un),
                (
                    "event without type",
                    |r| r.add(json!({"state_key": "", "room_id": ROOM})),
                    un,
                ),
                (
                    "event without state key",
                    |r| r.add(json!({"type": "m.room.member", "room_id": ROOM})),
                    un,
                ),
                (
                    "state of another room",
                    |r| r.event(MEETING, "")["room_id"] = json!("!x:example.org"),
                    un,
                ),
                (
                    "event that names no room",
                    |r| {
                        r.event(MEETING, "")
                            .as_object_mut()
                            .unwrap()
                            .remove("room_id");
                    },
                    un,
                ),
                ("no create", |r| r.drop_event("m.room.create"), un),
                (
                    "two creates",
                    |r| {
                        let e = r.event("m.room.create", "").clone();
                        r.add(e)
                    },
                    un,
                ),
                (
                    "two power events",
                    |r| {
                        let e = r.event("m.room.power_levels", "").clone();
                        r.add(e)
                    },
                    un,
                ),
                ("two own members", |r| r.member(HOST, "join"), un),
                (
                    "two join rules",
                    |r| {
                        let e = r.event("m.room.join_rules", "").clone();
                        r.add(e)
                    },
                    un,
                ),
                (
                    "two markers",
                    |r| r.add(ev(MEETING, "", json!({"ended": false}))),
                    un,
                ),
                (
                    "two aliases",
                    |r| {
                        r.add(ev("m.room.canonical_alias", "", json!({})));
                        r.add(ev("m.room.canonical_alias", "", json!({})));
                    },
                    un,
                ),
                ("details null", |r| r.details = Value::Null, un),
                (
                    "details of another room",
                    |r| r.details["room_id"] = json!("!x:example.org"),
                    un,
                ),
                (
                    "public missing",
                    |r| r.details = json!({"room_id": ROOM}),
                    un,
                ),
                (
                    "public a string",
                    |r| r.details["public"] = json!("false"),
                    un,
                ),
            ],
        );
        assert_eq!(
            Refusal::Unavailable.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn a4_the_matrix_scope_as_a_whole_word() {
        for (scope, ok) in [
            ("urn:matrix:client:api:*", true),
            (
                "openid urn:matrix:client:api:* urn:matrix:client:device:A",
                true,
            ),
            ("openid urn:matrix:org.matrix.msc2967.client:api:*", true),
            ("", false),
            ("openid", false),
            ("openid profile", false),
            ("urn:matrix:client:device:A", false),
            ("urn:matrix:client:api:", false),
            ("urn:matrix:client:api:*x", false),
            ("xurn:matrix:client:api:*", false),
            ("openid,urn:matrix:client:api:*", false),
            ("URN:MATRIX:CLIENT:API:*", false),
            ("urn:synapse:admin:*", false),
        ] {
            assert_eq!(scope_allows(scope), ok, "{scope:?}");
        }
    }

    #[test]
    fn a5_the_request_body() {
        let good = json!({"room_id": ROOM, "confirm_irreversible": true}).to_string();
        assert_eq!(parse_request(good.as_bytes(), SERVER), Ok(ROOM.to_string()));
        let padded = format!("{good}{}", " ".repeat(MAX_BODY_BYTES - good.len()));
        assert_eq!(
            parse_request(padded.as_bytes(), SERVER),
            Ok(ROOM.to_string())
        );

        let bad = |body: &str| parse_request(body.as_bytes(), SERVER).map_err(Refusal::code);
        assert_eq!(bad(&format!("{padded} ")), Err("bad_request"), "over 4 KiB");
        for body in [
            String::new(),
            "null".into(),
            "{}".into(),
            "not json".into(),
            json!([ROOM, true]).to_string(),
            json!({"room_id": ROOM}).to_string(),
            json!({"confirm_irreversible": true}).to_string(),
            json!({"room_id": ROOM, "confirm_irreversible": false}).to_string(),
            json!({"room_id": ROOM, "confirm_irreversible": "true"}).to_string(),
            json!({"room_id": ROOM, "confirm_irreversible": 1}).to_string(),
            json!({"room_id": ROOM, "confirm_irreversible": null}).to_string(),
            json!({"room_id": 1, "confirm_irreversible": true}).to_string(),
            json!({"room_id": [ROOM], "confirm_irreversible": true}).to_string(),
            json!({"room_id": ROOM, "confirm_irreversible": true, "purge": true}).to_string(),
            format!(r#"{{"room_id":"{ROOM}","room_id":"{ROOM}","confirm_irreversible":true}}"#),
            format!("{good}{good}"),
        ] {
            assert_eq!(bad(&body), Err("bad_request"), "{body}");
        }
        for id in [
            "",
            "!",
            "abc:example.org",
            "#abc:example.org",
            "!abc:elsewhere.net",
            "!a/b:example.org",
            "!a b:example.org",
            "!../x:example.org",
            "!abc:example.org/..",
            "!abc?x:example.org",
            "!abc%2F:example.org",
            "!abc:example.org\n",
        ] {
            let body = json!({"room_id": id, "confirm_irreversible": true}).to_string();
            assert_eq!(bad(&body), Err("bad_room_id"), "{id:?}");
        }
        assert_eq!(Refusal::BadRequest.status(), StatusCode::BAD_REQUEST);
        assert_eq!(Refusal::BadRoomId.status(), StatusCode::BAD_REQUEST);
    }
}
