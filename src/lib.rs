//! SCIM 2.0 (RFC 7643/7644) over HTTP for Talaan: Users and Groups.
//! Authentication: `Authorization: Bearer <api token>` or `Basic` with a directory login.

// Handlers return axum's Response as the error: it is what they send anyway.
#![allow(clippy::result_large_err)]

pub mod mapping;
pub mod patch;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use talaan_core::{
    Client, DirError, Directory, Entry, Filter, Modification, Principal, Scope, SearchEnd,
    domain::dn,
};

type Dir = Arc<Directory>;
type Q = Query<HashMap<String, String>>;

/// Routes under `/scim/v2`.
pub fn router(dir: Dir) -> Router {
    Router::new()
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(service_provider_config),
        )
        .route("/scim/v2/ResourceTypes", get(resource_types))
        .route("/scim/v2/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route("/scim/v2/Groups", get(list_groups).post(create_group))
        .route(
            "/scim/v2/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .with_state(dir)
}

// ---------- plumbing ----------

/// RFC 7644 §3.12 error body.
fn err(status: StatusCode, detail: &str, scim_type: Option<&str>) -> Response {
    let mut body = json!({ "schemas": [mapping::ERROR_SCHEMA], "status": status.as_u16().to_string(), "detail": detail });
    if let Some(t) = scim_type {
        body["scimType"] = json!(t);
    }
    scim_json(status, body)
}

fn scim_json(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/scim+json")],
        body.to_string(),
    )
        .into_response()
}

fn dir_err(e: DirError) -> Response {
    let (status, t) = match &e {
        DirError::NoSuchObject => (StatusCode::NOT_FOUND, None),
        DirError::AlreadyExists => (StatusCode::CONFLICT, Some("uniqueness")),
        DirError::NotAllowedOnNonLeaf => (StatusCode::CONFLICT, None),
        DirError::InsufficientAccess => (StatusCode::FORBIDDEN, None),
        DirError::InvalidCredentials => {
            let mut r = err(StatusCode::UNAUTHORIZED, "invalid credentials", None);
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer, Basic realm=\"talaan\""),
            );
            return r;
        }
        DirError::InvalidDn
        | DirError::ObjectClassViolation(_)
        | DirError::AttributeError(_)
        | DirError::Unwilling(_) => (StatusCode::BAD_REQUEST, Some("invalidValue")),
        DirError::Throttled { retry_ms, .. } => {
            let mut r = err(StatusCode::TOO_MANY_REQUESTS, &e.to_string(), None);
            if let Ok(v) = HeaderValue::from_str(&retry_ms.div_ceil(1000).to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return r;
        }
        DirError::Referral(_) | DirError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, None),
        DirError::Internal(m) => {
            tracing::error!(error = %m, "internal error");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "internal error", None);
        }
    };
    err(status, &e.to_string(), t)
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, DirError> + Send + 'static,
) -> Result<T, Response> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())))
        .map_err(dir_err)
}

/// Authenticate, then run `f` off the async threads.
async fn authed<T: Send + 'static>(
    d: &Dir,
    caller: Caller,
    f: impl FnOnce(&Directory, Principal) -> Result<T, DirError> + Send + 'static,
) -> Result<T, Response> {
    let d = d.clone();
    blocking(move || {
        d.throttle(&caller.client)?;
        let who = d.authenticate_http(&caller.client, &caller.auth)?;
        f(&d, who)
    })
    .await
}

/// Who is calling: the `Authorization` header and the client address. The server's
/// middleware puts `Client` in the request extensions; it is never read from a header.
#[derive(Clone)]
pub struct Caller {
    pub client: Client,
    pub auth: String,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Caller {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Caller {
            client: parts
                .extensions
                .get::<Client>()
                .copied()
                .unwrap_or_default(),
            auth: parts
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string(),
        })
    }
}

fn parse_json(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice(body).map_err(|e| {
        err(
            StatusCode::BAD_REQUEST,
            &format!("invalid JSON: {e}"),
            Some("invalidSyntax"),
        )
    })
}

fn reply(r: Result<Value, Response>, status: StatusCode) -> Response {
    match r {
        Ok(v) if status == StatusCode::CREATED => {
            let loc = v["meta"]["location"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let mut r = scim_json(status, v);
            if let Ok(l) = HeaderValue::from_str(&loc) {
                r.headers_mut().insert(header::LOCATION, l);
            }
            r
        }
        Ok(v) => scim_json(status, v),
        Err(r) => r,
    }
}

// ---------- discovery ----------

async fn service_provider_config() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": 200 },
            "changePassword": { "supported": true },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [
                { "type": "oauthbearertoken", "name": "Bearer token", "description": "The api_token setting", "primary": true },
                { "type": "httpbasic", "name": "HTTP Basic", "description": "A directory login" },
            ],
        }),
    )
}

async fn resource_types() -> Response {
    let rt = |name: &str, ep: &str, schema: &str| {
        json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": name, "name": name,
                "endpoint": ep, "schema": schema })
    };
    scim_json(
        StatusCode::OK,
        json!({ "schemas": [mapping::LIST_SCHEMA], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
                "Resources": [rt("User", "/Users", mapping::USER_SCHEMA), rt("Group", "/Groups", mapping::GROUP_SCHEMA)] }),
    )
}

// ---------- resources ----------

#[derive(Clone, Copy)]
enum Kind {
    User,
    Group,
}

impl Kind {
    fn ou(self) -> &'static str {
        match self {
            Kind::User => "people",
            Kind::Group => "groups",
        }
    }
    fn name(self) -> &'static str {
        match self {
            Kind::User => "User",
            Kind::Group => "Group",
        }
    }
}

fn container(d: &Directory, k: Kind) -> String {
    format!("ou={},{}", k.ou(), d.suffix())
}

fn all_attrs() -> Vec<String> {
    vec!["*".into(), "+".into()]
}

fn find(d: &Directory, who: &Principal, k: Kind, id: &str) -> Result<Entry, DirError> {
    d.search(
        who,
        &container(d, k),
        Scope::One,
        &Filter::Equal("entryUUID".into(), id.into()),
        &all_attrs(),
        None,
    )?
    .into_iter()
    .next()
    .ok_or(DirError::NoSuchObject)
}

fn people_by_dn(d: &Directory, who: &Principal) -> Result<HashMap<String, Entry>, DirError> {
    // Paged, like a list: up to the server's paged limit (a member past it shows without its
    // display name).
    let (all, _, _) = d.search_bounded(
        who,
        &container(d, Kind::User),
        Scope::One,
        &Filter::Present("objectClass".into()),
        &all_attrs(),
        None,
        false,
        true,
    )?;
    Ok(all
        .into_iter()
        .map(|e| (dn::normalize(&e.dn).unwrap_or_default(), e))
        .collect())
}

fn render(d: &Directory, who: &Principal, k: Kind, e: &Entry) -> Result<Value, DirError> {
    Ok(match k {
        Kind::User => mapping::user_to_scim(e),
        Kind::Group => mapping::group_to_scim(e, &people_by_dn(d, who)?),
    })
}

fn member_dns(d: &Directory, who: &Principal, ids: &[String]) -> Result<Vec<String>, DirError> {
    ids.iter()
        .map(|id| match find(d, who, Kind::User, id) {
            Ok(e) => Ok(e.dn),
            Err(DirError::NoSuchObject) => {
                Err(DirError::Unwilling(format!("member {id} not found")))
            }
            Err(e) => Err(e),
        })
        .collect()
}

fn committed(ev: talaan_core::DirectoryEvent) -> Entry {
    ev.entry.unwrap_or_else(|| Entry::new("")).redacted()
}

async fn list(d: Dir, caller: Caller, q: HashMap<String, String>, k: Kind) -> Response {
    let filter = match q.get("filter") {
        Some(f) => match mapping::parse_filter(f, k.name()) {
            Ok(f) => f,
            Err(m) => return err(StatusCode::BAD_REQUEST, &m, Some("invalidFilter")),
        },
        None => Filter::Present("objectClass".into()),
    };
    let start = q
        .get("startIndex")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let count = q
        .get("count")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .min(200);
    // The client pages with startIndex/count, so the search is a paged one: up to the server's
    // paged limit in all (not for the admin or `[limits] exempt`). A cut list is refused (RFC 7644
    // §3.12 "tooMany"): provisioning clients page by totalResults, so a partial list would make
    // them sync a partial directory without noticing.
    let r = authed(&d, caller, move |d, who| {
        let (found, _, end) = d.search_bounded(&who, &container(d, k), Scope::One, &filter, &all_attrs(), None, false, true)?;
        let page = found.iter().skip(start - 1).take(count).map(|e| render(d, &who, k, e)).collect::<Result<Vec<_>, _>>()?;
        Ok((json!({ "schemas": [mapping::LIST_SCHEMA], "totalResults": found.len(), "startIndex": start,
                   "itemsPerPage": page.len(), "Resources": page }), end))
    })
    .await;
    match r {
        Ok((v, SearchEnd::Complete)) => reply(Ok(v), StatusCode::OK),
        Ok((_, end)) => too_many(end),
        Err(r) => r,
    }
}

/// A list cut by the server's search limits: `400 tooMany` (RFC 7644 §3.12), with
/// `X-Talaan-Search-Limit: size|time`.
fn too_many(end: SearchEnd) -> Response {
    let (what, v) = match end {
        SearchEnd::TimeLimit => ("took longer than the server's search time limit", "time"),
        _ => (
            "matches more entries than the server's search limit",
            "size",
        ),
    };
    let mut r = err(
        StatusCode::BAD_REQUEST,
        &format!(
            "the list {what}: narrow the filter, or ask an administrator to add this account to \
             [limits] exempt"
        ),
        Some("tooMany"),
    );
    r.headers_mut().insert(
        axum::http::HeaderName::from_static("x-talaan-search-limit"),
        HeaderValue::from_static(v),
    );
    r
}

async fn list_users(State(d): State<Dir>, caller: Caller, Query(q): Q) -> Response {
    list(d, caller, q, Kind::User).await
}
async fn list_groups(State(d): State<Dir>, caller: Caller, Query(q): Q) -> Response {
    list(d, caller, q, Kind::Group).await
}

async fn fetch(d: Dir, caller: Caller, id: String, k: Kind) -> Response {
    reply(
        authed(&d, caller, move |d, who| {
            render(d, &who, k, &find(d, &who, k, &id)?)
        })
        .await,
        StatusCode::OK,
    )
}
async fn get_user(State(d): State<Dir>, caller: Caller, Path(id): Path<String>) -> Response {
    fetch(d, caller, id, Kind::User).await
}
async fn get_group(State(d): State<Dir>, caller: Caller, Path(id): Path<String>) -> Response {
    fetch(d, caller, id, Kind::Group).await
}

async fn remove(d: Dir, caller: Caller, id: String, k: Kind) -> Response {
    match authed(&d, caller, move |d, who| {
        d.delete(&who, &find(d, &who, k, &id)?.dn)
    })
    .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(r) => r,
    }
}
async fn delete_user(State(d): State<Dir>, caller: Caller, Path(id): Path<String>) -> Response {
    remove(d, caller, id, Kind::User).await
}
async fn delete_group(State(d): State<Dir>, caller: Caller, Path(id): Path<String>) -> Response {
    remove(d, caller, id, Kind::Group).await
}

async fn create_user(State(d): State<Dir>, caller: Caller, body: Bytes) -> Response {
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let r = authed(&d, caller, move |d, who| {
        let e = mapping::user_entry(&v, d.suffix()).map_err(DirError::Unwilling)?;
        Ok(mapping::user_to_scim(&committed(d.add(&who, e)?)))
    })
    .await;
    reply(r, StatusCode::CREATED)
}

async fn replace_user(
    State(d): State<Dir>,
    caller: Caller,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let r = authed(&d, caller, move |d, who| {
        let (user, attrs) = mapping::user_attrs(&v).map_err(DirError::Unwilling)?;
        let cur = rename_user_if_needed(d, &who, &id, &user)?;
        let mods: Vec<Modification> = attrs
            .into_iter()
            .filter(|(k, _)| *k != "uid")
            .map(|(k, vals)| Modification::Replace(k.into(), vals))
            .collect();
        Ok(mapping::user_to_scim(&committed(
            d.modify(&who, &cur.dn, &mods)?,
        )))
    })
    .await;
    reply(r, StatusCode::OK)
}

async fn create_group(State(d): State<Dir>, caller: Caller, body: Bytes) -> Response {
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let r = authed(&d, caller, move |d, who| {
        let (name, ids) = mapping::group_parts(&v).map_err(DirError::Unwilling)?;
        let mut e = Entry::new(format!(
            "cn={},{}",
            dn::escape_value(&name),
            container(d, Kind::Group)
        ))
        .with("objectClass", &["top", "groupOfNames"])
        .with("cn", &[&name]);
        e.set("member", member_dns(d, &who, &ids)?);
        render(d, &who, Kind::Group, &committed(d.add(&who, e)?))
    })
    .await;
    reply(r, StatusCode::CREATED)
}

async fn replace_group(
    State(d): State<Dir>,
    caller: Caller,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let r = authed(&d, caller, move |d, who| {
        let (name, ids) = mapping::group_parts(&v).map_err(DirError::Unwilling)?;
        let cur = rename_group_if_needed(d, &who, &id, &name)?;
        let members = member_dns(d, &who, &ids)?;
        render(
            d,
            &who,
            Kind::Group,
            &committed(d.modify(
                &who,
                &cur.dn,
                &[Modification::Replace("member".into(), members)],
            )?),
        )
    })
    .await;
    reply(r, StatusCode::OK)
}

/// SCIM ids are entryUUIDs, which survive renames: rename the entry when userName changes.
fn rename_user_if_needed(
    d: &Directory,
    who: &Principal,
    id: &str,
    user: &str,
) -> Result<Entry, DirError> {
    let cur = find(d, who, Kind::User, id)?;
    if cur
        .first("uid")
        .is_some_and(|u| u.eq_ignore_ascii_case(user))
    {
        return Ok(cur);
    }
    d.rename(
        who,
        &cur.dn,
        &format!("uid={}", dn::escape_value(user)),
        true,
        None,
    )?;
    find(d, who, Kind::User, id)
}

fn rename_group_if_needed(
    d: &Directory,
    who: &Principal,
    id: &str,
    name: &str,
) -> Result<Entry, DirError> {
    let cur = find(d, who, Kind::Group, id)?;
    if cur
        .first("cn")
        .is_some_and(|c| c.eq_ignore_ascii_case(name))
    {
        return Ok(cur);
    }
    d.rename(
        who,
        &cur.dn,
        &format!("cn={}", dn::escape_value(name)),
        true,
        None,
    )?;
    find(d, who, Kind::Group, id)
}

async fn patch_user(
    State(d): State<Dir>,
    caller: Caller,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let change = match patch::parse_ops(&v).and_then(|o| patch::user_changes(&o)) {
        Ok(c) => c,
        Err(m) => return err(StatusCode::BAD_REQUEST, &m, Some("invalidPath")),
    };
    let r = authed(&d, caller, move |d, who| {
        let cur = match &change.new_user_name {
            Some(n) => rename_user_if_needed(d, &who, &id, n)?,
            None => find(d, &who, Kind::User, &id)?,
        };
        if !change.mods.is_empty() {
            d.modify(&who, &cur.dn, &change.mods)?;
        }
        Ok(mapping::user_to_scim(&find(d, &who, Kind::User, &id)?))
    })
    .await;
    reply(r, StatusCode::OK)
}

async fn patch_group(
    State(d): State<Dir>,
    caller: Caller,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let change = match patch::parse_ops(&v).and_then(|o| patch::group_changes(&o)) {
        Ok(c) => c,
        Err(m) => return err(StatusCode::BAD_REQUEST, &m, Some("invalidPath")),
    };
    let r = authed(&d, caller, move |d, who| {
        let cur = match &change.new_name {
            Some(n) => rename_group_if_needed(d, &who, &id, n)?,
            None => find(d, &who, Kind::Group, &id)?,
        };
        let has = |m: &str| {
            cur.get("member")
                .unwrap_or(&[])
                .iter()
                .any(|x| dn::normalize(x).ok() == dn::normalize(m).ok())
        };
        let mut mods = vec![];
        if let Some(ids) = &change.replace_ids {
            mods.push(Modification::Replace(
                "member".into(),
                member_dns(d, &who, ids)?,
            ));
        }
        if change.remove_all {
            mods.push(Modification::Replace("member".into(), vec![]));
        }
        // Adding a member twice or removing a non-member is not an error for providers.
        let add: Vec<String> = member_dns(d, &who, &change.add_ids)?
            .into_iter()
            .filter(|m| !has(m))
            .collect();
        if !add.is_empty() {
            mods.push(Modification::Add("member".into(), add));
        }
        let mut remove = vec![];
        for rid in &change.remove_ids {
            if let Ok(u) = find(d, &who, Kind::User, rid)
                && has(&u.dn)
            {
                remove.push(u.dn);
            }
        }
        if !remove.is_empty() {
            mods.push(Modification::Delete("member".into(), remove));
        }
        if !mods.is_empty() {
            d.modify(&who, &cur.dn, &mods)?;
        }
        render(d, &who, Kind::Group, &find(d, &who, Kind::Group, &id)?)
    })
    .await;
    reply(r, StatusCode::OK)
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn a_cut_list_is_too_many() {
        for (end, v) in [
            (SearchEnd::SizeLimit, "size"),
            (SearchEnd::TimeLimit, "time"),
        ] {
            let r = too_many(end);
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
            assert_eq!(r.headers()["x-talaan-search-limit"], v);
        }
    }
}
