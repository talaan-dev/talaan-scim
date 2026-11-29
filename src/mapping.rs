//! SCIM 2.0 (RFC 7643/7644) <-> directory entry mapping.
//! Users live at `uid=<userName>,ou=people,<suffix>` (inetOrgPerson);
//! groups at `cn=<displayName>,ou=groups,<suffix>` (groupOfNames).

use serde_json::{Value, json};
use std::collections::HashMap;
use talaan_core::domain::{dn, entry::Entry, filter::Filter};

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// 20261129100000Z -> 2026-11-29T10:00:00Z
fn rfc3339(gt: Option<&str>) -> Option<String> {
    let g = gt?;
    if g.len() < 15 {
        return None;
    }
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &g[0..4],
        &g[4..6],
        &g[6..8],
        &g[8..10],
        &g[10..12],
        &g[12..14]
    ))
}

fn meta(e: &Entry, kind: &str, path: &str) -> Value {
    let id = e.first("entryUUID").unwrap_or_default();
    json!({
        "resourceType": kind,
        "created": rfc3339(e.first("createTimestamp")),
        "lastModified": rfc3339(e.first("modifyTimestamp")),
        "location": format!("/scim/v2/{path}/{id}"),
        "version": format!("W/\"{}\"", e.first("modifyTimestamp").unwrap_or_default()),
    })
}

pub fn user_to_scim(e: &Entry) -> Value {
    let emails: Vec<Value> = e
        .get("mail")
        .unwrap_or(&[])
        .iter()
        .enumerate()
        .map(|(i, m)| json!({ "value": m, "primary": i == 0 }))
        .collect();
    json!({
        "schemas": [USER_SCHEMA],
        "id": e.first("entryUUID"),
        "userName": e.first("uid"),
        "displayName": e.first("cn"),
        "active": e.get("pwdAccountLockedTime").is_none(),
        "externalId": e.first("scimExternalId"),
        "title": e.first("title"),
        "phoneNumbers": e.get("telephoneNumber").unwrap_or(&[]).iter().map(|p| json!({ "value": p, "type": "work" })).collect::<Vec<_>>(),
        "name": { "givenName": e.first("givenName"), "familyName": e.first("sn") },
        "emails": emails,
        "meta": meta(e, "User", "Users"),
    })
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(v, |acc, k| acc.get(k))?
        .as_str()
        .filter(|s| !s.is_empty())
}

/// Attributes a SCIM User sets on its entry (everything except the DN and objectClass).
/// The user name, and each LDAP attribute with its values.
pub type UserAttrs = (String, Vec<(&'static str, Vec<String>)>);

pub fn user_attrs(v: &Value) -> Result<UserAttrs, String> {
    let user = str_at(v, &["userName"])
        .ok_or("userName is required")?
        .to_string();
    let given = str_at(v, &["name", "givenName"]).map(str::to_string);
    let family = str_at(v, &["name", "familyName"]).map(str::to_string);
    let cn = str_at(v, &["displayName"])
        .map(str::to_string)
        .unwrap_or_else(|| match (&given, &family) {
            (Some(g), Some(f)) => format!("{g} {f}"),
            _ => user.clone(),
        });
    let mails: Vec<String> = v
        .get("emails")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| m.get("value")?.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut attrs = vec![
        ("uid", vec![user.clone()]),
        ("cn", vec![cn]),
        // sn is required by the person class; fall back to the user name.
        ("sn", vec![family.unwrap_or_else(|| user.clone())]),
        ("givenName", given.into_iter().collect()),
        ("mail", mails),
    ];
    if let Some(pw) = str_at(v, &["password"]) {
        attrs.push(("userPassword", vec![pw.to_string()]));
    }
    // active=false disables the login (OpenLDAP ppolicy's pwdAccountLockedTime).
    let active = v
        .get("active")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    attrs.push((
        "pwdAccountLockedTime",
        if active {
            vec![]
        } else {
            vec![crate::patch::DISABLED.to_string()]
        },
    ));
    if let Some(x) = str_at(v, &["externalId"]) {
        attrs.push(("scimExternalId", vec![x.to_string()]));
    }
    if let Some(t) = str_at(v, &["title"]) {
        attrs.push(("title", vec![t.to_string()]));
    }
    Ok((user, attrs))
}

pub fn user_entry(v: &Value, suffix: &str) -> Result<Entry, String> {
    let (user, attrs) = user_attrs(v)?;
    let mut e = Entry::new(format!(
        "uid={},ou=people,{suffix}",
        dn::escape_value(&user)
    ))
    .with(
        "objectClass",
        &["top", "person", "organizationalPerson", "inetOrgPerson"],
    );
    for (k, vals) in attrs {
        e.set(k, vals);
    }
    Ok(e)
}

/// `members_by_dn` maps a normalised member DN to its entry, for ids and display names.
pub fn group_to_scim(e: &Entry, members_by_dn: &HashMap<String, Entry>) -> Value {
    let members: Vec<Value> = e
        .get("member")
        .unwrap_or(&[])
        .iter()
        .filter_map(|m| members_by_dn.get(&dn::normalize(m).ok()?))
        .map(|m| {
            let id = m.first("entryUUID").unwrap_or_default();
            json!({ "value": id, "display": m.first("cn"), "$ref": format!("/scim/v2/Users/{id}") })
        })
        .collect();
    json!({
        "schemas": [GROUP_SCHEMA],
        "id": e.first("entryUUID"),
        "displayName": e.first("cn"),
        "members": members,
        "meta": meta(e, "Group", "Groups"),
    })
}

/// The `displayName` and the member ids of a SCIM Group.
pub fn group_parts(v: &Value) -> Result<(String, Vec<String>), String> {
    let name = str_at(v, &["displayName"])
        .ok_or("displayName is required")?
        .to_string();
    let ids = v
        .get("members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| m.get("value")?.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok((name, ids))
}

/// The subset of SCIM filters (RFC 7644 §3.4.2.2) that identity providers send:
/// `<attr> eq "<value>"`, plus `and` of those.
// shortcut: no or/not/co/sw/pr or grouping yet; extend when a provider needs it.
pub fn parse_filter(f: &str, resource: &str) -> Result<Filter, String> {
    let parts: Vec<&str> = split_and(f);
    let mut out = Vec::new();
    for p in parts {
        let p = p.trim();
        let (attr, rest) = p.split_once(char::is_whitespace).ok_or("invalid filter")?;
        let (op, value) = rest
            .trim()
            .split_once(char::is_whitespace)
            .ok_or("invalid filter")?;
        if !op.eq_ignore_ascii_case("eq") {
            return Err(format!("operator {op} is not supported"));
        }
        let value = value
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or("value must be quoted")?;
        let ldap_attr = match (resource, attr.to_lowercase().as_str()) {
            (_, "id") => "entryUUID",
            ("User", "username") => "uid",
            ("User", "displayname") => "cn",
            ("User", "emails" | "emails.value") => "mail",
            ("User", "name.familyname") => "sn",
            ("User", "name.givenname") => "givenName",
            ("Group", "displayname") => "cn",
            _ => return Err(format!("filtering on {attr} is not supported")),
        };
        out.push(Filter::Equal(ldap_attr.into(), value.replace("\\\"", "\"")));
    }
    Ok(if out.len() == 1 {
        out.remove(0)
    } else {
        Filter::And(out)
    })
}

/// Split on ` and ` outside quotes.
fn split_and(f: &str) -> Vec<&str> {
    let (mut out, mut start, mut quoted) = (Vec::new(), 0, false);
    let b = f.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'"' => quoted = !quoted,
            _ if !quoted && f[i..].len() >= 5 && f[i..i + 5].eq_ignore_ascii_case(" and ") => {
                out.push(&f[start..i]);
                start = i + 5;
                i += 4;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&f[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_round_trip() {
        let v = json!({"userName":"juan","name":{"givenName":"Juan","familyName":"Dela Cruz"},
                       "emails":[{"value":"juan@x.ph"}],"password":"pw"});
        let e = user_entry(&v, "dc=x").unwrap();
        assert_eq!(e.dn, "uid=juan,ou=people,dc=x");
        assert_eq!(e.first("cn"), Some("Juan Dela Cruz"));
        assert_eq!(e.first("userPassword"), Some("pw"));
        let s = user_to_scim(
            &e.with("entryUUID", &["u1"])
                .with("createTimestamp", &["20261129100000Z"]),
        );
        assert_eq!(s["userName"], "juan");
        assert_eq!(s["emails"][0]["value"], "juan@x.ph");
        assert_eq!(s["meta"]["created"], "2026-11-29T10:00:00Z");
        assert!(s.get("password").is_none());
        assert!(user_entry(&json!({}), "dc=x").is_err());
    }

    #[test]
    fn filters() {
        assert_eq!(
            parse_filter(r#"userName eq "juan""#, "User").unwrap(),
            Filter::Equal("uid".into(), "juan".into())
        );
        let f = parse_filter(r#"userName eq "a and b" and emails.value eq "m""#, "User").unwrap();
        assert_eq!(
            f,
            Filter::And(vec![
                Filter::Equal("uid".into(), "a and b".into()),
                Filter::Equal("mail".into(), "m".into())
            ])
        );
        assert!(parse_filter(r#"userName co "j""#, "User").is_err());
        assert!(parse_filter(r#"password eq "x""#, "User").is_err());
    }
}
