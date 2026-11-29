//! SCIM PATCH (RFC 7644 §3.5.2) → directory modifications.
//!
//! Covers what identity providers send in practice (Microsoft Entra ID, Okta, JumpCloud):
//! `replace` with no path and an object value, simple paths (`active`, `displayName`,
//! `name.givenName`, ...), value-filtered paths (`emails[type eq "work"].value`,
//! `members[value eq "<id>"]`), and member add/remove/replace for groups.

use serde_json::Value;
use talaan_core::Modification;

/// The value written to `pwdAccountLockedTime` to disable an account (OpenLDAP ppolicy:
/// "locked until an administrator unlocks it").
pub const DISABLED: &str = "000001010000Z";

#[derive(Debug, Clone, PartialEq)]
pub struct Op {
    pub op: String,
    pub path: Option<String>,
    pub value: Value,
}

pub fn parse_ops(body: &Value) -> Result<Vec<Op>, String> {
    let ops = body
        .get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .ok_or("Operations is required")?;
    ops.iter()
        .map(|o| {
            let op = o
                .get("op")
                .and_then(Value::as_str)
                .ok_or("each operation needs `op`")?
                .to_ascii_lowercase();
            if !matches!(op.as_str(), "add" | "replace" | "remove") {
                return Err(format!("unknown op `{op}`"));
            }
            let path = o.get("path").and_then(Value::as_str).map(str::to_string);
            Ok(Op {
                op,
                path,
                value: o.get("value").cloned().unwrap_or(Value::Null),
            })
        })
        .collect()
}

/// `attr[sub eq "v"].tail` → (attr, Some((sub, v)), tail). Plain paths give (path, None, None).
fn split_path(p: &str) -> (String, Option<(String, String)>, Option<String>) {
    let p = p.trim();
    // Paths may be written with the schema URN prefix, e.g. "urn:...:User:emails".
    let p = if p.starts_with("urn:") {
        p.rsplit_once(':').map(|(_, a)| a).unwrap_or(p)
    } else {
        p
    };
    let Some((attr, rest)) = p.split_once('[') else {
        return (p.to_ascii_lowercase(), None, None);
    };
    let Some((filter, tail)) = rest.split_once(']') else {
        return (p.to_ascii_lowercase(), None, None);
    };
    let parts: Vec<&str> = filter.splitn(3, ' ').collect();
    let cond = (parts.len() == 3 && parts[1].eq_ignore_ascii_case("eq")).then(|| {
        (
            parts[0].to_ascii_lowercase(),
            parts[2].trim_matches('"').to_string(),
        )
    });
    let tail = tail
        .strip_prefix('.')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase());
    (attr.to_ascii_lowercase(), cond, tail)
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .or_else(|| x.get("value")?.as_str().map(str::to_string))
            })
            .collect(),
        Value::Object(_) => v
            .get("value")
            .and_then(Value::as_str)
            .map(|s| vec![s.to_string()])
            .unwrap_or_default(),
        _ => vec![],
    }
}

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        // Some providers send "True"/"False" as strings.
        Value::String(s) => s
            .parse::<bool>()
            .ok()
            .or(match s.to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }),
        _ => None,
    }
}

/// The LDAP attribute behind a simple SCIM user attribute.
fn user_attr(attr: &str, tail: Option<&str>) -> Option<&'static str> {
    Some(match (attr, tail) {
        ("displayname", None) => "cn",
        ("name", Some("givenname")) | ("name.givenname", None) => "givenName",
        ("name", Some("familyname")) | ("name.familyname", None) => "sn",
        ("title", None) => "title",
        ("externalid", None) => "scimExternalId",
        ("emails", _) => "mail",
        ("phonenumbers", _) => "telephoneNumber",
        ("password", None) => "userPassword",
        ("department", None) => "departmentNumber",
        ("employeenumber", None) => "employeeNumber",
        _ => return None,
    })
}

/// What a user PATCH changes: directory modifications, and a new `userName` if renamed.
#[derive(Debug, Default, PartialEq)]
pub struct UserChange {
    pub mods: Vec<Modification>,
    pub new_user_name: Option<String>,
}

pub fn user_changes(ops: &[Op]) -> Result<UserChange, String> {
    let mut out = UserChange::default();
    for o in ops {
        // No path: the value is an object of attribute → value.
        let pairs: Vec<(String, Value)> = match (&o.path, &o.value) {
            (None, Value::Object(m)) => {
                let mut v = vec![];
                for (k, val) in m {
                    if k == "name" && val.is_object() {
                        for (nk, nv) in val.as_object().into_iter().flatten() {
                            v.push((format!("name.{nk}"), nv.clone()));
                        }
                    } else {
                        v.push((k.clone(), val.clone()));
                    }
                }
                v
            }
            (Some(p), val) => vec![(p.clone(), val.clone())],
            (None, _) => return Err("an operation without a path needs an object value".into()),
        };
        for (path, value) in pairs {
            let (attr, cond, tail) = split_path(&path);
            if attr == "active" {
                let active = if o.op == "remove" {
                    true
                } else {
                    as_bool(&value).ok_or("active must be true or false")?
                };
                let vals = if active {
                    vec![]
                } else {
                    vec![DISABLED.to_string()]
                };
                out.mods
                    .push(Modification::Replace("pwdAccountLockedTime".into(), vals));
                continue;
            }
            if attr == "username" {
                out.new_user_name = Some(
                    value
                        .as_str()
                        .ok_or("userName must be a string")?
                        .to_string(),
                );
                continue;
            }
            if attr == "schemas" || attr == "id" || attr == "meta" {
                continue;
            }
            let ldap = user_attr(&attr, tail.as_deref())
                .ok_or_else(|| format!("unsupported path `{path}`"))?
                .to_string();
            let vals = strings(&value);
            out.mods.push(match (o.op.as_str(), &cond) {
                ("remove", Some((sub, v))) if sub == "value" => {
                    Modification::Delete(ldap, vec![v.clone()])
                }
                ("remove", _) => Modification::Delete(ldap, vals),
                // A filtered path (emails[type eq "work"].value) sets the one value.
                ("add", None)
                    if !matches!(
                        attr.as_str(),
                        "displayname"
                            | "name.givenname"
                            | "name.familyname"
                            | "password"
                            | "title"
                            | "externalid"
                    ) =>
                {
                    Modification::Add(ldap, vals)
                }
                _ => Modification::Replace(ldap, vals),
            });
        }
    }
    Ok(out)
}

/// What a group PATCH changes: member DNs to add, remove or set, and a new display name.
#[derive(Debug, Default, PartialEq)]
pub struct GroupChange {
    pub add_ids: Vec<String>,
    pub remove_ids: Vec<String>,
    pub remove_all: bool,
    pub replace_ids: Option<Vec<String>>,
    pub new_name: Option<String>,
}

pub fn group_changes(ops: &[Op]) -> Result<GroupChange, String> {
    let mut out = GroupChange::default();
    for o in ops {
        let pairs: Vec<(String, Value)> = match (&o.path, &o.value) {
            (None, Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            (Some(p), v) => vec![(p.clone(), v.clone())],
            (None, _) => return Err("an operation without a path needs an object value".into()),
        };
        for (path, value) in pairs {
            let (attr, cond, _) = split_path(&path);
            match (attr.as_str(), o.op.as_str(), cond) {
                ("members", "add", None) => out.add_ids.extend(strings(&value)),
                ("members", "replace", None) => out.replace_ids = Some(strings(&value)),
                ("members", "remove", Some((sub, id))) if sub == "value" => out.remove_ids.push(id),
                ("members", "remove", None) => {
                    let ids = strings(&value);
                    if ids.is_empty() {
                        out.remove_all = true;
                    } else {
                        out.remove_ids.extend(ids);
                    }
                }
                ("displayname", "add" | "replace", None) => {
                    out.new_name = Some(
                        value
                            .as_str()
                            .ok_or("displayName must be a string")?
                            .to_string(),
                    )
                }
                ("externalid" | "schemas" | "id" | "meta", _, _) => {}
                _ => return Err(format!("unsupported path `{path}` for op `{}`", o.op)),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ops(v: Value) -> Vec<Op> {
        parse_ops(&json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": v })).unwrap()
    }

    #[test]
    fn entra_style_user_patch() {
        let c = user_changes(&ops(json!([
            {"op": "Replace", "path": "active", "value": "False"},
            {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "new@x.test"},
            {"op": "Add", "path": "name.givenName", "value": "Juana"},
            {"op": "Replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:title", "value": "Engineer"},
        ])))
        .unwrap();
        assert_eq!(
            c.mods,
            vec![
                Modification::Replace("pwdAccountLockedTime".into(), vec![DISABLED.into()]),
                Modification::Replace("mail".into(), vec!["new@x.test".into()]),
                Modification::Replace("givenName".into(), vec!["Juana".into()]),
                Modification::Replace("title".into(), vec!["Engineer".into()]),
            ]
        );
    }

    #[test]
    fn okta_style_no_path_and_rename() {
        let c = user_changes(&ops(json!([{"op": "replace", "value": {"active": true, "userName": "juana", "name": {"familyName": "Cruz"}}}]))).unwrap();
        assert_eq!(c.new_user_name.as_deref(), Some("juana"));
        assert!(c.mods.contains(&Modification::Replace(
            "pwdAccountLockedTime".into(),
            vec![]
        )));
        assert!(
            c.mods
                .contains(&Modification::Replace("sn".into(), vec!["Cruz".into()]))
        );
        assert!(
            user_changes(&ops(
                json!([{"op": "replace", "path": "nickName", "value": "x"}])
            ))
            .unwrap_err()
            .contains("unsupported path")
        );
    }

    #[test]
    fn group_member_changes() {
        let c = group_changes(&ops(json!([
            {"op": "add", "path": "members", "value": [{"value": "u1"}, {"value": "u2"}]},
            {"op": "remove", "path": "members[value eq \"u3\"]"},
            {"op": "remove", "path": "members", "value": [{"value": "u4"}]},
        ])))
        .unwrap();
        assert_eq!(c.add_ids, vec!["u1", "u2"]);
        assert_eq!(c.remove_ids, vec!["u3", "u4"]);
        let c = group_changes(&ops(json!([{"op": "replace", "path": "members", "value": []}, {"op": "replace", "value": {"displayName": "ops"}}]))).unwrap();
        assert_eq!(c.replace_ids, Some(vec![]));
        assert_eq!(c.new_name.as_deref(), Some("ops"));
        assert!(parse_ops(&json!({"Operations": [{"op": "move"}]})).is_err());
    }
}
