//! Decode query strings, form bodies and JSON bodies into ordered `Field`s (repeats kept).

use serde_json::Value;
use url::Url;
use url::form_urlencoded;

use crate::{Field, FieldKind, Observation, Redactable};

/// Deepest JSON nesting that is flattened; deeper bodies are an error.
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum FieldError {
    #[error("JSON body nested deeper than {MAX_DEPTH} levels")]
    TooDeep,
    #[error("JSON body is not valid: {0}")]
    Json(String),
}

fn field(name: String, value: String) -> Field {
    Field {
        name,
        value: Redactable(value),
        kind: FieldKind::Unclassified,
    }
}

/// `name=value` pairs, percent-decoded with lossy UTF-8.
pub fn form(bytes: &[u8]) -> Vec<Field> {
    form_urlencoded::parse(bytes)
        .map(|(k, v)| field(k.into_owned(), v.into_owned()))
        .collect()
}

pub fn query(url: &Url) -> Vec<Field> {
    url.query().map(|q| form(q.as_bytes())).unwrap_or_default()
}

/// A JSON body flattened to dotted paths (`events.0.diff`), one field per scalar.
pub fn json(bytes: &[u8]) -> Result<Vec<Field>, FieldError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| FieldError::Json(e.to_string()))?;
    let mut out = Vec::new();
    flatten(&value, String::new(), 0, &mut out)?;
    Ok(out)
}

fn flatten(
    value: &Value,
    path: String,
    depth: usize,
    out: &mut Vec<Field>,
) -> Result<(), FieldError> {
    if depth > MAX_DEPTH {
        return Err(FieldError::TooDeep);
    }
    let join = |key: &str| {
        if path.is_empty() {
            key.to_owned()
        } else {
            format!("{path}.{key}")
        }
    };
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                flatten(v, join(k), depth + 1, out)?;
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                flatten(v, join(&i.to_string()), depth + 1, out)?;
            }
        }
        Value::String(s) => out.push(field(path, s.clone())),
        other => out.push(field(path, other.to_string())),
    }
    Ok(())
}

/// Query fields, then body fields. The note says why a body was not decoded, when it wasn't.
pub fn request(obs: &Observation) -> (Vec<Field>, Option<String>) {
    let mut fields = obs.url.as_ref().map(query).unwrap_or_default();
    let Some(body) = obs.body.as_deref().filter(|b| !b.is_empty()) else {
        return (fields, None);
    };
    if obs.body_encoded() {
        return (
            fields,
            Some("bodies with a Content-Encoding not decoded".to_owned()),
        );
    }
    let kind = obs
        .header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let looks_json = body
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'{' || *b == b'[');
    if kind.contains("x-www-form-urlencoded") {
        fields.extend(form(body));
    } else if kind.contains("json") || looks_json {
        match json(body) {
            Ok(f) => fields.extend(f),
            Err(FieldError::TooDeep) => {
                return (
                    fields,
                    Some(format!(
                        "JSON bodies nested deeper than {MAX_DEPTH} levels not decoded"
                    )),
                );
            }
            Err(FieldError::Json(_)) => {
                return (
                    fields,
                    Some("bodies that are not valid JSON not decoded".to_owned()),
                );
            }
        }
    }
    (fields, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(fields: &[Field]) -> Vec<(&str, &str)> {
        fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.0.as_str()))
            .collect()
    }

    #[test]
    fn sift_query_keeps_order_repeats_and_survives_bad_escapes() {
        let url =
            Url::parse("https://s-cdn.anthropic.com/images/e.gif?t=My%20chat&S=1&S=2&u=%ZZbad%E2")
                .unwrap();
        assert_eq!(
            pairs(&query(&url)),
            [
                ("t", "My chat"),
                ("S", "1"),
                ("S", "2"),
                ("u", "%ZZbad\u{FFFD}")
            ]
        );
    }

    #[test]
    fn codex_json_body_flattens_and_bad_bodies_are_errors() {
        let body = br#"{"events":[{"event_type":"codex_turn_diff_event","session_start_diff":"+KEY=1","n":3}]}"#;
        assert_eq!(
            pairs(&json(body).unwrap()),
            [
                ("events.0.event_type", "codex_turn_diff_event"),
                ("events.0.session_start_diff", "+KEY=1"),
                ("events.0.n", "3"),
            ]
        );
        let deep = format!("{}1{}", "[".repeat(40), "]".repeat(40));
        assert!(matches!(json(deep.as_bytes()), Err(FieldError::TooDeep)));
        let cut = body.get(..body.len() - 5).unwrap();
        assert!(matches!(json(cut), Err(FieldError::Json(_))));
    }
}
