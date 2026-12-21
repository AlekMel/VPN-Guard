// SPDX-License-Identifier: GPL-3.0-only
use super::{Error, ErrorKind::*, fail};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Text(String),
    Number(u64),
    Off,
    List(Vec<String>),
}
pub(crate) type Row = BTreeMap<String, Value>;
#[derive(Default)]
pub(crate) struct Tables {
    pub root: Row,
    pub vpn: Row,
    pub endpoints: Vec<Row>,
    pub links: Vec<Row>,
    pub apps: Vec<Row>,
}

fn quoted(input: &str) -> Option<(&str, &str)> {
    let q = input.chars().next()?;
    if q != '\'' && q != '"' {
        return None;
    }
    let (value, rest) = input[1..].split_once(q)?;
    if value.contains(char::is_control) || q == '"' && value.contains('\\') || value.len() > 1024 {
        return None;
    }
    Some((value, rest.trim_start_matches([' ', '\t'])))
}

fn literal(input: &str) -> Option<Value> {
    let (v, rest) = if let Some(mut tail) = input.strip_prefix('[') {
        let mut list = vec![];
        loop {
            tail = tail.trim_start_matches([' ', '\t']);
            if tail.starts_with(']') {
                break;
            }
            if list.len() >= 32 {
                return None;
            }
            let (item, t) = quoted(tail)?;
            list.push(item.to_owned());
            if t.starts_with(']') {
                tail = t;
                break;
            }
            tail = t.strip_prefix(',')?;
        }
        (Value::List(list), &tail[1..])
    } else if let Some((s, t)) = quoted(input) {
        (Value::Text(s.to_owned()), t)
    } else {
        let (raw, rest) = input.split_once('#').map_or((input, ""), |(v, _)| (v, ""));
        let raw = raw.trim_end_matches([' ', '\t']);
        if raw == "false" {
            (Value::Off, rest)
        } else if raw.bytes().all(|b| b.is_ascii_digit())
            && !(raw.starts_with('0') && raw.len() > 1)
        {
            (Value::Number(raw.parse::<i64>().ok()? as u64), rest)
        } else {
            return None;
        }
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    (rest.is_empty() || rest.starts_with('#')).then_some(v)
}

fn next<'a>(
    rows: &'a mut Vec<Row>,
    limit: usize,
    name: &str,
) -> Result<(&'a mut Row, String), Error> {
    if rows.len() >= limit {
        return fail(SchemaError, name);
    }
    let prefix = format!("{name}[{}].", rows.len());
    rows.push(Row::new());
    Ok((rows.last_mut().unwrap(), prefix))
}

pub(crate) fn read(bytes: &[u8]) -> Result<Tables, Error> {
    if bytes.len() > 65536 {
        return fail(SchemaError, "document");
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return fail(ParseError, "document");
    };
    let mut t = Tables::default();
    let mut vpn = false;
    let (mut row, mut prefix) = (&mut t.root, String::new());
    for (i, line) in s.lines().enumerate() {
        let line = line.trim_matches([' ', '\t']);
        let loc = format!("line[{}]", i + 1);
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return fail(ParseError, &loc);
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            (row, prefix) = match line
                .split('#')
                .next()
                .unwrap()
                .trim_end_matches([' ', '\t'])
            {
                "[vpn]" if !vpn => {
                    vpn = true;
                    (&mut t.vpn, "vpn.".to_owned())
                }
                "[[vpn.endpoints]]" if vpn => next(&mut t.endpoints, 64, "vpn.endpoints")?,
                "[[interfaces]]" => next(&mut t.links, 32, "interfaces")?,
                "[[apps]]" => next(&mut t.apps, 128, "apps")?,
                _ => return fail(SchemaError, &loc),
            };
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return fail(ParseError, &loc);
        };
        let key = key.trim_end_matches([' ', '\t']);
        if key.is_empty()
            || key.len() > 48
            || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return fail(ParseError, &loc);
        }
        let path = format!("{prefix}{key}");
        if row.len() >= 16 || row.contains_key(key) {
            return fail(SchemaError, &path);
        }
        let Some(value) = literal(val.trim_start_matches([' ', '\t'])) else {
            return fail(ParseError, &path);
        };
        row.insert(key.into(), value);
    }
    Ok(t)
}
