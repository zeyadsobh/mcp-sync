//! `toml_edit` helpers shared by the manifest and the Codex adapter: syncing a table of
//! named sub-tables without touching unchanged ones, setting keys, and converting
//! values to and from JSON (the type `ext` blocks are kept in).

use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value as TomlValue, value};

/// Make `doc[key]` hold exactly the entries in `desired`, one `[key.<name>]` table each.
///
/// Tables whose current contents already `parse` to the desired entry are left alone,
/// so their comments and formatting survive. Others are updated in place with `apply`,
/// or created. Tables not in `desired` are removed. `doc[key]` is only created when
/// there is something to put in it.
pub(crate) fn sync_named_tables<T: PartialEq>(
    doc: &mut DocumentMut,
    key: &str,
    desired: &BTreeMap<String, T>,
    parse: impl Fn(&str, &Table) -> Option<T>,
    apply: impl Fn(&mut Table, &T),
) {
    if !doc.contains_key(key) && !desired.is_empty() {
        doc[key] = Item::Table(Table::new());
    }
    let Some(tables) = doc.get_mut(key).and_then(Item::as_table_mut) else {
        return;
    };
    tables.set_implicit(true);
    tables.retain(|name, _| desired.contains_key(name));
    for (name, entry) in desired {
        match tables.get_mut(name).and_then(Item::as_table_mut) {
            Some(tbl) if parse(name, tbl).as_ref() == Some(entry) => {}
            Some(tbl) => apply(tbl, entry),
            None => {
                let mut tbl = Table::new();
                apply(&mut tbl, entry);
                tables.insert(name, Item::Table(tbl));
            }
        }
    }
}

/// The document as text with LF line endings and a final newline (unless empty).
pub(crate) fn render(doc: &DocumentMut) -> String {
    let mut rendered = doc.to_string().replace("\r\n", "\n");
    if !rendered.is_empty() && !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

/// Set `key` to `text`, or remove it when `None`.
pub(crate) fn set_optional_str(tbl: &mut Table, key: &str, text: Option<&str>) {
    match text {
        Some(t) => {
            tbl.insert(key, value(t));
        }
        None => {
            tbl.remove(key);
        }
    }
}

/// Set `key` to an array of strings. An empty list is only written if the key was
/// already there, so `args = []` stays but isn't added.
pub(crate) fn set_string_array(tbl: &mut Table, key: &str, items: &[String]) {
    if items.is_empty() && !tbl.contains_key(key) {
        return;
    }
    tbl.insert(
        key,
        value(items.iter().map(String::as_str).collect::<Array>()),
    );
}

/// Make `parent[key]` a table of exactly `map`, or remove it when `map` is empty.
pub(crate) fn set_string_table(parent: &mut Table, key: &str, map: &BTreeMap<String, String>) {
    if map.is_empty() {
        parent.remove(key);
        return;
    }
    if let Some(existing) = parent.get_mut(key).and_then(Item::as_table_mut) {
        existing.retain(|k, _| map.contains_key(k));
        for (k, v) in map {
            existing.insert(k, value(v.as_str()));
        }
        return;
    }
    let mut sub = Table::new();
    for (k, v) in map {
        sub.insert(k, value(v.as_str()));
    }
    parent.insert(key, Item::Table(sub));
}

/// Convert any `toml_edit::Item` into a `serde_json::Value`.
pub(crate) fn toml_item_to_json(item: &Item) -> JsonValue {
    match item {
        Item::Value(v) => toml_value_to_json(v),
        Item::Table(t) => table_to_json(t),
        Item::ArrayOfTables(arr) => JsonValue::Array(arr.iter().map(table_to_json).collect()),
        Item::None => JsonValue::Null,
    }
}

fn table_to_json(t: &Table) -> JsonValue {
    JsonValue::Object(
        t.iter()
            .map(|(k, v)| (k.to_string(), toml_item_to_json(v)))
            .collect(),
    )
}

fn toml_value_to_json(val: &TomlValue) -> JsonValue {
    match val {
        TomlValue::String(s) => JsonValue::String(s.value().clone()),
        TomlValue::Integer(i) => JsonValue::Number((*i.value()).into()),
        TomlValue::Float(f) => serde_json::Number::from_f64(*f.value())
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        TomlValue::Boolean(b) => JsonValue::Bool(*b.value()),
        TomlValue::Datetime(dt) => JsonValue::String(dt.value().to_string()),
        TomlValue::Array(arr) => JsonValue::Array(arr.iter().map(toml_value_to_json).collect()),
        TomlValue::InlineTable(it) => JsonValue::Object(
            it.iter()
                .map(|(k, v)| (k.to_string(), toml_value_to_json(v)))
                .collect(),
        ),
    }
}

/// Convert a `serde_json::Value` to a `toml_edit::Item`: objects become tables, the
/// rest plain values. `None` for JSON `null`, which TOML can't represent.
pub(crate) fn json_to_toml_item(val: &JsonValue) -> Option<Item> {
    match val {
        JsonValue::Object(map) => {
            let mut tbl = Table::new();
            for (k, v) in map {
                if let Some(item) = json_to_toml_item(v) {
                    tbl.insert(k, item);
                }
            }
            Some(Item::Table(tbl))
        }
        other => json_to_toml_value(other).map(Item::Value),
    }
}

fn json_to_toml_value(val: &JsonValue) -> Option<TomlValue> {
    match val {
        JsonValue::Null => None,
        JsonValue::Bool(b) => Some(TomlValue::from(*b)),
        JsonValue::Number(n) => n
            .as_i64()
            .map(TomlValue::from)
            .or_else(|| n.as_f64().map(TomlValue::from)),
        JsonValue::String(s) => Some(TomlValue::from(s.as_str())),
        JsonValue::Array(arr) => Some(TomlValue::Array(
            arr.iter().filter_map(json_to_toml_value).collect(),
        )),
        JsonValue::Object(map) => {
            let mut inline = InlineTable::new();
            for (k, v) in map {
                if let Some(tv) = json_to_toml_value(v) {
                    inline.insert(k, tv);
                }
            }
            Some(TomlValue::InlineTable(inline))
        }
    }
}
