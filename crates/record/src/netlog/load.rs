//! Stream a JSON NetLog into typed events, one event at a time, keeping every complete event of a cut-off file.

use std::fmt;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::constants::{Constants, RawConstants, lenient_i64};

const JSON_PREFIX: &[u8] = b"{\"constants\":";
const NDJSON_PREFIX: &[u8] = b"{\"type\":";

#[derive(Debug, Clone)]
pub struct Event {
    /// Position in the file's event list.
    pub index: usize,
    /// Event type name from the constants table; None when the id is unknown.
    pub kind: Option<Arc<str>>,
    pub kind_id: u32,
    pub source_id: u64,
    pub source_type: Option<Arc<str>>,
    pub phase: Option<Arc<str>>,
    /// TimeTicks milliseconds.
    pub time: i64,
    pub params: Map<String, Value>,
}

impl Event {
    pub fn is(&self, name: &str) -> bool {
        self.kind.as_deref() == Some(name)
    }
}

#[derive(Debug, Clone)]
pub struct Loaded {
    pub constants: Constants,
    pub events: Vec<Event>,
    /// Set when the file ended inside `events`: the time of the last complete event.
    pub cut_off_at: Option<DateTime<Utc>>,
    /// Facts for Coverage (skipped events, a format error mid-file).
    pub notes: Vec<String>,
}

impl Loaded {
    pub fn wall_time(&self, time: i64) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp_millis(time.checked_add(self.constants.time_tick_offset)?)
    }
}

#[derive(Debug, Clone)]
pub enum Load {
    Loaded(Loaded),
    /// The source is skipped; the reason goes into Coverage.
    Skipped(String),
}

pub fn load_file(path: &Path) -> Load {
    match std::fs::File::open(path) {
        Ok(f) => load(std::io::BufReader::new(f)),
        Err(e) => Load::Skipped(format!("{}: {e}", path.display())),
    }
}

/// Detect the format from the first bytes, then stream. Only JSON (`{"constants":`) is read.
pub fn load<R: Read>(mut reader: R) -> Load {
    let mut head = Vec::with_capacity(JSON_PREFIX.len());
    if let Err(e) = (&mut reader)
        .take(JSON_PREFIX.len() as u64)
        .read_to_end(&mut head)
    {
        return Load::Skipped(format!("NetLog cannot be read: {e}"));
    }
    if head.starts_with(NDJSON_PREFIX) {
        return Load::Skipped(
            "NetLog is NDJSON, which record never asks for; not parsed".to_owned(),
        );
    }
    if head != JSON_PREFIX {
        return Load::Skipped(
            "not a NetLog: the file does not start with {\"constants\":".to_owned(),
        );
    }
    let mut state = State::default();
    let mut de = serde_json::Deserializer::from_reader(Cursor::new(head).chain(reader));
    let result = de.deserialize_map(LogVisitor { state: &mut state });
    finish(state, result)
}

#[derive(Default)]
struct State {
    constants: Option<Constants>,
    skip: Option<String>,
    in_events: bool,
    events: Vec<Event>,
    malformed: usize,
}

fn finish(state: State, result: Result<(), serde_json::Error>) -> Load {
    if let Some(reason) = state.skip {
        return Load::Skipped(reason);
    }
    let Some(constants) = state.constants else {
        return Load::Skipped(match result {
            Err(e) if e.is_eof() => "NetLog was cut off inside constants".to_owned(),
            Err(e) => format!("NetLog constants are not valid: {e}"),
            Ok(()) => "NetLog has no constants".to_owned(),
        });
    };
    let mut loaded = Loaded {
        constants,
        events: state.events,
        cut_off_at: None,
        notes: Vec::new(),
    };
    if state.malformed > 0 {
        loaded.notes.push(format!(
            "{} events had no usable type, source or time and were skipped",
            state.malformed
        ));
    }
    match result {
        Ok(()) => {}
        Err(e) if e.is_eof() && state.in_events => {
            let last = loaded.events.last().map(|e| e.time);
            loaded.cut_off_at = last.and_then(|t| loaded.wall_time(t));
            let at = loaded
                .cut_off_at
                .map_or_else(|| "the start".to_owned(), |t| t.to_rfc3339());
            loaded
                .notes
                .push(format!("log was cut off; recovered up to {at}"));
        }
        Err(e) if state.in_events => {
            loaded.notes.push(format!(
                "reading stopped at a format error, {} events kept: {e}",
                loaded.events.len()
            ));
        }
        Err(e) => return Load::Skipped(format!("NetLog is not valid: {e}")),
    }
    Load::Loaded(loaded)
}

struct LogVisitor<'a> {
    state: &'a mut State,
}

impl<'de> Visitor<'de> for LogVisitor<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a NetLog object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "constants" => match map.next_value::<RawConstants>()?.check() {
                    Ok(c) => self.state.constants = Some(c),
                    Err(reason) => {
                        self.state.skip = Some(reason);
                        return Err(de::Error::custom("skipped"));
                    }
                },
                "events" => {
                    let Some(constants) = self.state.constants.as_ref() else {
                        self.state.skip = Some("NetLog events come before constants".to_owned());
                        return Err(de::Error::custom("skipped"));
                    };
                    self.state.in_events = true;
                    map.next_value_seed(EventsSeed {
                        constants,
                        events: &mut self.state.events,
                        malformed: &mut self.state.malformed,
                    })?;
                    self.state.in_events = false;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

struct EventsSeed<'a> {
    constants: &'a Constants,
    events: &'a mut Vec<Event>,
    malformed: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for EventsSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EventsSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of NetLog events")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut index = 0;
        while let Some(raw) = seq.next_element::<Map<String, Value>>()? {
            match typed(self.constants, index, raw) {
                Some(event) => self.events.push(event),
                None => *self.malformed += 1,
            }
            index += 1;
        }
        Ok(())
    }
}

fn u32_of(v: Option<&Value>) -> Option<u32> {
    v.and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

/// Map ids through the file's tables; an unknown id stays unknown, never a failure.
fn typed(c: &Constants, index: usize, mut raw: Map<String, Value>) -> Option<Event> {
    let kind_id = u32_of(raw.get("type"))?;
    let source = raw.get("source")?;
    let source_id = source.get("id").and_then(Value::as_u64)?;
    let source_type = u32_of(source.get("type")).and_then(|t| c.source_types.get(&t).cloned());
    let phase = u32_of(raw.get("phase")).and_then(|p| c.phases.get(&p).cloned());
    let time = raw.get("time").and_then(lenient_i64)?;
    let params = match raw.remove("params") {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    Some(Event {
        index,
        kind: c.event_types.get(&kind_id).cloned(),
        kind_id,
        source_id,
        source_type,
        phase,
        time,
        params,
    })
}
