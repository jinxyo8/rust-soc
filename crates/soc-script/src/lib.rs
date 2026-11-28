//! Add-on scripts in sandboxed Luau.
//!
//! A script is a Lua file that defines one or both of:
//!
//! - `parse(record, data)`: turns one input record into events. `record` is
//!   the raw text; `data` is the decoded JSON object when the record is one,
//!   else `nil`. It returns a table of fields named like the events table's
//!   columns (`time`, `class_uid`, `actor_user_name`, ...), a list of such
//!   tables, or `nil` to drop the record. Other fields go to `unmapped`.
//! - `transform(event)`: gets an event as a table of fields and returns it
//!   (changed or not), or `nil` to drop it. Platform fields (`uid`,
//!   `source_name`, ...) cannot be changed.
//!
//! Scripts run in Luau's sandbox: no files, network, environment, process
//! or module loading. They get `soc.json_decode`, `soc.json_encode` and
//! `soc.log`. Each call has a time limit and each Lua state a memory limit;
//! a script that goes over either fails that record, which goes to the dead
//! letter queue like any parse error.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mlua::{Function, Lua, LuaSerdeExt, StdLib, Value as LuaValue};
use serde_json::{Map, Value};
use soc_ingest::parsers::{ParseError, Parser, Transform, apply_fields, fields_to_event};
use soc_schema::Event;

/// Limits for one script.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Memory for each Lua state, in bytes.
    pub memory_bytes: usize,
    /// Time for one call (and for the script's top-level code).
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: 32 << 20,
            time: Duration::from_millis(100),
        }
    }
}

/// Why a script could not be loaded.
#[derive(Debug, thiserror::Error)]
#[error("script {name}: {message}")]
pub struct ScriptError {
    pub name: String,
    pub message: String,
}

/// Globals removed before the sandbox closes: module loading and access to
/// other functions' environments.
const REMOVED_GLOBALS: &[&str] = &["require", "getfenv", "setfenv", "loadstring", "load"];

/// One Lua state with the script loaded.
struct State {
    lua: Lua,
    parse: Option<Function>,
    transform: Option<Function>,
    /// When the current call must stop, in nanoseconds since `epoch`.
    deadline: Arc<AtomicU64>,
    epoch: Instant,
}

/// A loaded script. Each call runs in one of a few Lua states, so calls
/// from several sources can run at once; a script should not count on
/// globals it changes being seen by the next call.
pub struct Script {
    name: String,
    states: Vec<Mutex<State>>,
    next: AtomicUsize,
    limits: Limits,
}

impl Script {
    /// Loads `source` into as many Lua states as there are CPUs (up to 8).
    pub fn load(name: &str, source: &str, limits: Limits) -> Result<Arc<Self>, ScriptError> {
        let n = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, 8);
        Self::load_with_states(name, source, limits, n)
    }

    fn load_with_states(
        name: &str,
        source: &str,
        limits: Limits,
        n: usize,
    ) -> Result<Arc<Self>, ScriptError> {
        let err = |e: mlua::Error| ScriptError {
            name: name.to_string(),
            message: e.to_string(),
        };
        let states = (0..n)
            .map(|_| new_state(name, source, limits).map(Mutex::new).map_err(err))
            .collect::<Result<Vec<_>, _>>()?;
        let first = states[0].lock().expect("fresh state");
        if first.parse.is_none() && first.transform.is_none() {
            return Err(ScriptError {
                name: name.to_string(),
                message: "defines neither `parse` nor `transform`".into(),
            });
        }
        drop(first);
        Ok(Arc::new(Self {
            name: name.to_string(),
            states,
            next: AtomicUsize::new(0),
            limits,
        }))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn has_parse(&self) -> bool {
        self.states[0]
            .lock()
            .map(|s| s.parse.is_some())
            .unwrap_or(false)
    }

    pub fn has_transform(&self) -> bool {
        self.states[0]
            .lock()
            .map(|s| s.transform.is_some())
            .unwrap_or(false)
    }

    /// Runs `f` on a free state (or waits for one), with the time limit set.
    fn with_state<T>(&self, f: impl FnOnce(&State) -> mlua::Result<T>) -> Result<T, ParseError> {
        let n = self.states.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let guard = (0..n)
            .find_map(|i| self.states[(start + i) % n].try_lock().ok())
            .map_or_else(|| self.states[start % n].lock(), Ok)
            .map_err(|_| ParseError::new("script state is broken (an earlier call panicked)"))?;
        set_deadline(&guard, self.limits.time);
        let out = f(&guard);
        guard.deadline.store(u64::MAX, Ordering::Relaxed);
        out.map_err(|e| ParseError::new(lua_error(&e)))
    }

    /// `parse(record, data)`: the fields of each event, or nothing (dropped).
    pub fn parse(&self, record: &str) -> Result<Vec<Map<String, Value>>, ParseError> {
        let data = match serde_json::from_str::<Value>(record) {
            Ok(v @ Value::Object(_)) => Some(v),
            _ => None,
        };
        let out = self.with_state(|s| {
            let f = s
                .parse
                .as_ref()
                .ok_or_else(|| mlua::Error::runtime("the script defines no `parse`"))?;
            let data = match &data {
                Some(v) => to_lua(&s.lua, v)?,
                None => LuaValue::Nil,
            };
            let ret: LuaValue = f.call((record, data))?;
            from_lua(&s.lua, ret)
        })?;
        match out {
            Value::Null => Ok(vec![]),
            Value::Object(m) => Ok(vec![m]),
            Value::Array(items) => items
                .into_iter()
                .map(|v| match v {
                    Value::Object(m) => Ok(m),
                    // An empty table converts to an empty list.
                    Value::Array(a) if a.is_empty() => Ok(Map::new()),
                    other => Err(ParseError::new(format!(
                        "parse must return tables of fields, got {other}"
                    ))),
                })
                .collect(),
            other => Err(ParseError::new(format!(
                "parse must return a table, a list of tables or nil, got {other}"
            ))),
        }
    }

    /// `transform(event)`: the event's new fields, or `None` (dropped).
    pub fn transform_fields(
        &self,
        event: &Event,
    ) -> Result<Option<Map<String, Value>>, ParseError> {
        let input = without_nulls(serde_json::to_value(event).expect("event serializes"));
        let out = self.with_state(|s| {
            let f = s
                .transform
                .as_ref()
                .ok_or_else(|| mlua::Error::runtime("the script defines no `transform`"))?;
            let ret: LuaValue = f.call(to_lua(&s.lua, &input)?)?;
            from_lua(&s.lua, ret)
        })?;
        match out {
            Value::Null => Ok(None),
            Value::Object(m) => Ok(Some(m)),
            other => Err(ParseError::new(format!(
                "transform must return the event table or nil, got {other}"
            ))),
        }
    }
}

fn new_state(name: &str, source: &str, limits: Limits) -> mlua::Result<State> {
    let lua = Lua::new_with(StdLib::ALL_SAFE, mlua::LuaOptions::default())?;
    let g = lua.globals();
    for k in REMOVED_GLOBALS {
        g.raw_set(*k, LuaValue::Nil)?;
    }
    let soc = lua.create_table()?;
    soc.set(
        "json_decode",
        lua.create_function(|lua, s: String| {
            let v: Value = serde_json::from_str(&s).map_err(mlua::Error::external)?;
            to_lua(lua, &v)
        })?,
    )?;
    soc.set(
        "json_encode",
        lua.create_function(|lua, v: LuaValue| {
            let v = from_lua(lua, v)?;
            serde_json::to_string(&v).map_err(mlua::Error::external)
        })?,
    )?;
    let script = name.to_string();
    soc.set(
        "log",
        lua.create_function(move |_, msg: String| {
            tracing::info!(script = %script, "{}", msg.chars().take(1000).collect::<String>());
            Ok(())
        })?,
    )?;
    g.set("soc", soc)?;
    let epoch = Instant::now();
    let deadline = Arc::new(AtomicU64::new(u64::MAX));
    {
        let deadline = deadline.clone();
        lua.set_interrupt(move |_| {
            let now = epoch.elapsed().as_nanos() as u64;
            if now > deadline.load(Ordering::Relaxed) {
                return Err(mlua::Error::runtime("time limit exceeded"));
            }
            Ok(mlua::VmState::Continue)
        });
    }
    lua.sandbox(true)?;
    lua.set_memory_limit(limits.memory_bytes)?;
    let state = State {
        lua,
        parse: None,
        transform: None,
        deadline,
        epoch,
    };
    set_deadline(&state, limits.time);
    state.lua.load(source).set_name(format!("={name}")).exec()?;
    state.deadline.store(u64::MAX, Ordering::Relaxed);
    let (parse, transform) = {
        let g = state.lua.globals();
        let get = |k: &str| -> mlua::Result<Option<Function>> {
            match g.get::<LuaValue>(k)? {
                LuaValue::Function(f) => Ok(Some(f)),
                LuaValue::Nil => Ok(None),
                other => Err(mlua::Error::runtime(format!(
                    "`{k}` must be a function, got a {}",
                    other.type_name()
                ))),
            }
        };
        (get("parse")?, get("transform")?)
    };
    Ok(State {
        parse,
        transform,
        ..state
    })
}

fn set_deadline(s: &State, limit: Duration) {
    let at = s.epoch.elapsed() + limit;
    s.deadline.store(
        at.as_nanos().min(u64::MAX as u128 - 1) as u64,
        Ordering::Relaxed,
    );
}

fn to_lua(lua: &Lua, v: &Value) -> mlua::Result<LuaValue> {
    lua.to_value(&without_nulls(v.clone()))
}

fn from_lua(lua: &Lua, v: LuaValue) -> mlua::Result<Value> {
    let v: Value = lua.from_value(v)?;
    Ok(integral(v))
}

/// Lua numbers are doubles: whole numbers come back as integers, so they fit
/// integer columns.
fn integral(v: Value) -> Value {
    match v {
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if f.fract() == 0.0 && f.abs() < 9.0e15 {
                Value::from(f as i64)
            } else {
                Value::Number(n)
            }
        }
        Value::Array(a) => Value::Array(a.into_iter().map(integral).collect()),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, integral(v))).collect()),
        other => other,
    }
}

/// JSON null becomes nil in Lua (an absent field), not a truthy placeholder.
fn without_nulls(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, without_nulls(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(without_nulls).collect()),
        other => other,
    }
}

/// The useful part of a Lua error: the message with its line, no traceback.
fn lua_error(e: &mlua::Error) -> String {
    match e {
        mlua::Error::CallbackError { cause, .. } => lua_error(cause),
        mlua::Error::MemoryError(_) => "memory limit exceeded".into(),
        other => other.to_string().lines().next().unwrap_or("").to_string(),
    }
}

/// A script used as a parser (`parse`).
pub struct LuaParser {
    script: Arc<Script>,
    source_type: &'static str,
}

impl LuaParser {
    /// `source_type` defaults to `lua:<name>`.
    pub fn new(script: Arc<Script>, source_type: Option<&str>) -> Result<Self, ScriptError> {
        if !script.has_parse() {
            return Err(ScriptError {
                name: script.name.clone(),
                message: "is used as a parser but defines no `parse` function".into(),
            });
        }
        // The trait returns &'static str; parsers live for the whole process.
        let st: &'static str = Box::leak(
            source_type
                .map(str::to_string)
                .unwrap_or_else(|| format!("lua:{}", script.name))
                .into_boxed_str(),
        );
        Ok(Self {
            script,
            source_type: st,
        })
    }
}

impl Parser for LuaParser {
    fn source_type(&self) -> &'static str {
        self.source_type
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        self.script
            .parse(record)?
            .into_iter()
            .map(|m| fields_to_event(source_name, self.source_type, record, m))
            .collect()
    }
}

/// A script used as a transform (`transform`).
pub struct LuaTransform {
    script: Arc<Script>,
}

impl LuaTransform {
    pub fn new(script: Arc<Script>) -> Result<Self, ScriptError> {
        if !script.has_transform() {
            return Err(ScriptError {
                name: script.name.clone(),
                message: "is used as a transform but defines no `transform` function".into(),
            });
        }
        Ok(Self { script })
    }
}

impl Transform for LuaTransform {
    fn name(&self) -> &str {
        &self.script.name
    }

    fn transform(&self, event: Event) -> Result<Option<Event>, ParseError> {
        match self.script.transform_fields(&event)? {
            None => Ok(None),
            Some(fields) => apply_fields(&event, fields).map(Some),
        }
    }
}

#[cfg(test)]
mod tests;
