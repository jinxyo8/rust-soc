//! SQL over what the tagger stores: `unmapped.agent` holds text only, so
//! one expression reads a field the same way on every store.

/// Reads a text field of the `agent` object the tagger adds.
pub fn field(name: &str) -> String {
    format!("json_get_string(parse_json(unmapped), 'agent.{name}')")
}
