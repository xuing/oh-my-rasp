//! What the daemon uploads, compared with the schemas of `api/api/openapi.yaml`.
//!
//! The API ignores a member it does not know, so a misspelled one would be lost without an error.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

/// Asserts that `body` is an object whose members the schema `name` has, with all it requires.
pub fn assert_matches(name: &str, body: &Value) {
    let contract = Path::new(env!("CARGO_MANIFEST_DIR")).join("../api/api/openapi.yaml");
    let schema = Schema::read(&std::fs::read_to_string(contract).unwrap(), name);
    let members: BTreeSet<String> = body
        .as_object()
        .unwrap_or_else(|| panic!("a {name} is an object: {body}"))
        .keys()
        .cloned()
        .collect();
    assert!(
        members.is_subset(&schema.properties),
        "{members:?} are members of {name}, which has {:?}",
        schema.properties
    );
    assert!(
        schema.required.is_subset(&members),
        "{name} requires {:?}, among {members:?}",
        schema.required
    );
}

#[derive(Default)]
struct Schema {
    properties: BTreeSet<String>,
    required: BTreeSet<String>,
}

impl Schema {
    /// Reads the block of the schema `name` line by line, which the contract's own style allows:
    /// two spaces a level, `required` as a list on one line, and `allOf` naming other schemas.
    fn read(contract: &str, name: &str) -> Self {
        let mut schema = Self::default();
        let header = format!("    {name}:");
        let block = contract
            .lines()
            .skip_while(|line| *line != header)
            .skip(1)
            .take_while(|line| line.starts_with("      "));
        let mut members_at = None;
        for line in block {
            let text = line.trim_start();
            let depth = line.len() - text.len();
            if members_at.is_some_and(|at| depth < at) {
                members_at = None;
            }
            if members_at == Some(depth) {
                let (member, _) = text.split_once(':').unwrap();
                schema.properties.insert(member.to_string());
            } else if members_at.is_some() {
                // Inside the schema of a member.
            } else if text == "properties:" {
                members_at = Some(depth + 2);
            } else if let Some(list) = text.strip_prefix("required: [") {
                let list = list.trim_end_matches(']').split(',');
                schema
                    .required
                    .extend(list.map(|member| member.trim().to_string()));
            } else if let Some(reference) = text.strip_prefix("- $ref: \"#/components/schemas/") {
                let part = Self::read(contract, reference.trim_end_matches('"'));
                schema.properties.extend(part.properties);
                schema.required.extend(part.required);
            }
        }
        assert!(!schema.properties.is_empty(), "{name} is in openapi.yaml");
        schema
    }
}
