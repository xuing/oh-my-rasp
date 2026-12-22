//! The address a request came from: where a request holds it, and what is made without it.
//!
//! It is personal data. The daemon uploads the one the container names, `request.remote_addr`,
//! with the event it belongs to. Nothing else that leaves the host needs it.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

/// The headers in which a proxy names the client it forwards a request for.
const HEADERS: [&str; 7] = [
    "cf-connecting-ip",
    "forwarded",
    "true-client-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-forwarded-for",
    "x-real-ip",
];

fn is_address(header: &str) -> bool {
    HEADERS.iter().any(|name| header.eq_ignore_ascii_case(name))
}

/// Takes the address out of an event's `request` and returns the paths of the members it was in.
pub fn remove_from(request: &mut Map<String, Value>) -> Vec<String> {
    let mut removed = Vec::new();
    if request.remove("remote_addr").is_some() {
        removed.push("remote_addr".to_string());
    }
    if let Some(Value::Object(headers)) = request.get_mut("headers") {
        headers.retain(|name, _| {
            let address = is_address(name);
            if address {
                removed.push(format!("headers.{name}"));
            }
            !address
        });
    }
    removed
}

/// Reads a request's headers without the ones that hold the address.
pub fn without<'de, D: Deserializer<'de>>(from: D) -> Result<BTreeMap<String, String>, D::Error> {
    let mut headers = BTreeMap::<String, String>::deserialize(from)?;
    headers.retain(|name, _| !is_address(name));
    Ok(headers)
}
