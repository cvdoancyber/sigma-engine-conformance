//! sigma-rust-runner RULES_LIST GROUPS EVENTS_NDJSON
//!
//! RULES_LIST: one "<key>\t<path to rule yaml>" per line.
//! GROUPS: one "<group number>\t<key>,<key>,..." per line: the rules a group of events is routed to
//! (logsource routing is done by the harness, identically for every library engine).
//! EVENTS_NDJSON: one JSON event per line, written as `{"__group":<number>,<the event's own fields>}`.
//! Output, one line each: "MATCH\t<key>\t<event line>", "RULE_ERROR\t<key>\t<message>",
//! "EVENT_ERROR\t<event line>\t<message>".
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufWriter, Write};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: sigma-rust-runner RULES_LIST GROUPS EVENTS_NDJSON");
        std::process::exit(2);
    }
    let out = io::stdout();
    let mut out = BufWriter::new(out.lock());
    let mut rules = HashMap::new();
    for line in fs::read_to_string(&args[1]).expect("rules list").lines() {
        let Some((key, path)) = line.split_once('\t') else { continue };
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                writeln!(out, "RULE_ERROR\t{}\t{}", key, one_line(&e.to_string())).unwrap();
                continue;
            }
        };
        match sigma_rust::rule_from_yaml(&text) {
            Ok(rule) => {
                rules.insert(key.to_string(), rule);
            }
            Err(e) => writeln!(out, "RULE_ERROR\t{}\t{}", key, one_line(&e.to_string())).unwrap(),
        }
    }
    let mut groups: HashMap<u64, Vec<String>> = HashMap::new();
    for line in fs::read_to_string(&args[2]).expect("groups").lines() {
        let Some((gid, keys)) = line.split_once('\t') else { continue };
        let keys = keys.split(',').filter(|k| !k.is_empty()).map(|k| k.to_string()).collect();
        groups.insert(gid.parse().expect("group number"), keys);
    }
    let empty = Vec::new();
    let file = fs::File::open(&args[3]).expect("events");
    for (n, line) in io::BufReader::new(file).lines().enumerate() {
        let line = line.expect("read");
        let Some((gid, event_json)) = split_group(&line) else { continue };
        let event = match sigma_rust::event_from_json(&event_json) {
            Ok(e) => e,
            Err(e) => {
                writeln!(out, "EVENT_ERROR\t{}\t{}", n, one_line(&e.to_string())).unwrap();
                continue;
            }
        };
        for key in groups.get(&gid).unwrap_or(&empty) {
            if let Some(rule) = rules.get(key) {
                if rule.is_match(&event) {
                    writeln!(out, "MATCH\t{}\t{}", key, n).unwrap();
                }
            }
        }
    }
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\t', '\r'], " ")
}

/// `{"__group":12,"a":1}` -> (12, `{"a":1}`), read without a JSON dependency of our own.
fn split_group(line: &str) -> Option<(u64, String)> {
    let rest = line.strip_prefix("{\"__group\":")?;
    let end = rest.find([',', '}'])?;
    let gid = rest[..end].trim().parse().ok()?;
    let tail = &rest[end..];
    let body = if let Some(t) = tail.strip_prefix(',') { format!("{{{}", t) } else { "{}".to_string() };
    Some((gid, body))
}
