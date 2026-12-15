// SPDX-License-Identifier: GPL-3.0-or-later
//! Policy/report schemas mirror the model-owned contract tables.
//!
//! The JSON schemas cannot import Rust constants, so this test
//! parses them and compares every frozen enum, field set, and
//! bound against the model tables. A schema that admits a label
//! the model refuses (or refuses one the model admits) fails
//! here, not in review.

use memveil::model::exposure::{
    ALL_CAPABILITIES, CLOCK_DOMAINS, EXPOSURE_SOURCES, MAX_ID_LEN, OBJECT_CLASSES, PEER_CLASSES,
    PLATFORM_CELLS, POLICY_MAX_EXCEPTION_VALUES, POLICY_MAX_ID_LEN, POLICY_MAX_ROLE_BINDINGS,
    POLICY_MAX_RULES, POLICY_MAX_SOURCES, POLICY_REASON_MAX_BYTES, POLICY_RESULT_MAX_ITEMS,
    POLICY_RESULTS, SEMANTICS,
};
use memveil::model::policy::{
    EXCEPTION_FIELDS, FACT_SELECTOR_FIELDS, OBJECT_SELECTOR_FIELDS, OBLIGATION_STATUSES,
};
use memveil::platform::policy_reader::{Json, parse_json};

const POLICY_SCHEMA: &str = include_str!("../schemas/policy-v0.1.0.schema.json");
const POLICY_V2_SCHEMA: &str = include_str!("../schemas/policy-v0.2.0.schema.json");
const REPORT_SCHEMA: &str = include_str!("../schemas/report-v0.3.0.schema.json");

fn obj<'a>(value: &'a Json, what: &str) -> &'a [(String, Json)] {
    match value {
        Json::Obj(pairs) => pairs,
        _ => panic!("{what} must be an object"),
    }
}

fn field<'a>(pairs: &'a [(String, Json)], key: &str, what: &str) -> &'a Json {
    &pairs
        .iter()
        .find(|(name, _)| name == key)
        .unwrap_or_else(|| panic!("{what} lacks {key}"))
        .1
}

fn strings(value: &Json, what: &str) -> Vec<String> {
    match value {
        Json::Arr(items) => items
            .iter()
            .map(|item| match item {
                Json::Str(text) => text.clone(),
                _ => panic!("{what} holds strings only"),
            })
            .collect(),
        _ => panic!("{what} must be an array"),
    }
}

fn number(value: &Json, what: &str) -> usize {
    match value {
        Json::Num(text) => text
            .parse()
            .unwrap_or_else(|_| panic!("{what} is a number")),
        _ => panic!("{what} must be a number"),
    }
}

fn flag(value: &Json, what: &str) -> bool {
    match value {
        Json::Bool(set) => *set,
        _ => panic!("{what} must be a boolean"),
    }
}

fn sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values
}

fn table(values: &[&str]) -> Vec<String> {
    sorted(values.iter().map(|name| name.to_string()).collect())
}

#[test]
fn policy_schema_mirrors_model_tables() {
    let root = parse_json(POLICY_SCHEMA).expect("policy schema parses");
    let props = obj(
        field(obj(&root, "schema"), "properties", "schema"),
        "properties",
    );
    let rules = field(props, "rules", "properties");
    assert_eq!(
        number(field(obj(rules, "rules"), "maxItems", "rules"), "rules cap"),
        POLICY_MAX_RULES
    );
    let sources = field(props, "required_sources", "properties");
    let sources_obj = obj(sources, "sources");
    assert_eq!(
        number(field(sources_obj, "maxItems", "sources"), "sources cap"),
        POLICY_MAX_SOURCES
    );
    let source_items = field(sources_obj, "items", "sources");
    assert_eq!(
        sorted(strings(
            field(obj(source_items, "items"), "enum", "items"),
            "sources enum"
        )),
        table(&EXPOSURE_SOURCES)
    );
    assert!(
        flag(
            field(sources_obj, "uniqueItems", "sources"),
            "sources unique"
        ),
        "required sources refuse duplicates like the reader"
    );
    let bindings = field(props, "role_bindings", "properties");
    assert_eq!(
        number(
            field(obj(bindings, "bindings"), "maxProperties", "bindings"),
            "bindings cap"
        ),
        POLICY_MAX_ROLE_BINDINGS
    );
    let clock = field(props, "clock", "properties");
    assert_eq!(
        sorted(strings(
            field(obj(clock, "clock"), "enum", "clock"),
            "clock enum"
        )),
        table(&CLOCK_DOMAINS)
    );
    let applies = field(props, "applies_to", "properties");
    let applies_props = obj(
        field(obj(applies, "applies"), "properties", "applies"),
        "applies properties",
    );
    let platform = field(applies_props, "platform", "applies");
    assert_eq!(
        sorted(strings(
            field(obj(platform, "platform"), "enum", "platform"),
            "platform enum"
        )),
        table(&PLATFORM_CELLS)
    );
    let profile = field(applies_props, "profile", "applies");
    assert_eq!(
        number(
            field(obj(profile, "profile"), "maxLength", "profile"),
            "profile cap"
        ),
        MAX_ID_LEN,
        "profile pins match the opaque bound"
    );
    // role_bindings, prerequisites, and expected_findings are
    // optional documents; only their presence here is pinned,
    // with required-ness pinned on the required list.
    for key in ["role_bindings", "prerequisites", "expected_findings"] {
        field(props, key, "properties");
    }
    let top_required = strings(
        field(obj(&root, "schema"), "required", "schema"),
        "top required",
    );
    assert!(
        !top_required.contains(&"role_bindings".to_string()),
        "role_bindings stays optional like the reader"
    );
    assert!(
        !top_required.contains(&"prerequisites".to_string())
            && !top_required.contains(&"expected_findings".to_string()),
        "documents stay optional like the reader"
    );
    let rule = field(obj(rules, "rules"), "items", "rules");
    let rule_obj = obj(rule, "rule");
    let required = strings(field(rule_obj, "required", "rule"), "rule required");
    for key in ["rule_id", "selector", "permitted", "limit", "obligation"] {
        assert!(required.contains(&key.to_string()), "rule requires {key}");
    }
    let rule_props = obj(field(rule_obj, "properties", "rule"), "rule properties");
    let selector = field(rule_props, "selector", "rule");
    let sel_props = obj(
        field(obj(selector, "selector"), "properties", "selector"),
        "selector properties",
    );
    let mut fields: Vec<String> = FACT_SELECTOR_FIELDS
        .iter()
        .chain(OBJECT_SELECTOR_FIELDS.iter())
        .map(|name| name.to_string())
        .collect();
    fields.sort();
    fields.dedup();
    let mut schema_fields: Vec<String> = sel_props.iter().map(|(name, _)| name.clone()).collect();
    schema_fields.sort();
    assert_eq!(schema_fields, fields, "selector fields mirror the model");
    let selector_source = field(sel_props, "source_id", "selector");
    assert_eq!(
        number(
            field(obj(selector_source, "source"), "maxLength", "source"),
            "source cap"
        ),
        POLICY_MAX_ID_LEN,
        "selector source ids match the reader bound"
    );
    let capability = field(sel_props, "capability", "selector");
    assert_eq!(
        sorted(strings(
            field(obj(capability, "capability"), "enum", "capability"),
            "capability enum"
        )),
        table(&ALL_CAPABILITIES)
    );
    let semantics = field(sel_props, "semantics", "selector");
    assert_eq!(
        sorted(strings(
            field(obj(semantics, "semantics"), "enum", "semantics"),
            "semantics enum"
        )),
        table(&SEMANTICS)
    );
    let object_class = field(sel_props, "object_class", "selector");
    assert_eq!(
        sorted(strings(
            field(obj(object_class, "object_class"), "enum", "object_class"),
            "object_class enum"
        )),
        table(&OBJECT_CLASSES)
    );
    let peer_class = field(sel_props, "peer_class", "selector");
    assert_eq!(
        sorted(strings(
            field(obj(peer_class, "peer_class"), "enum", "peer_class"),
            "peer_class enum"
        )),
        table(&PEER_CLASSES)
    );
    let clock = field(sel_props, "clock_domain", "selector");
    assert_eq!(
        sorted(strings(
            field(obj(clock, "clock"), "enum", "clock"),
            "clock enum"
        )),
        table(&CLOCK_DOMAINS)
    );
    let permitted = field(rule_props, "permitted", "rule");
    assert_eq!(
        strings(
            field(obj(permitted, "permitted"), "enum", "permitted"),
            "permitted enum"
        ),
        vec!["allowlisted-only".to_string()]
    );
    // Obligation rules take object selectors only; fact rules take
    // fact fields only. The schema pins the placement with one
    // if/then/else over the obligation key.
    let all = match field(rule_obj, "allOf", "rule") {
        Json::Arr(items) => items,
        _ => panic!("rule allOf must be an array"),
    };
    assert_eq!(all.len(), 1, "one placement rule");
    let placement = obj(&all[0], "placement");
    let then_sel = field(
        obj(
            field(
                obj(field(placement, "then", "placement"), "then"),
                "properties",
                "then",
            ),
            "then properties",
        ),
        "selector",
        "then",
    );
    let then_props = obj(
        field(obj(then_sel, "selector"), "properties", "selector"),
        "then selector",
    );
    for name in FACT_SELECTOR_FIELDS {
        // source_id scopes obligation rules too; every other fact
        // field is refused there.
        if name == "source_id" {
            continue;
        }
        assert!(
            matches!(field(then_props, name, "then"), Json::Bool(false)),
            "obligation rules refuse {name}"
        );
    }
    let else_sel = field(
        obj(
            field(
                obj(field(placement, "else", "placement"), "else"),
                "properties",
                "else",
            ),
            "else properties",
        ),
        "selector",
        "else",
    );
    let else_props = obj(
        field(obj(else_sel, "selector"), "properties", "selector"),
        "else selector",
    );
    assert!(
        matches!(field(else_props, "object_class", "else"), Json::Bool(false)),
        "fact rules refuse object_class"
    );
    let obligation = field(rule_props, "obligation", "rule");
    let variants = match field(obj(obligation, "obligation"), "anyOf", "obligation") {
        Json::Arr(items) => items,
        _ => panic!("obligation anyOf must be an array"),
    };
    let shape = variants
        .iter()
        .find(|item| matches!(field(obj(item, "variant"), "type", "variant"), Json::Str(t) if t == "object"))
        .expect("obligation object variant");
    let shape_props = obj(
        field(obj(shape, "shape"), "properties", "obligation"),
        "obligation properties",
    );
    let status = field(shape_props, "status", "obligation");
    assert_eq!(
        sorted(strings(
            field(obj(status, "status"), "enum", "status"),
            "status enum"
        )),
        table(&OBLIGATION_STATUSES)
    );
    let obligation_clock = field(shape_props, "clock", "obligation");
    assert_eq!(
        sorted(strings(
            field(obj(obligation_clock, "clock"), "enum", "clock"),
            "obligation clock enum"
        )),
        table(&CLOCK_DOMAINS)
    );
    let exceptions = field(props, "exceptions", "properties");
    let exc = field(obj(exceptions, "exceptions"), "items", "exceptions");
    let exc_props = obj(
        field(obj(exc, "exception"), "properties", "exception"),
        "exception properties",
    );
    let exc_field = field(exc_props, "field", "exception");
    assert_eq!(
        sorted(strings(
            field(obj(exc_field, "field"), "enum", "field"),
            "exception field enum"
        )),
        table(&EXCEPTION_FIELDS)
    );
    let exc_values = field(exc_props, "values", "exception");
    let exc_values_obj = obj(exc_values, "values");
    assert_eq!(
        number(field(exc_values_obj, "minItems", "values"), "values floor"),
        1,
        "exception values refuse empty like the gates"
    );
    assert_eq!(
        number(field(exc_values_obj, "maxItems", "values"), "values cap"),
        POLICY_MAX_EXCEPTION_VALUES,
        "exception values mirror the model bound"
    );
}

#[test]
fn policy_v2_schema_mirrors_model_tables() {
    let root = parse_json(POLICY_V2_SCHEMA).expect("v2 schema parses");
    let props = obj(
        field(obj(&root, "schema"), "properties", "schema"),
        "properties",
    );
    let applies = field(props, "applies_to", "properties");
    let applies_obj = obj(applies, "applies");
    let required = strings(
        field(applies_obj, "required", "applies"),
        "applies required",
    );
    assert!(required.contains(&"platform".to_string()));
    assert!(required.contains(&"source_profiles".to_string()));
    assert!(
        !required.contains(&"profile".to_string()),
        "versioned form binds per source, never one pin"
    );
    let applies_props = obj(
        field(applies_obj, "properties", "applies"),
        "applies properties",
    );
    let bindings = field(applies_props, "source_profiles", "applies");
    let bindings_obj = obj(bindings, "bindings");
    assert_eq!(
        number(
            field(bindings_obj, "maxProperties", "bindings"),
            "bindings cap"
        ),
        POLICY_MAX_SOURCES,
        "bindings mirror the sources bound"
    );
    let names = field(bindings_obj, "propertyNames", "bindings");
    assert_eq!(
        sorted(strings(
            field(obj(names, "names"), "enum", "names"),
            "bindings enum"
        )),
        table(&EXPOSURE_SOURCES),
        "binding keys mirror the catalog"
    );
    let pin = field(bindings_obj, "additionalProperties", "bindings");
    assert_eq!(
        number(field(obj(pin, "pin"), "maxLength", "pin"), "pin cap"),
        MAX_ID_LEN,
        "binding pins match the opaque bound"
    );
}

#[test]
fn report_schema_mirrors_model_tables() {
    let root = parse_json(REPORT_SCHEMA).expect("report schema parses");
    let defs = obj(field(obj(&root, "schema"), "$defs", "schema"), "defs");
    let result = field(defs, "policy_result", "defs");
    let props = obj(
        field(obj(result, "result"), "properties", "result"),
        "result properties",
    );
    let outcome = field(props, "result", "result");
    assert_eq!(
        sorted(strings(
            field(obj(outcome, "outcome"), "enum", "outcome"),
            "result enum"
        )),
        table(&POLICY_RESULTS)
    );
    let missing = field(props, "missing_sources", "result");
    let missing_obj = obj(missing, "missing");
    let items = field(missing_obj, "items", "missing");
    assert_eq!(
        sorted(strings(
            field(obj(items, "items"), "enum", "items"),
            "missing enum"
        )),
        table(&EXPOSURE_SOURCES)
    );
    let gaps = field(props, "detail_gaps", "result");
    let gaps_obj = obj(gaps, "gaps");
    let items = field(gaps_obj, "items", "gaps");
    assert_eq!(
        sorted(strings(
            field(obj(items, "items"), "enum", "items"),
            "gaps enum"
        )),
        table(&EXPOSURE_SOURCES)
    );
    for key in [
        "evidence_ids",
        "missing_sources",
        "detail_gaps",
        "exceptions_applied",
    ] {
        let list = field(props, key, "result");
        assert_eq!(
            number(field(obj(list, key), "maxItems", key), key),
            POLICY_RESULT_MAX_ITEMS,
            "{key} mirrors the model cap"
        );
    }
    let clock = field(props, "clock_domain", "result");
    assert_eq!(
        sorted(strings(
            field(obj(clock, "clock"), "enum", "clock"),
            "clock enum"
        )),
        table(&CLOCK_DOMAINS)
    );
    let reason = field(props, "reason", "result");
    assert_eq!(
        number(
            field(obj(reason, "reason"), "maxLength", "reason"),
            "reason cap"
        ),
        POLICY_REASON_MAX_BYTES,
        "reason maxLength counts the same 1024 the model bounds in bytes"
    );
}
