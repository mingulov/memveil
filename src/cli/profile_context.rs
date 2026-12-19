// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded operator labels for a controlled comparison. These declarations
//! never substitute for the native source, quality or window checks.
use crate::model::exposure::is_opaque_id;
use crate::platform::policy_reader::Json;
use std::collections::BTreeMap;

const KEYS: [&str; 7] = [
    "kernel",
    "device",
    "driver",
    "runtime",
    "settings",
    "concurrency",
    "background",
];

#[derive(Default, Debug, Clone)]
pub(crate) struct Labels {
    fields: BTreeMap<String, String>,
    conflict: Option<&'static str>,
}

impl Labels {
    pub fn insert(&mut self, key: &str, value: &str) -> Result<(), &'static str> {
        if !KEYS.contains(&key) || !is_opaque_id(value) || self.fields.contains_key(key) {
            return Err("invalid or duplicate context label");
        }
        self.fields.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    /// Metadata can contradict an assertion but cannot authenticate it.
    /// A guest-wide device catalogue may include unrelated devices.
    pub fn check_capture(&mut self, session: &crate::model::session::Session) {
        if let Some(kernel) = self.fields.get("kernel")
            && session.evidence.iter().any(|entry| {
                entry.item_type == "provenance"
                    && entry.source == "kernel.release"
                    && &entry.interpretation != kernel
            })
        {
            self.conflict = Some("kernel");
        } else if let (Some(name), Some(driver)) =
            (self.fields.get("device"), self.fields.get("driver"))
            && session.devices.iter().any(|entry| {
                &entry.name == name
                    && entry.identity_status == "resolved"
                    && entry.has_driver
                    && &entry.driver != driver
            })
        {
            self.conflict = Some("driver");
        }
    }

    pub fn from_index(value: &Json) -> Result<Self, &'static str> {
        let Json::Obj(pairs) = value else {
            return Err("invalid reference context");
        };
        let mut labels = Self::default();
        for (key, value) in pairs {
            let Json::Str(value) = value else {
                return Err("invalid context label");
            };
            labels.insert(key, value)?;
        }
        if labels.is_empty() {
            return Err("empty reference context");
        }
        Ok(labels)
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    // Only opaque ASCII labels are accepted on both input paths.
    pub fn json(&self) -> String {
        if self.is_empty() {
            return "null".into();
        }
        let fields = self
            .fields
            .iter()
            .map(|(key, value)| format!(r#""{key}":"{value}""#))
            .collect::<Vec<_>>()
            .join(",");
        format!("{{{fields}}}")
    }
}

#[derive(Default, Debug, Clone)]
pub(crate) struct ContextCheck {
    pub reference: Labels,
    pub candidate: Labels,
    reason: &'static str,
    field: Option<&'static str>,
}

impl ContextCheck {
    pub fn new(
        reference: Labels,
        candidate: Labels,
        vary: Option<&str>,
    ) -> Result<Self, &'static str> {
        if (!reference.is_empty() || !candidate.is_empty())
            && vary.is_some_and(|key| !KEYS.contains(&key))
        {
            return Err("varied factor must name a context key");
        }
        Ok(Self {
            reference,
            candidate,
            reason: "context-unchecked",
            field: None,
        })
    }

    pub fn evaluate(&mut self, left_synthetic: bool, right_synthetic: bool, vary: Option<&str>) {
        if left_synthetic != right_synthetic {
            self.reason = "context-provenance-mismatch";
            return;
        }
        if left_synthetic && self.reference.is_empty() && self.candidate.is_empty() {
            self.reason = "synthetic-context-undeclared";
            return;
        }
        for key in KEYS {
            self.field = Some(key);
            let (Some(a), Some(b)) = (
                self.reference.fields.get(key),
                self.candidate.fields.get(key),
            ) else {
                self.reason = "context-missing";
                return;
            };
            if a.eq_ignore_ascii_case("unknown") || b.eq_ignore_ascii_case("unknown") {
                self.reason = "context-unknown";
                return;
            }
            if (a != b) != (vary == Some(key)) {
                self.reason = if a == b {
                    "context-factor-unchanged"
                } else {
                    "context-mismatch"
                };
                return;
            }
        }
        if let Some(key) = self.reference.conflict.or(self.candidate.conflict) {
            self.field = Some(key);
            self.reason = "context-capture-conflict";
            return;
        }
        self.field = None;
        self.reason = if vary.is_some() {
            "declared-variation"
        } else {
            "matched"
        };
    }

    pub fn refusal(&self) -> Option<&'static str> {
        match self.reason {
            "matched" | "declared-variation" | "synthetic-context-undeclared" => None,
            reason => Some(reason),
        }
    }

    pub fn json(&self) -> String {
        let field = self
            .field
            .map_or_else(|| "null".to_owned(), |key| format!(r#""{key}""#));
        format!(
            r#"{{"provenance":"caller-asserted","reason":"{}","field":{field},"reference":{},"candidate":{}}}"#,
            self.reason,
            self.reference.json(),
            self.candidate.json()
        )
    }

    pub fn text(&self) -> String {
        format!(
            "experiment context (caller-asserted): {}{}\n  reference {}\n  candidate {}\n",
            self.reason,
            self.field
                .map_or_else(String::new, |key| format!(" ({key})")),
            self.reference.json(),
            self.candidate.json()
        )
    }
}
