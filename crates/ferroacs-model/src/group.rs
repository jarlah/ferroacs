//! Group filters: a typed AST evaluated in Rust against a [`ParameterTree`] and rendered to a
//! PostgreSQL SQL/JSON path predicate (bound as a parameter, see ADR-0005).
//!
//! Deviation from FreeACS (SD-12): exact comparison and wildcard comparison are separate
//! operators, and ordering is only defined for numbers.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::param::{ParameterPath, ParameterTree};

/// Text comparison (case-insensitive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextOp {
    Eq,
    Ne,
    /// `%` = any run of characters, `_` = exactly one character.
    Like,
    NotLike,
}

/// Numeric comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl NumOp {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }
}

/// One condition on a device parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Condition {
    Text {
        path: ParameterPath,
        op: TextOp,
        value: String,
    },
    Number {
        path: ParameterPath,
        op: NumOp,
        value: i64,
    },
    /// The parameter is present (FreeACS `!= NULL`).
    Exists { path: ParameterPath },
    /// The parameter is absent (FreeACS `= NULL`).
    Missing { path: ParameterPath },
}

impl Condition {
    pub fn path(&self) -> &ParameterPath {
        match self {
            Self::Text { path, .. }
            | Self::Number { path, .. }
            | Self::Exists { path }
            | Self::Missing { path } => path,
        }
    }

    /// Evaluates against a device's parameters. Mirrors the jsonpath rendering exactly:
    /// - a missing parameter matches only `Ne`, `NotLike`, `Missing` (FreeACS null semantics);
    /// - a non-numeric value never matches a numeric condition.
    pub fn matches(&self, tree: &ParameterTree) -> bool {
        let value = tree.value(self.path());
        match self {
            Self::Exists { .. } => value.is_some(),
            Self::Missing { .. } => value.is_none(),
            Self::Text {
                op, value: want, ..
            } => {
                let hit = value.is_some_and(|v| match op {
                    TextOp::Eq | TextOp::Ne => v.to_lowercase() == want.to_lowercase(),
                    TextOp::Like | TextOp::NotLike => wildcard_match(want, v),
                });
                match op {
                    TextOp::Eq | TextOp::Like => hit,
                    TextOp::Ne | TextOp::NotLike => !hit,
                }
            }
            Self::Number {
                op, value: want, ..
            } => match value {
                None => *op == NumOp::Ne,
                Some(v) => match parse_number(v) {
                    None => false,
                    Some(v) => {
                        // jsonpath compares as double; do the same.
                        #[allow(clippy::cast_precision_loss)]
                        let w = *want as f64;
                        match op {
                            NumOp::Eq => (v - w).abs() < f64::EPSILON,
                            NumOp::Ne => (v - w).abs() >= f64::EPSILON,
                            NumOp::Lt => v < w,
                            NumOp::Le => v <= w,
                            NumOp::Gt => v > w,
                            NumOp::Ge => v >= w,
                        }
                    }
                },
            },
        }
    }

    fn write_jsonpath(&self, out: &mut String) {
        let key = json_string(self.path().as_str());
        match self {
            Self::Exists { .. } => {
                let _ = write!(out, "exists($.{key})");
            }
            Self::Missing { .. } => {
                let _ = write!(out, "!(exists($.{key}))");
            }
            Self::Text { op, value, .. } => {
                let pattern = match op {
                    TextOp::Eq | TextOp::Ne => format!("^{}$", regex_escape(value)),
                    TextOp::Like | TextOp::NotLike => format!("^{}$", wildcard_to_regex(value)),
                };
                let pred = format!(
                    "($.{key}.v like_regex {} flag \"is\")",
                    json_string(&pattern)
                );
                match op {
                    TextOp::Eq | TextOp::Like => out.push_str(&pred),
                    TextOp::Ne | TextOp::NotLike => {
                        let _ = write!(out, "!{pred}");
                    }
                }
            }
            Self::Number { op, value, .. } => {
                // `!=` must match a missing parameter (FreeACS null semantics) but not a
                // non-numeric value, so it is rendered as a negated equality guarded by
                // "missing or numeric".
                match op {
                    NumOp::Ne => {
                        let _ = write!(
                            out,
                            "(!(exists($.{key})) || ($.{key}.v like_regex {num} && !($.{key}.v.double() == {value})))",
                            num = json_string(NUMBER_REGEX),
                        );
                    }
                    NumOp::Eq | NumOp::Lt | NumOp::Le | NumOp::Gt | NumOp::Ge => {
                        let _ = write!(
                            out,
                            "($.{key}.v like_regex {num} && $.{key}.v.double() {sym} {value})",
                            num = json_string(NUMBER_REGEX),
                            sym = op.symbol()
                        );
                    }
                }
            }
        }
    }
}

/// Integers as FreeACS parsed them (`Long.parseLong` after trim), plus decimals.
const NUMBER_REGEX: &str = r"^\s*[-+]?[0-9]+(\.[0-9]+)?\s*$";

fn parse_number(v: &str) -> Option<f64> {
    let t = v.trim();
    let body = t.strip_prefix(['-', '+']).unwrap_or(t);
    let (int, frac) = body.split_once('.').unwrap_or((body, "0"));
    if int.is_empty()
        || frac.is_empty()
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    t.parse::<f64>().ok()
}

/// A conjunction of conditions. A group's effective filter is its own conditions ANDed with
/// every ancestor's.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GroupFilter(pub Vec<Condition>);

impl GroupFilter {
    pub fn all() -> Self {
        Self::default()
    }

    pub fn conditions(&self) -> &[Condition] {
        &self.0
    }

    /// `self AND parent`.
    #[must_use]
    pub fn and(&self, parent: &Self) -> Self {
        Self(parent.0.iter().chain(&self.0).cloned().collect())
    }

    pub fn matches(&self, tree: &ParameterTree) -> bool {
        self.0.iter().all(|c| c.matches(tree))
    }

    /// Renders to a jsonpath predicate for `params @@ $1::jsonpath`.
    pub fn to_jsonpath(&self) -> String {
        if self.0.is_empty() {
            return "true".to_owned();
        }
        let mut out = String::new();
        for (i, c) in self.0.iter().enumerate() {
            if i > 0 {
                out.push_str(" && ");
            }
            c.write_jsonpath(&mut out);
        }
        out
    }
}

/// jsonpath / JSON string literal.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn push_escaped(out: &mut String, c: char) {
    if "\\^$.|?*+()[]{}-/".contains(c) {
        out.push('\\');
    }
    out.push(c);
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        push_escaped(&mut out, c);
    }
    out
}

fn wildcard_to_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '%' => out.push_str(".*"),
            '_' => out.push('.'),
            c => push_escaped(&mut out, c),
        }
    }
    out
}

/// Case-insensitive `%`/`_` wildcard match (iterative, no backtracking blow-up).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || (p[pi] != '%' && p[pi] == t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::param::ParamType;

    fn path(s: &str) -> ParameterPath {
        ParameterPath::try_from(s).unwrap()
    }

    fn tree(pairs: &[(&str, &str)]) -> ParameterTree {
        let mut t = ParameterTree::new();
        for (p, v) in pairs {
            t.report(path(p), (*v).to_owned(), ParamType::String);
        }
        t
    }

    #[test]
    fn wildcards() {
        assert!(wildcard_match("abc%", "ABCdef"));
        assert!(wildcard_match("a_c", "abc"));
        assert!(!wildcard_match("a_c", "abbc"));
        assert!(wildcard_match("%", ""));
        assert!(wildcard_match("%b%", "abc"));
        assert!(!wildcard_match("", "a"));
    }

    #[test]
    fn null_semantics() {
        let t = tree(&[("Device.A.B", "x")]);
        let missing = path("Device.A.C");
        let ne = Condition::Text {
            path: missing.clone(),
            op: TextOp::Ne,
            value: "x".into(),
        };
        let eq = Condition::Text {
            path: missing.clone(),
            op: TextOp::Eq,
            value: "x".into(),
        };
        assert!(ne.matches(&t));
        assert!(!eq.matches(&t));
        assert!(Condition::Missing { path: missing }.matches(&t));
    }

    #[test]
    fn exact_eq_treats_underscore_literally() {
        let t = tree(&[("Device.WiFi.SSID", "my_wifi")]);
        let eq = |v: &str| Condition::Text {
            path: path("Device.WiFi.SSID"),
            op: TextOp::Eq,
            value: v.into(),
        };
        assert!(eq("MY_WIFI").matches(&t));
        let t2 = tree(&[("Device.WiFi.SSID", "myxwifi")]);
        assert!(!eq("my_wifi").matches(&t2));
    }

    #[test]
    fn numbers() {
        let t = tree(&[("Device.A.N", " 42 "), ("Device.A.S", "abc")]);
        let c = |p: &str, op, value| Condition::Number {
            path: path(p),
            op,
            value,
        };
        assert!(c("Device.A.N", NumOp::Gt, 41).matches(&t));
        assert!(c("Device.A.N", NumOp::Eq, 42).matches(&t));
        assert!(!c("Device.A.S", NumOp::Ne, 1).matches(&t));
        assert!(c("Device.A.Missing", NumOp::Ne, 1).matches(&t));
        assert!(!c("Device.A.Missing", NumOp::Lt, 1).matches(&t));
    }

    #[test]
    fn jsonpath_rendering() {
        let f = GroupFilter(vec![
            Condition::Text {
                path: path("Device.DeviceInfo.ModelName"),
                op: TextOp::Like,
                value: "X1%\"".into(),
            },
            Condition::Number {
                path: path("Device.A.N"),
                op: NumOp::Ge,
                value: 3,
            },
        ]);
        let jp = f.to_jsonpath();
        assert_eq!(
            jp,
            r#"($."Device.DeviceInfo.ModelName".v like_regex "^X1.*\"$" flag "is") && ($."Device.A.N".v like_regex "^\\s*[-+]?[0-9]+(\\.[0-9]+)?\\s*$" && $."Device.A.N".v.double() >= 3)"#
        );
        assert_eq!(GroupFilter::all().to_jsonpath(), "true");
    }

    #[test]
    fn and_combines_parents_first() {
        let a = GroupFilter(vec![Condition::Exists {
            path: path("Device.A.B"),
        }]);
        let b = GroupFilter(vec![Condition::Missing {
            path: path("Device.A.C"),
        }]);
        assert_eq!(b.and(&a).conditions().len(), 2);
        assert!(b.and(&a).matches(&tree(&[("Device.A.B", "1")])));
    }
}
