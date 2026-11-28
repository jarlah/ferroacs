//! Syslog event match expressions.
//!
//! Syntax (FreeACS compatible, but literal — SD-11):
//! - `word` matches messages containing `word`
//! - `*` matches 0 or more characters, `_` exactly one
//! - `^` at the start anchors at the start of the message, `$` at the end anchors at the end
//! - a leading `!` negates the match (`!^foo` is allowed)
//!
//! Everything else is literal. Matching is case-sensitive, like FreeACS.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ids::InvalidValue;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SyslogExpr {
    raw: String,
    negated: bool,
    /// Glob with implicit leading/trailing `*` already applied.
    glob: Vec<GlobTok>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum GlobTok {
    Lit(char),
    One,
    Any,
}

impl FromStr for SyslogExpr {
    type Err = InvalidValue;
    fn from_str(raw: &str) -> Result<Self, InvalidValue> {
        if raw.is_empty() || raw.len() > 1024 {
            return Err(InvalidValue::new("syslog expression", "bad length", raw));
        }
        let (negated, rest) = raw.strip_prefix('!').map_or((false, raw), |r| (true, r));
        let (anchored_start, rest) = rest.strip_prefix('^').map_or((false, rest), |r| (true, r));
        let (anchored_end, body) = rest.strip_suffix('$').map_or((false, rest), |r| (true, r));
        if body.is_empty() && !anchored_start && !anchored_end {
            return Err(InvalidValue::new("syslog expression", "empty pattern", raw));
        }
        let mut glob = Vec::with_capacity(body.len() + 2);
        if !anchored_start {
            glob.push(GlobTok::Any);
        }
        for c in body.chars() {
            glob.push(match c {
                '*' => GlobTok::Any,
                '_' => GlobTok::One,
                c => GlobTok::Lit(c),
            });
        }
        if !anchored_end {
            glob.push(GlobTok::Any);
        }
        glob.dedup_by(|a, b| *a == GlobTok::Any && *b == GlobTok::Any);
        Ok(Self {
            raw: raw.to_owned(),
            negated,
            glob,
        })
    }
}

impl SyslogExpr {
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn matches(&self, message: &str) -> bool {
        glob_match(&self.glob, message) != self.negated
    }

    /// Whether the expression is negated (`!…`).
    pub fn negated(&self) -> bool {
        self.negated
    }

    /// The positive part as an anchored PostgreSQL (ARE) regex, for `message ~ $1` queries.
    /// Apply [`Self::negated`] in SQL.
    pub fn to_sql_regex(&self) -> String {
        let mut out = String::from("^");
        for t in &self.glob {
            match t {
                GlobTok::Any => out.push_str(".*"),
                GlobTok::One => out.push('.'),
                GlobTok::Lit(c) => {
                    if "\\^$.|?*+()[]{}".contains(*c) {
                        out.push('\\');
                    }
                    out.push(*c);
                }
            }
        }
        out.push('$');
        out
    }
}

/// Linear-time glob match (greedy with single backtrack point).
fn glob_match(p: &[GlobTok], text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some(GlobTok::One) => {
                pi += 1;
                ti += 1;
            }
            Some(GlobTok::Lit(c)) if *c == t[ti] => {
                pi += 1;
                ti += 1;
            }
            Some(GlobTok::Any) => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(GlobTok::Lit(_)) | None => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|t| *t == GlobTok::Any)
}

impl TryFrom<String> for SyslogExpr {
    type Error = InvalidValue;
    fn try_from(s: String) -> Result<Self, InvalidValue> {
        s.parse()
    }
}

impl From<SyslogExpr> for String {
    fn from(e: SyslogExpr) -> String {
        e.raw
    }
}

impl fmt::Display for SyslogExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn m(e: &str, s: &str) -> bool {
        e.parse::<SyslogExpr>().unwrap().matches(s)
    }

    #[test]
    fn semantics() {
        assert!(m("link down", "eth0: link down now"));
        assert!(!m("link down", "eth0: link up"));
        assert!(m("^eth0", "eth0: x"));
        assert!(!m("^eth0", "x eth0"));
        assert!(m("down$", "link down"));
        assert!(!m("down$", "down link"));
        assert!(m("a*c", "xxabbbcxx"));
        assert!(m("^a_c$", "abc"));
        assert!(!m("^a_c$", "abbc"));
        assert!(m("!error", "all fine"));
        assert!(!m("!^error", "error: x"));
        // Regex metacharacters are literal (SD-11).
        assert!(m("1.2.3", "fw 1.2.3"));
        assert!(!m("1.2.3", "fw 1x2x3"));
        assert!(m("(boot)", "x (boot) y"));
        assert!(m("^$", ""));
        assert!(!m("^$", "x"));
        assert!("".parse::<SyslogExpr>().is_err());
    }

    proptest! {
        #[test]
        fn literal_substring_always_matches(prefix in "[a-z ]{0,10}", word in "[a-z]{1,8}", suffix in "[a-z ]{0,10}") {
            let msg = format!("{prefix}{word}{suffix}");
            prop_assert!(m(&word, &msg));
            let negated = format!("!{word}");
            let hit = m(&negated, &msg);
            prop_assert!(!hit);
        }

        #[test]
        fn never_panics(e in ".{1,40}", s in ".{0,80}") {
            if let Ok(x) = e.parse::<SyslogExpr>() { let _ = x.matches(&s); }
        }
    }
}
