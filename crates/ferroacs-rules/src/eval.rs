//! Total evaluation of checked rules.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use ferroacs_model::param::{ParameterPath, TypedValue, parse_bool};

use crate::check::{Base, Cmp, Context, RuleSet, StrFn, StrPred, T, Var};

#[derive(Debug, Clone, PartialEq)]
enum V {
    Str(String),
    Bool(bool),
    Num(i128),
    Version(Vec<Part>),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    N(u64),
    S(String),
}

fn version(s: &str) -> Vec<Part> {
    s.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse()
                .map_or_else(|_| Part::S(p.to_ascii_lowercase()), Part::N)
        })
        .collect()
}

fn cmp_versions(a: &[Part], b: &[Part]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let o = match (a.get(i), b.get(i)) {
            (Some(Part::N(x)), Some(Part::N(y))) => x.cmp(y),
            (Some(Part::S(x)), Some(Part::S(y))) => x.cmp(y),
            // A trailing number makes a version newer (2.0.1 > 2.0); a trailing tag marks a
            // pre-release (1.0-rc1 < 1.0); numbers sort after tags.
            (Some(Part::N(_)), Some(Part::S(_)) | None) | (None, Some(Part::S(_))) => {
                Ordering::Greater
            }
            (Some(Part::S(_)), Some(Part::N(_)) | None) | (None, Some(Part::N(_))) => {
                Ordering::Less
            }
            (None, None) => Ordering::Equal,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

fn s(v: V) -> String {
    match v {
        V::Str(s) => s,
        V::Bool(b) => b.to_string(),
        V::Num(n) => n.to_string(),
        V::Version(_) | V::None => String::new(),
    }
}

impl Context<'_> {
    fn var(&self, v: Var) -> &str {
        match v {
            Var::DeviceId => self.device_id,
            Var::Serial => self.serial,
            Var::Oui => self.oui,
            Var::ProductClass => self.product_class,
            Var::SoftwareVersion => self.software_version,
            Var::HardwareVersion => self.hardware_version,
            Var::Ip => self.ip,
            Var::UnitType => self.unit_type,
            Var::Profile => self.profile,
        }
    }
}

fn eval(t: &T, cx: &Context<'_>) -> V {
    match t {
        T::Str(x) => V::Str(x.clone()),
        T::Int(n) => V::Num(*n),
        T::Bool(b) => V::Bool(*b),
        T::Var(v) => V::Str(cx.var(*v).to_owned()),
        T::Param(p, base) => {
            let Some(raw) = cx.params.value(p) else {
                return V::None;
            };
            match base {
                Base::Str => V::Str(raw.to_owned()),
                Base::Bool => parse_bool(raw).map_or(V::None, V::Bool),
                Base::Num(n) => raw
                    .trim()
                    .parse::<i128>()
                    .ok()
                    .filter(|v| (n.min()..=n.max()).contains(v))
                    .map_or(V::None, V::Num),
                Base::Version | Base::IntLit => V::None,
            }
        }
        T::Not(x) => V::Bool(eval(x, cx) != V::Bool(true)),
        T::And(a, b) => V::Bool(eval(a, cx) == V::Bool(true) && eval(b, cx) == V::Bool(true)),
        T::Or(a, b) => V::Bool(eval(a, cx) == V::Bool(true) || eval(b, cx) == V::Bool(true)),
        T::Cmp(op, a, b) => {
            let (a, b) = (eval(a, cx), eval(b, cx));
            let ord = match (&a, &b) {
                (V::Num(x), V::Num(y)) => Some(x.cmp(y)),
                (V::Version(x), V::Version(y)) => Some(cmp_versions(x, y)),
                (V::Str(x), V::Str(y)) => Some(x.cmp(y)),
                (V::Bool(x), V::Bool(y)) => Some(x.cmp(y)),
                _ => None,
            };
            V::Bool(ord.is_some_and(|o| match op {
                Cmp::Eq => o == Ordering::Equal,
                Cmp::Ne => o != Ordering::Equal,
                Cmp::Lt => o == Ordering::Less,
                Cmp::Le => o != Ordering::Greater,
                Cmp::Gt => o == Ordering::Greater,
                Cmp::Ge => o != Ordering::Less,
            }))
        }
        T::Coalesce(a, b) => match eval(a, cx) {
            V::None => eval(b, cx),
            v => v,
        },
        T::Exists(x) => V::Bool(eval(x, cx) != V::None),
        T::Concat(parts) => V::Str(parts.iter().map(|p| s(eval(p, cx))).collect()),
        T::StrFn(f, x) => {
            let v = s(eval(x, cx));
            V::Str(match f {
                StrFn::Lower => v.to_lowercase(),
                StrFn::Upper => v.to_uppercase(),
            })
        }
        T::StrPred(f, a, b) => {
            let (a, b) = (s(eval(a, cx)), s(eval(b, cx)));
            V::Bool(match f {
                StrPred::Contains => a.contains(&b),
                StrPred::StartsWith => a.starts_with(&b),
                StrPred::EndsWith => a.ends_with(&b),
            })
        }
        T::Matches(x, re) => V::Bool(re.is_match(&s(eval(x, cx)))),
        T::ToStr(x) => V::Str(s(eval(x, cx))),
        T::Len(x) => V::Num(
            i128::try_from(s(eval(x, cx)).chars().count())
                .unwrap_or(0)
                .min(i128::from(u32::MAX)),
        ),
        T::Version(x) => V::Version(version(&s(eval(x, cx)))),
    }
}

impl RuleSet {
    /// Evaluates all rules; later (higher-priority) rules overwrite earlier ones.
    pub fn evaluate(&self, cx: &Context<'_>) -> BTreeMap<ParameterPath, TypedValue> {
        let mut out = BTreeMap::new();
        for r in &self.rules {
            if let Some(w) = &r.when
                && eval(w, cx) != V::Bool(true)
            {
                continue;
            }
            for set in &r.sets {
                let raw = s(eval(&set.value, cx));
                // Checked at load time; `new` cannot fail for a well-typed rule.
                if let Ok(v) = TypedValue::new(set.ty, raw) {
                    out.insert(set.path.clone(), v);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(
            cmp_versions(&version("10.0"), &version("9.9")),
            Ordering::Greater
        );
        assert_eq!(
            cmp_versions(&version("2.0"), &version("2.0.0")),
            Ordering::Less
        );
        assert_eq!(
            cmp_versions(&version("1.0"), &version("1.0-rc1")),
            Ordering::Greater
        );
        assert_eq!(
            cmp_versions(&version("V5.2.10P4"), &version("v5.2.10p4")),
            Ordering::Equal
        );
    }
}
