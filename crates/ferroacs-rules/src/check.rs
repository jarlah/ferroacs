//! Type checking: AST → typed IR. Everything that could fail at run time is rejected here.

use std::fmt;

use ferroacs_model::param::{ParamType, ParameterPath};
use ferroacs_model::schema::{ParamConstraint, Schema};
use regex::Regex;

use crate::RuleError;
use crate::parse::{BinOp, Expr, Rule, Span};

/// Numeric range of a numeric type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Num {
    pub signed: bool,
    pub bits: u8,
}

impl Num {
    pub fn min(self) -> i128 {
        if self.signed {
            -(1i128 << (self.bits - 1))
        } else {
            0
        }
    }
    pub fn max(self) -> i128 {
        if self.signed {
            (1i128 << (self.bits - 1)) - 1
        } else {
            (1i128 << self.bits) - 1
        }
    }
    fn contains(self, other: Self) -> bool {
        self.min() <= other.min() && other.max() <= self.max()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Base {
    Str,
    Bool,
    Version,
    Num(Num),
    /// An integer literal; its value is checked against whatever it meets.
    IntLit,
}

impl fmt::Display for Base {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Str => f.write_str("string"),
            Self::Bool => f.write_str("bool"),
            Self::Version => f.write_str("version"),
            Self::Num(n) => write!(f, "{}int{}", if n.signed { "" } else { "u" }, n.bits),
            Self::IntLit => f.write_str("integer"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ty {
    pub base: Base,
    pub opt: bool,
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.base, if self.opt { "?" } else { "" })
    }
}

const fn ty(base: Base) -> Ty {
    Ty { base, opt: false }
}

/// Device facts a rule may read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Var {
    DeviceId,
    Serial,
    Oui,
    ProductClass,
    SoftwareVersion,
    HardwareVersion,
    Ip,
    UnitType,
    Profile,
}

impl Var {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "device_id" => Self::DeviceId,
            "serial" => Self::Serial,
            "oui" => Self::Oui,
            "product_class" => Self::ProductClass,
            "software_version" => Self::SoftwareVersion,
            "hardware_version" => Self::HardwareVersion,
            "ip" => Self::Ip,
            "unit_type" => Self::UnitType,
            "profile" => Self::Profile,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrFn {
    Lower,
    Upper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrPred {
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Typed IR.
#[derive(Debug, Clone)]
pub(crate) enum T {
    Str(String),
    Int(i128),
    Bool(bool),
    Var(Var),
    Param(ParameterPath, Base),
    Not(Box<T>),
    And(Box<T>, Box<T>),
    Or(Box<T>, Box<T>),
    Cmp(Cmp, Box<T>, Box<T>),
    Coalesce(Box<T>, Box<T>),
    Exists(Box<T>),
    Concat(Vec<T>),
    StrFn(StrFn, Box<T>),
    StrPred(StrPred, Box<T>, Box<T>),
    Matches(Box<T>, Regex),
    ToStr(Box<T>),
    Len(Box<T>),
    Version(Box<T>),
}

/// A parameter assignment with its declared type.
#[derive(Debug, Clone)]
pub(crate) struct Set {
    pub path: ParameterPath,
    pub ty: ParamType,
    pub value: T,
}

#[derive(Debug, Clone)]
pub(crate) struct CRule {
    pub name: String,
    pub priority: i64,
    pub when: Option<T>,
    pub sets: Vec<Set>,
}

/// A compiled, type-checked rule set.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub(crate) rules: Vec<CRule>,
}

impl RuleSet {
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
    /// Whether any rule reads device parameters (then the parameter tree must be loaded to
    /// compute the desired configuration).
    pub fn reads_params(&self) -> bool {
        fn uses(t: &T) -> bool {
            match t {
                T::Param(..) => true,
                T::Str(_) | T::Int(_) | T::Bool(_) | T::Var(_) => false,
                T::Not(x)
                | T::Exists(x)
                | T::StrFn(_, x)
                | T::Matches(x, _)
                | T::ToStr(x)
                | T::Len(x)
                | T::Version(x) => uses(x),
                T::And(a, b)
                | T::Or(a, b)
                | T::Cmp(_, a, b)
                | T::Coalesce(a, b)
                | T::StrPred(_, a, b) => uses(a) || uses(b),
                T::Concat(v) => v.iter().any(uses),
            }
        }
        self.rules
            .iter()
            .any(|r| r.when.as_ref().is_some_and(uses) || r.sets.iter().any(|s| uses(&s.value)))
    }

    /// Names of the rules, in evaluation order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(|r| r.name.as_str())
    }
}

/// Inputs available while evaluating.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub params: &'a ferroacs_model::param::ParameterTree,
    pub device_id: &'a str,
    pub serial: &'a str,
    pub oui: &'a str,
    pub product_class: &'a str,
    pub software_version: &'a str,
    pub hardware_version: &'a str,
    pub ip: &'a str,
    pub unit_type: &'a str,
    pub profile: &'a str,
}

fn base_of(t: ParamType) -> Option<Base> {
    Some(match t {
        ParamType::String => Base::Str,
        ParamType::Boolean => Base::Bool,
        ParamType::Int => Base::Num(Num {
            signed: true,
            bits: 32,
        }),
        ParamType::Long => Base::Num(Num {
            signed: true,
            bits: 64,
        }),
        ParamType::UnsignedInt => Base::Num(Num {
            signed: false,
            bits: 32,
        }),
        ParamType::UnsignedLong => Base::Num(Num {
            signed: false,
            bits: 64,
        }),
        ParamType::DateTime | ParamType::Base64 | ParamType::HexBinary | ParamType::Decimal => {
            return None;
        }
    })
}

struct Checker<'s> {
    schema: &'s Schema,
}

fn err<X>(span: Span, msg: impl Into<String>) -> Result<X, RuleError> {
    Err(RuleError::at(span, msg))
}

/// Unifies two bases for comparison: integer literals adopt the numeric type they meet.
fn unify(a: Base, b: Base) -> Option<Base> {
    match (a, b) {
        (x, y) if x == y => Some(x),
        (Base::IntLit, Base::Num(n)) | (Base::Num(n), Base::IntLit) => Some(Base::Num(n)),
        (Base::Num(a), Base::Num(b)) => Some(Base::Num(if a.contains(b) { a } else { b })),
        _ => None,
    }
}

impl Checker<'_> {
    fn expr(&self, e: &Expr) -> Result<(T, Ty), RuleError> {
        Ok(match e {
            Expr::Str(s, _) => (T::Str(s.clone()), ty(Base::Str)),
            Expr::Int(n, _) => (T::Int(*n), ty(Base::IntLit)),
            Expr::Bool(b, _) => (T::Bool(*b), ty(Base::Bool)),
            Expr::Var(name, sp) => match Var::parse(name) {
                Some(v) => (T::Var(v), ty(Base::Str)),
                None => return err(*sp, format!("unknown variable `{name}`")),
            },
            Expr::Not(x, sp) => {
                let (t, xt) = self.expr(x)?;
                if xt != ty(Base::Bool) {
                    return err(*sp, format!("`not` needs bool, found {xt}"));
                }
                (T::Not(Box::new(t)), ty(Base::Bool))
            }
            Expr::Bin(op, l, r, sp) => self.bin(*op, l, r, *sp)?,
            Expr::Call(name, args, sp) => self.call(name, args, *sp)?,
        })
    }

    fn bin(&self, op: BinOp, l: &Expr, r: &Expr, sp: Span) -> Result<(T, Ty), RuleError> {
        let (lt, lty) = self.expr(l)?;
        let (rt, rty) = self.expr(r)?;
        match op {
            BinOp::And | BinOp::Or => {
                if lty != ty(Base::Bool) || rty != ty(Base::Bool) {
                    return err(
                        sp,
                        format!("`and`/`or` need bool operands, found {lty} and {rty}"),
                    );
                }
                let t = if op == BinOp::And {
                    T::And(Box::new(lt), Box::new(rt))
                } else {
                    T::Or(Box::new(lt), Box::new(rt))
                };
                Ok((t, ty(Base::Bool)))
            }
            BinOp::Coalesce => {
                if !lty.opt {
                    return err(
                        sp,
                        format!("`??` needs an optional on the left, found {lty}"),
                    );
                }
                if rty.opt {
                    return err(sp, "the default of `??` must not be optional");
                }
                let Some(b) = unify(lty.base, rty.base) else {
                    return err(sp, format!("`??` operands differ: {lty} and {rty}"));
                };
                if let (Base::Num(n), T::Int(v)) = (b, &rt)
                    && !(n.min()..=n.max()).contains(v)
                {
                    return err(r.span(), format!("{v} is out of range for {b}"));
                }
                Ok((T::Coalesce(Box::new(lt), Box::new(rt)), ty(b)))
            }
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                if lty.opt || rty.opt {
                    return err(sp, "unwrap optionals with `??` before comparing");
                }
                let Some(b) = unify(lty.base, rty.base) else {
                    return err(sp, format!("cannot compare {lty} with {rty}"));
                };
                let ordered = !matches!(op, BinOp::Eq | BinOp::Ne);
                if ordered && !matches!(b, Base::Num(_) | Base::IntLit | Base::Version) {
                    return err(
                        sp,
                        format!("`<`/`>` need numbers or versions (use version(..)), found {b}"),
                    );
                }
                let c = match op {
                    BinOp::Eq => Cmp::Eq,
                    BinOp::Ne => Cmp::Ne,
                    BinOp::Lt => Cmp::Lt,
                    BinOp::Le => Cmp::Le,
                    BinOp::Gt => Cmp::Gt,
                    BinOp::Ge | BinOp::And | BinOp::Or | BinOp::Coalesce => Cmp::Ge,
                };
                Ok((T::Cmp(c, Box::new(lt), Box::new(rt)), ty(Base::Bool)))
            }
        }
    }

    fn arity(name: &str, args: &[Expr], n: usize, sp: Span) -> Result<(), RuleError> {
        if args.len() == n {
            Ok(())
        } else {
            err(
                sp,
                format!("`{name}` takes {n} argument(s), got {}", args.len()),
            )
        }
    }

    fn want(&self, e: &Expr, want: Base) -> Result<T, RuleError> {
        let (t, got) = self.expr(e)?;
        if got != ty(want) {
            return err(e.span(), format!("expected {want}, found {got}"));
        }
        Ok(t)
    }

    fn call(&self, name: &str, args: &[Expr], sp: Span) -> Result<(T, Ty), RuleError> {
        Ok(match name {
            "param" => {
                Self::arity(name, args, 1, sp)?;
                let Expr::Str(path, psp) = &args[0] else {
                    return err(sp, "`param` takes a string literal path");
                };
                let p = ParameterPath::try_from(path.as_str())
                    .map_err(|e| RuleError::at(*psp, e.to_string()))?;
                let Some(def) = self.schema.get(&p) else {
                    return err(*psp, format!("unknown parameter {p}"));
                };
                let Some(b) = base_of(def.ty) else {
                    return err(
                        *psp,
                        format!(
                            "parameters of type {} cannot be read by rules",
                            def.ty.xsd_name()
                        ),
                    );
                };
                (T::Param(p, b), Ty { base: b, opt: true })
            }
            "exists" => {
                Self::arity(name, args, 1, sp)?;
                let (t, xt) = self.expr(&args[0])?;
                if !xt.opt {
                    return err(sp, "`exists` takes an optional (e.g. param(..))");
                }
                (T::Exists(Box::new(t)), ty(Base::Bool))
            }
            "concat" => {
                if args.is_empty() {
                    return err(sp, "`concat` needs arguments");
                }
                let parts = args
                    .iter()
                    .map(|a| self.want(a, Base::Str))
                    .collect::<Result<_, _>>()?;
                (T::Concat(parts), ty(Base::Str))
            }
            "lower" | "upper" => {
                Self::arity(name, args, 1, sp)?;
                let f = if name == "lower" {
                    StrFn::Lower
                } else {
                    StrFn::Upper
                };
                (
                    T::StrFn(f, Box::new(self.want(&args[0], Base::Str)?)),
                    ty(Base::Str),
                )
            }
            "contains" | "starts_with" | "ends_with" => {
                Self::arity(name, args, 2, sp)?;
                let f = match name {
                    "contains" => StrPred::Contains,
                    "starts_with" => StrPred::StartsWith,
                    _ => StrPred::EndsWith,
                };
                (
                    T::StrPred(
                        f,
                        Box::new(self.want(&args[0], Base::Str)?),
                        Box::new(self.want(&args[1], Base::Str)?),
                    ),
                    ty(Base::Bool),
                )
            }
            "matches" => {
                Self::arity(name, args, 2, sp)?;
                let Expr::Str(re, rsp) = &args[1] else {
                    return err(sp, "`matches` takes a string literal regex");
                };
                let re = Regex::new(&format!("^(?:{re})$"))
                    .map_err(|e| RuleError::at(*rsp, format!("invalid regex: {e}")))?;
                (
                    T::Matches(Box::new(self.want(&args[0], Base::Str)?), re),
                    ty(Base::Bool),
                )
            }
            "str" => {
                Self::arity(name, args, 1, sp)?;
                let (t, xt) = self.expr(&args[0])?;
                if xt.opt || !matches!(xt.base, Base::Num(_) | Base::IntLit | Base::Bool) {
                    return err(sp, format!("`str` takes a number or bool, found {xt}"));
                }
                (T::ToStr(Box::new(t)), ty(Base::Str))
            }
            "len" => {
                Self::arity(name, args, 1, sp)?;
                (
                    T::Len(Box::new(self.want(&args[0], Base::Str)?)),
                    ty(Base::Num(Num {
                        signed: false,
                        bits: 32,
                    })),
                )
            }
            "version" => {
                Self::arity(name, args, 1, sp)?;
                (
                    T::Version(Box::new(self.want(&args[0], Base::Str)?)),
                    ty(Base::Version),
                )
            }
            other => return err(sp, format!("unknown function `{other}`")),
        })
    }

    fn set(&self, path: &str, psp: Span, e: &Expr) -> Result<Set, RuleError> {
        let p = ParameterPath::try_from(path).map_err(|x| RuleError::at(psp, x.to_string()))?;
        let Some(def) = self.schema.get(&p) else {
            return err(psp, format!("unknown parameter {p}"));
        };
        if !def.flags.is_writable() {
            return err(psp, format!("{p} is read-only"));
        }
        let Some(target) = base_of(def.ty) else {
            return err(
                psp,
                format!("rules cannot set {} parameters", def.ty.xsd_name()),
            );
        };
        let (t, got) = self.expr(e)?;
        if got.opt {
            return err(e.span(), format!("cannot set {p} to an optional; use `??`"));
        }
        let ok = match (target, got.base) {
            (Base::Num(n), Base::IntLit) => match &t {
                T::Int(v) => (n.min()..=n.max()).contains(v),
                _ => false,
            },
            (Base::Num(want), Base::Num(have)) => want.contains(have),
            (a, b) => a == b,
        };
        if !ok {
            return err(e.span(), format!("{p} is {target}, value is {got}"));
        }
        if let Some(c) = &def.constraint {
            // Constrained parameters only accept literals that satisfy the constraint, so the
            // value is known to be valid before any session.
            let lit = match &t {
                T::Str(s) => s.clone(),
                T::Int(v) => v.to_string(),
                T::Bool(b) => b.to_string(),
                _ => {
                    return err(
                        e.span(),
                        format!("{p} is constrained; only literal values are allowed"),
                    );
                }
            };
            let valid = match c {
                ParamConstraint::Enum(vals) => vals.contains(&lit),
                ParamConstraint::Regex(re) => {
                    Regex::new(&format!("^(?:{re})$")).is_ok_and(|r| r.is_match(&lit))
                }
            };
            if !valid {
                return err(e.span(), format!("{lit:?} violates the constraint of {p}"));
            }
        }
        Ok(Set {
            path: p,
            ty: def.ty,
            value: t,
        })
    }
}

pub(crate) fn check(ast: Vec<Rule>, schema: &Schema) -> Result<RuleSet, RuleError> {
    let c = Checker { schema };
    let mut rules = Vec::new();
    let mut names = std::collections::HashSet::new();
    for r in ast {
        if !names.insert(r.name.clone()) {
            return err(r.span, format!("duplicate rule name {:?}", r.name));
        }
        let when = match &r.when {
            Some(w) => {
                let (t, wt) = c.expr(w)?;
                if wt != ty(Base::Bool) {
                    return err(w.span(), format!("`when` needs bool, found {wt}"));
                }
                Some(t)
            }
            None => None,
        };
        let sets = r
            .sets
            .iter()
            .map(|(p, sp, e)| c.set(p, *sp, e))
            .collect::<Result<_, _>>()?;
        rules.push(CRule {
            name: r.name,
            priority: r.priority,
            when,
            sets,
        });
    }
    // Stable: lower priority first, so higher priorities overwrite.
    rules.sort_by_key(|r| r.priority);
    Ok(RuleSet { rules })
}
