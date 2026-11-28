//! Lexer and recursive-descent parser.

use crate::RuleError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i128),
    LParen,
    RParen,
    Comma,
    Assign,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,
    Coalesce,
    Eof,
}

fn lex(src: &str) -> Result<Vec<(Tok, Span)>, RuleError> {
    let mut out = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let (mut i, mut line, mut col) = (0usize, 1u32, 1u32);
    while i < chars.len() {
        let c = chars[i];
        let span = Span { line, col };
        let adv = |i: &mut usize, col: &mut u32, n: usize| {
            *i += n;
            *col += u32::try_from(n).unwrap_or(1);
        };
        match c {
            '\n' => {
                i += 1;
                line += 1;
                col = 1;
            }
            c if c.is_whitespace() => adv(&mut i, &mut col, 1),
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '"' => {
                let mut s = String::new();
                adv(&mut i, &mut col, 1);
                loop {
                    match chars.get(i) {
                        None | Some('\n') => {
                            return Err(RuleError::at(span, "unterminated string"));
                        }
                        Some('"') => {
                            adv(&mut i, &mut col, 1);
                            break;
                        }
                        Some('\\') => {
                            let e = chars.get(i + 1).copied();
                            s.push(match e {
                                Some('n') => '\n',
                                Some('t') => '\t',
                                Some('"') => '"',
                                Some('\\') => '\\',
                                _ => return Err(RuleError::at(span, "invalid escape")),
                            });
                            adv(&mut i, &mut col, 2);
                        }
                        Some(&c) => {
                            s.push(c);
                            adv(&mut i, &mut col, 1);
                        }
                    }
                }
                out.push((Tok::Str(s), span));
            }
            c if c.is_ascii_digit()
                || (c == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit)) =>
            {
                let start = i;
                adv(&mut i, &mut col, 1);
                while chars.get(i).is_some_and(char::is_ascii_digit) {
                    adv(&mut i, &mut col, 1);
                }
                let text: String = chars[start..i].iter().collect();
                let n = text
                    .parse::<i128>()
                    .map_err(|_| RuleError::at(span, "integer out of range"))?;
                out.push((Tok::Int(n), span));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while chars
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    adv(&mut i, &mut col, 1);
                }
                let w: String = chars[start..i].iter().collect();
                out.push((
                    match w.as_str() {
                        "and" => Tok::And,
                        "or" => Tok::Or,
                        "not" => Tok::Not,
                        _ => Tok::Ident(w),
                    },
                    span,
                ));
            }
            _ => {
                let two: String = chars[i..chars.len().min(i + 2)].iter().collect();
                let (tok, n) = match (two.as_str(), c) {
                    ("==", _) => (Tok::Eq, 2),
                    ("!=", _) => (Tok::Ne, 2),
                    ("<=", _) => (Tok::Le, 2),
                    (">=", _) => (Tok::Ge, 2),
                    ("&&", _) => (Tok::And, 2),
                    ("||", _) => (Tok::Or, 2),
                    ("??", _) => (Tok::Coalesce, 2),
                    (_, '<') => (Tok::Lt, 1),
                    (_, '>') => (Tok::Gt, 1),
                    (_, '!') => (Tok::Not, 1),
                    (_, '=') => (Tok::Assign, 1),
                    (_, '(') => (Tok::LParen, 1),
                    (_, ')') => (Tok::RParen, 1),
                    (_, ',') => (Tok::Comma, 1),
                    _ => return Err(RuleError::at(span, format!("unexpected character {c:?}"))),
                };
                out.push((tok, span));
                adv(&mut i, &mut col, n);
            }
        }
    }
    out.push((Tok::Eof, Span { line, col }));
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Coalesce,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Str(String, Span),
    Int(i128, Span),
    Bool(bool, Span),
    Var(String, Span),
    Call(String, Vec<Expr>, Span),
    Not(Box<Expr>, Span),
    Bin(BinOp, Box<Expr>, Box<Expr>, Span),
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Self::Str(_, s)
            | Self::Int(_, s)
            | Self::Bool(_, s)
            | Self::Var(_, s)
            | Self::Call(_, _, s)
            | Self::Not(_, s)
            | Self::Bin(_, _, _, s) => *s,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    pub priority: i64,
    pub when: Option<Expr>,
    pub sets: Vec<(String, Span, Expr)>,
    pub span: Span,
}

struct Parser {
    toks: Vec<(Tok, Span)>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)].0
    }
    fn span(&self) -> Span {
        self.toks[self.pos.min(self.toks.len() - 1)].1
    }
    fn next(&mut self) -> (Tok, Span) {
        let t = self.toks[self.pos.min(self.toks.len() - 1)].clone();
        self.pos += 1;
        t
    }
    fn keyword(&self, k: &str) -> bool {
        matches!(self.peek(), Tok::Ident(w) if w == k)
    }
    fn expect_keyword(&mut self, k: &str) -> Result<Span, RuleError> {
        let (t, s) = self.next();
        match t {
            Tok::Ident(w) if w == k => Ok(s),
            other => Err(RuleError::at(s, format!("expected `{k}`, found {other:?}"))),
        }
    }
    fn string(&mut self, what: &str) -> Result<(String, Span), RuleError> {
        match self.next() {
            (Tok::Str(s), sp) => Ok((s, sp)),
            (other, sp) => Err(RuleError::at(
                sp,
                format!("expected {what} (a string), found {other:?}"),
            )),
        }
    }

    fn rule(&mut self) -> Result<Rule, RuleError> {
        let span = self.expect_keyword("rule")?;
        let (name, _) = self.string("rule name")?;
        let mut priority = 0;
        if self.keyword("priority") {
            self.next();
            match self.next() {
                (Tok::Int(n), sp) => {
                    priority =
                        i64::try_from(n).map_err(|_| RuleError::at(sp, "priority out of range"))?;
                }
                (_, sp) => return Err(RuleError::at(sp, "expected an integer priority")),
            }
        }
        let mut when = None;
        if self.keyword("when") {
            self.next();
            when = Some(self.expr()?);
        }
        let mut sets = Vec::new();
        while self.keyword("set") {
            self.next();
            let (path, sp) = self.string("parameter path")?;
            match self.next() {
                (Tok::Assign, _) => {}
                (_, s) => return Err(RuleError::at(s, "expected `=`")),
            }
            sets.push((path, sp, self.expr()?));
        }
        if sets.is_empty() {
            return Err(RuleError::at(
                self.span(),
                "a rule needs at least one `set`",
            ));
        }
        Ok(Rule {
            name,
            priority,
            when,
            sets,
            span,
        })
    }

    fn expr(&mut self) -> Result<Expr, RuleError> {
        self.or()
    }
    fn or(&mut self) -> Result<Expr, RuleError> {
        let mut l = self.and()?;
        while *self.peek() == Tok::Or {
            let (_, s) = self.next();
            l = Expr::Bin(BinOp::Or, Box::new(l), Box::new(self.and()?), s);
        }
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, RuleError> {
        let mut l = self.not()?;
        while *self.peek() == Tok::And {
            let (_, s) = self.next();
            l = Expr::Bin(BinOp::And, Box::new(l), Box::new(self.not()?), s);
        }
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, RuleError> {
        if *self.peek() == Tok::Not {
            let (_, s) = self.next();
            return Ok(Expr::Not(Box::new(self.not()?), s));
        }
        self.cmp()
    }
    fn cmp(&mut self) -> Result<Expr, RuleError> {
        let l = self.coalesce()?;
        let op = match self.peek() {
            Tok::Eq => BinOp::Eq,
            Tok::Ne => BinOp::Ne,
            Tok::Lt => BinOp::Lt,
            Tok::Le => BinOp::Le,
            Tok::Gt => BinOp::Gt,
            Tok::Ge => BinOp::Ge,
            _ => return Ok(l),
        };
        let (_, s) = self.next();
        Ok(Expr::Bin(op, Box::new(l), Box::new(self.coalesce()?), s))
    }
    fn coalesce(&mut self) -> Result<Expr, RuleError> {
        let mut l = self.primary()?;
        while *self.peek() == Tok::Coalesce {
            let (_, s) = self.next();
            l = Expr::Bin(BinOp::Coalesce, Box::new(l), Box::new(self.primary()?), s);
        }
        Ok(l)
    }
    fn primary(&mut self) -> Result<Expr, RuleError> {
        let (t, s) = self.next();
        match t {
            Tok::Str(v) => Ok(Expr::Str(v, s)),
            Tok::Int(n) => Ok(Expr::Int(n, s)),
            Tok::LParen => {
                let e = self.expr()?;
                match self.next() {
                    (Tok::RParen, _) => Ok(e),
                    (_, s) => Err(RuleError::at(s, "expected `)`")),
                }
            }
            Tok::Ident(w) if w == "true" => Ok(Expr::Bool(true, s)),
            Tok::Ident(w) if w == "false" => Ok(Expr::Bool(false, s)),
            Tok::Ident(w) => {
                if *self.peek() != Tok::LParen {
                    return Ok(Expr::Var(w, s));
                }
                self.next();
                let mut args = Vec::new();
                if *self.peek() != Tok::RParen {
                    loop {
                        args.push(self.expr()?);
                        if *self.peek() == Tok::Comma {
                            self.next();
                        } else {
                            break;
                        }
                    }
                }
                match self.next() {
                    (Tok::RParen, _) => Ok(Expr::Call(w, args, s)),
                    (_, s) => Err(RuleError::at(s, "expected `)` or `,`")),
                }
            }
            other => Err(RuleError::at(s, format!("unexpected {other:?}"))),
        }
    }
}

pub fn parse(src: &str) -> Result<Vec<Rule>, RuleError> {
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
    };
    let mut rules = Vec::new();
    while *p.peek() != Tok::Eof {
        rules.push(p.rule()?);
    }
    Ok(rules)
}
