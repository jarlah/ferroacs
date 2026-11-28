//! A small, bounded element tree built from quick-xml events.
//!
//! Only element local names are used for structure. The namespace URI of each element is kept
//! so the envelope and the CWMP version can be identified whatever prefixes the CPE chose
//! (FreeACS string-matched `xmlns:cwmp=` and misdetected other prefixes). Custom entities are
//! never expanded (no XXE); unknown entity references are an error.

use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;

/// Limits against hostile or broken input.
const MAX_DEPTH: usize = 64;
const MAX_ELEMENTS: usize = 500_000;

#[derive(Debug, thiserror::Error)]
pub enum XmlError {
    #[error("malformed XML: {0}")]
    Malformed(String),
    #[error("document too deep or too large")]
    TooLarge,
    #[error("unknown entity reference &{0};")]
    UnknownEntity(String),
    #[error("empty document")]
    Empty,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Elem {
    pub name: String,
    pub ns: Option<String>,
    pub attrs: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<Elem>,
}

impl Elem {
    /// First child with this local name.
    pub fn child(&self, name: &str) -> Option<&Elem> {
        self.children.iter().find(|c| c.name == name)
    }

    /// All children with this local name.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Elem> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Trimmed text of a child, empty if absent.
    pub fn child_text(&self, name: &str) -> &str {
        self.child(name).map_or("", |c| c.text.trim())
    }

    /// Raw (untrimmed) text of a child, `None` if absent.
    pub fn child_raw(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }

    /// Attribute by local name (prefix ignored).
    pub fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.rsplit(':').next() == Some(local))
            .map(|(_, v)| v.as_str())
    }
}

fn local(qname: &str) -> &str {
    qname.rsplit(':').next().unwrap_or(qname)
}

fn predefined(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => None,
    }
}

/// Removes characters that are not allowed in XML 1.0 (the `xml_char_filter` quirk).
pub fn filter_invalid_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            matches!(c, '\t' | '\n' | '\r')
                || ('\u{20}'..='\u{D7FF}').contains(&c)
                || ('\u{E000}'..='\u{FFFD}').contains(&c)
                || ('\u{10000}'..='\u{10FFFF}').contains(&c)
        })
        .collect()
}

pub fn parse(xml: &str) -> Result<Elem, XmlError> {
    let mut reader = NsReader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<Elem> = Vec::new();
    let mut root: Option<Elem> = None;
    let mut count = 0usize;
    loop {
        let (ns, event) = reader
            .read_resolved_event()
            .map_err(|e| XmlError::Malformed(e.to_string()))?;
        match event {
            Event::Start(e) => {
                count += 1;
                if count > MAX_ELEMENTS || stack.len() >= MAX_DEPTH {
                    return Err(XmlError::TooLarge);
                }
                let ns = match ns {
                    ResolveResult::Bound(n) => Some(n.0.to_owned()),
                    ResolveResult::Unbound | ResolveResult::Unknown(_) => None,
                };
                let mut attrs = Vec::new();
                for a in e.attributes().with_checks(false) {
                    let a = a.map_err(|e| XmlError::Malformed(e.to_string()))?;
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::default())
                        .map_err(|e| XmlError::Malformed(e.to_string()))?;
                    attrs.push((a.key.as_ref().to_owned(), v.into_owned()));
                }
                stack.push(Elem {
                    name: local(e.name().as_ref()).to_owned(),
                    ns,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Event::End(_) => {
                let Some(done) = stack.pop() else {
                    return Err(XmlError::Malformed("unbalanced end tag".into()));
                };
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => root = Some(done),
                }
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&t.into_inner());
                }
            }
            Event::CData(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&t.into_inner());
                }
            }
            Event::GeneralRef(r) => {
                let ch = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| XmlError::Malformed(e.to_string()))?
                } else {
                    predefined(&r.into_inner())
                };
                let Some(ch) = ch else {
                    return Err(XmlError::UnknownEntity(String::new()));
                };
                if let Some(top) = stack.last_mut() {
                    top.text.push(ch);
                }
            }
            Event::Eof => break,
            Event::Empty(_)
            | Event::Comment(_)
            | Event::Decl(_)
            | Event::PI(_)
            | Event::DocType(_) => {}
        }
    }
    if !stack.is_empty() {
        return Err(XmlError::Malformed("unexpected end of document".into()));
    }
    root.ok_or(XmlError::Empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_namespaces_entities_and_cdata() {
        let doc = parse(
            r#"<a:E xmlns:a="urn:x"><b k="v&amp;w">1 &lt; 2 &#65;<![CDATA[<raw>]]></b><c/></a:E>"#,
        )
        .unwrap();
        assert_eq!(doc.name, "E");
        assert_eq!(doc.ns.as_deref(), Some("urn:x"));
        let b = doc.child("b").unwrap();
        assert_eq!(b.text, "1 < 2 A<raw>");
        assert_eq!(b.attr("k"), Some("v&w"));
        assert!(doc.child("c").is_some());
    }

    #[test]
    fn rejects_unknown_entities_and_garbage() {
        assert!(parse("<a>&xxe;</a>").is_err());
        assert!(parse("<a><b></a>").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn depth_limit() {
        let deep = "<a>".repeat(100) + &"</a>".repeat(100);
        assert!(matches!(parse(&deep), Err(XmlError::TooLarge)));
    }

    #[test]
    fn char_filter() {
        assert_eq!(filter_invalid_chars("a\u{1}b\u{FFFF}c"), "abc");
    }
}
