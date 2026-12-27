use std::{borrow::Cow, fmt::Write, sync::LazyLock};

use bytes::Bytes;
use pest::{
    Parser,
    iterators::{Pair, Pairs},
};
use pest_derive::Parser;
use rasn::prelude::*;
use rasn_ldap::{
    AssertionValue, AttributeValueAssertion, Filter, LdapString, MatchingRuleAssertion, SubstringChoice,
    SubstringFilter,
};
use regex::bytes::{Captures, Regex};

use crate::error::Error;

type RulePair<'a> = Pair<'a, Rule>;
type RulePairs<'a> = Pairs<'a, Rule>;

#[inline]
fn c2b(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("Unexpected value"),
    }
}

#[inline]
fn hex2b(data: &[u8]) -> u8 {
    (c2b(data[0]) << 4) | c2b(data[1])
}

fn unescape(s: &[u8]) -> Cow<'_, [u8]> {
    static HEX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\([\da-fA-F]{2})").unwrap());

    HEX_RE.replace_all(s, |caps: &Captures| [hex2b(&caps[1])])
}

/// Escape a value for use in a search filter (RFC 4515).
///
/// Untrusted input must be escaped, otherwise it can change the meaning of the filter.
/// Accepts both strings and binary values. All bytes which are special in filters or
/// outside of the ASCII range are encoded as `\\xx`.
///
/// The function is for assertion values only: do not use it for attribute names, distinguished names
/// or complete filters.
///
/// ```
/// use ldap_rs::escape_filter_value;
///
/// let user = "*)(uid=admin";
/// let filter = format!("(uid={})", escape_filter_value(user));
/// assert_eq!(filter, r"(uid=\2a\29\28uid=admin)");
/// ```
pub fn escape_filter_value<V: AsRef<[u8]>>(value: V) -> String {
    let value = value.as_ref();
    let mut escaped = String::with_capacity(value.len());
    for &byte in value {
        match byte {
            b'*' | b'(' | b')' | b'\\' | 0 | 0x80.. => {
                let _ = write!(escaped, "\\{byte:02x}");
            }
            _ => escaped.push(byte as char),
        }
    }
    escaped
}

#[derive(Parser)]
#[grammar = "filter.pest"]
pub struct FilterParser;

pub fn parse_filter<S: AsRef<str>>(filter: S) -> Result<Filter, Error> {
    let mut parsed = FilterParser::parse(Rule::rfc2254, filter.as_ref())?;
    Ok(parse_rule(parsed.next().expect("No top level rule")))
}

fn as_bytes(pair: &RulePair) -> Bytes {
    unescape(pair.as_str().as_bytes()).into_owned().into()
}

fn as_ldap_string(data: Bytes) -> LdapString {
    String::from_utf8_lossy(&data).as_ref().into()
}

fn as_inner(pair: RulePair) -> RulePair {
    pair.into_inner().next().expect("No inner rule")
}

fn parse_rule(pair: RulePair) -> Filter {
    match pair.as_rule() {
        Rule::and => Filter::And(parse_set(pair.into_inner())),
        Rule::or => Filter::Or(parse_set(pair.into_inner())),
        Rule::not => Filter::Not(Box::new(parse_rule(as_inner(pair)))),
        Rule::simple => parse_simple(pair.into_inner()),
        Rule::present => Filter::Present(as_ldap_string(as_bytes(&as_inner(pair)))),
        Rule::substring => substring_to_ldap(pair.into_inner()),
        Rule::extensible => parse_extensible(pair.into_inner()),
        _ => panic!("Unexpected rule"),
    }
}

fn parse_extensible(pairs: RulePairs) -> Filter {
    let mut assertion = MatchingRuleAssertion::new(None, None, AssertionValue::default(), false);
    for pair in pairs {
        match pair.as_rule() {
            Rule::ruleid => assertion.matching_rule = Some(as_ldap_string(as_bytes(&pair))),
            Rule::ident => assertion.r#type = Some(as_ldap_string(as_bytes(&pair))),
            Rule::string | Rule::empty => assertion.match_value = as_bytes(&pair).as_ref().into(),
            Rule::dnattr => assertion.dn_attributes = true,
            _ => panic!("Unexpected rule"),
        }
    }
    Filter::ExtensibleMatch(assertion)
}

fn substring_to_ldap(mut pairs: RulePairs) -> Filter {
    let attr = as_ldap_string(as_bytes(&pairs.next().unwrap()));
    let choices = pairs
        .map(|pair| match pair.as_rule() {
            Rule::initial => SubstringChoice::Initial(as_bytes(&pair).as_ref().into()),
            Rule::any => SubstringChoice::Any(as_bytes(&pair).as_ref().into()),
            Rule::final_ => SubstringChoice::Final(as_bytes(&pair).as_ref().into()),
            _ => panic!("Unexpected rule"),
        })
        .collect();
    Filter::Substrings(SubstringFilter::new(attr, choices))
}

fn parse_simple(pairs: RulePairs) -> Filter {
    let pairs = pairs.collect::<Vec<_>>();
    let assertion =
        AttributeValueAssertion::new(as_ldap_string(as_bytes(&pairs[0])), as_bytes(&pairs[2]).as_ref().into());
    match pairs[1].as_rule() {
        Rule::equal => Filter::EqualityMatch(assertion),
        Rule::approx => Filter::ApproxMatch(assertion),
        Rule::greater => Filter::GreaterOrEqual(assertion),
        Rule::less => Filter::LessOrEqual(assertion),
        _ => panic!("Unexpected rule"),
    }
}

#[allow(clippy::mutable_key_type)]
fn parse_set(pairs: RulePairs) -> SetOf<Filter> {
    pairs.map(parse_rule).collect::<Vec<_>>().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_round_trip() {
        let all_bytes = (0..=255).collect::<Vec<u8>>();

        for value in [
            all_bytes.as_slice(),
            b"*",
            b"*)(uid=*",
            br"\2a",
            "J\u{fc}rgen".as_bytes(),
        ] {
            let filter = parse_filter(format!("(cn={})", escape_filter_value(value))).unwrap();
            assert_eq!(
                filter,
                Filter::EqualityMatch(AttributeValueAssertion::new("cn".into(), value.into()))
            );
        }
    }

    #[test]
    fn test_attribute_descriptions() {
        for attr in [
            "msDS-User-Account-Control-Computed",
            "userCertificate;binary",
            "cn;lang-en;x-foo",
            "2.5.4.3",
            "2.5.4.3;lang-en",
            "my_attr",
        ] {
            assert_eq!(
                parse_filter(format!("({attr}=x)")).unwrap(),
                Filter::EqualityMatch(AttributeValueAssertion::new(attr.into(), b"x".as_slice().into()))
            );
            assert_eq!(
                parse_filter(format!("({attr}=*)")).unwrap(),
                Filter::Present(attr.into())
            );
            assert_eq!(
                parse_filter(format!("({attr}=x*)")).unwrap(),
                Filter::Substrings(SubstringFilter::new(
                    attr.into(),
                    vec![SubstringChoice::Initial(b"x".as_slice().into())]
                ))
            );
        }

        for filter in ["(=x)", "(cn;=x)", "(;binary=x)", "(2.5.=x)", "(.5=x)", "(c n=x)"] {
            assert!(parse_filter(filter).is_err(), "{filter}");
        }
    }

    #[test]
    fn test_empty_values() {
        let assertion = AttributeValueAssertion::new("cn".into(), b"".as_slice().into());

        assert_eq!(parse_filter("(cn=)").unwrap(), Filter::EqualityMatch(assertion.clone()));
        assert_eq!(parse_filter("(cn~=)").unwrap(), Filter::ApproxMatch(assertion.clone()));
        assert_eq!(
            parse_filter("(cn>=)").unwrap(),
            Filter::GreaterOrEqual(assertion.clone())
        );
        assert_eq!(parse_filter("(cn<=)").unwrap(), Filter::LessOrEqual(assertion));
        assert_eq!(
            parse_filter("(cn:dn:=)").unwrap(),
            Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                None,
                Some("cn".into()),
                b"".as_slice().into(),
                true
            ))
        );

        for filter in ["(cn=()", "(cn=**)", "(cn>=*)", "(cn)", "()"] {
            assert!(parse_filter(filter).is_err(), "{filter}");
        }
    }

    #[test]
    fn test_named_matching_rules() {
        for (filter, rule, attr, dn) in [
            ("(cn:caseExactMatch:=x)", "caseExactMatch", Some("cn"), false),
            ("(cn:dn:caseExactMatch:=x)", "caseExactMatch", Some("cn"), true),
            ("(:caseExactMatch:=x)", "caseExactMatch", None, false),
            ("(:dn:2.4.6.8.10:=x)", "2.4.6.8.10", None, true),
            // a rule name which starts with "dn" is not a "dn" flag
            ("(cn:dnMatch:=x)", "dnMatch", Some("cn"), false),
            (
                "(msDS-Foo:1.2.840.113556.1.4.803:=x)",
                "1.2.840.113556.1.4.803",
                Some("msDS-Foo"),
                false,
            ),
        ] {
            assert_eq!(
                parse_filter(filter).unwrap(),
                Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                    Some(rule.into()),
                    attr.map(Into::into),
                    b"x".as_slice().into(),
                    dn
                )),
                "{filter}"
            );
        }
    }

    #[test]
    fn test_parser() {
        let test_filters = vec![
            (
                r#"(cn=Babs Jensen\2a\30T\30\01)"#,
                Filter::EqualityMatch(AttributeValueAssertion::new(
                    "cn".into(),
                    b"Babs Jensen*0T0\x01".as_slice().into(),
                )),
            ),
            (
                r#"(objectSid=\01\05\00\00\00\00\00\05\15\00\00\00B\c9\b5+\b7\a79\87\16\0c\d4\a5\01\02\00\00)"#,
                Filter::EqualityMatch(AttributeValueAssertion::new(
                    "objectSid".into(),
                    b"\x01\x05\0\0\0\0\0\x05\x15\0\0\0B\xc9\xb5+\xb7\xa79\x87\x16\x0c\xd4\xa5\x01\x02\0\0"
                        .to_vec()
                        .into(),
                )),
            ),
            ("(cn=*)", Filter::Present("cn".into())),
            (
                "(!(cn=Tim Howes))",
                Filter::Not(Box::new(Filter::EqualityMatch(AttributeValueAssertion::new(
                    "cn".into(),
                    b"Tim Howes".as_slice().into(),
                )))),
            ),
            (
                "(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
                Filter::And(
                    vec![
                        Filter::EqualityMatch(AttributeValueAssertion::new(
                            "objectClass".into(),
                            b"Person".as_slice().into(),
                        )),
                        Filter::Or(
                            vec![
                                Filter::EqualityMatch(AttributeValueAssertion::new(
                                    "sn".into(),
                                    b"Jensen".as_slice().into(),
                                )),
                                Filter::Substrings(SubstringFilter::new(
                                    "cn".into(),
                                    vec![SubstringChoice::Initial(b"Babs J".as_slice().into())],
                                )),
                            ]
                            .into(),
                        ),
                    ]
                    .into(),
                ),
            ),
            (
                "(o=univ*of*mich*end)",
                Filter::Substrings(SubstringFilter::new(
                    "o".into(),
                    vec![
                        SubstringChoice::Initial(b"univ".as_slice().into()),
                        SubstringChoice::Any(b"of".as_slice().into()),
                        SubstringChoice::Any(b"mich".as_slice().into()),
                        SubstringChoice::Final(b"end".as_slice().into()),
                    ],
                )),
            ),
            (
                "(cn:1.2.3.4.5:=Fred Flintstone)",
                Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                    Some("1.2.3.4.5".into()),
                    Some("cn".into()),
                    b"Fred Flintstone".as_slice().into(),
                    false,
                )),
            ),
            (
                "(sn:dn:2.4.6.8.10:=Barney Rubble)",
                Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                    Some("2.4.6.8.10".into()),
                    Some("sn".into()),
                    b"Barney Rubble".as_slice().into(),
                    true,
                )),
            ),
            (
                "(o:dn:=Ace Industry)",
                Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                    None,
                    Some("o".into()),
                    b"Ace Industry".as_slice().into(),
                    true,
                )),
            ),
            (
                "(:dn:2.4.6.8.10:=Dino)",
                Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                    Some("2.4.6.8.10".into()),
                    None,
                    b"Dino".as_slice().into(),
                    true,
                )),
            ),
            (
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2))",
                Filter::Not(Box::new(Filter::ExtensibleMatch(MatchingRuleAssertion::new(
                    Some("1.2.840.113556.1.4.803".into()),
                    Some("userAccountControl".into()),
                    b"2".as_slice().into(),
                    false,
                )))),
            ),
        ];

        for f in test_filters {
            assert_eq!(parse_filter(f.0).unwrap(), f.1);
        }
    }

    #[test]
    fn test_bad_filter_1() {
        let filter = r#"(objectClass=a\00test\bx\dd\\12)"#;
        assert!(parse_filter(filter).is_err());
    }

    #[test]
    fn test_bad_filter_2() {
        let filter = r#"(objectClass=\\CC)"#;
        assert!(parse_filter(filter).is_err());
    }

    #[test]
    fn test_bad_filter_3() {
        let filter = r#"(objectClass=\CC\\)"#;
        assert!(parse_filter(filter).is_err());
    }

    #[test]
    fn test_bad_filter_4() {
        let filter = r#"(objectClass=\aav\bb\0n)"#;
        assert!(parse_filter(filter).is_err());
    }

    #[test]
    fn test_unescape() {
        let hex = br#"hello\20\77\6f\72\6c\64\00\01"#;
        let decoded = unescape(hex);
        assert_eq!(decoded.as_ref(), b"hello world\x00\x01");
    }

    #[test]
    fn test_unescape_bad_pattern() {
        let hex = br#"hello\\gg"#;
        let decoded = unescape(hex);
        assert_eq!(decoded.as_ref(), b"hello\\\\gg");
    }
}
