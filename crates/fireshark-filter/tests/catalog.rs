use std::collections::HashSet;

use fireshark_filter::ast::{CmpOp, Protocol};
use fireshark_filter::catalog::{
    FIELDS, FieldId, IndexCoverage, Introduced, Multiplicity, Operator, Presence, Privacy,
    ValueType,
};
use fireshark_filter::compile_known;

#[test]
fn published_names_resolve_to_permanent_ids() {
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    for field in FIELDS {
        assert!(names.insert(field.name), "{}", field.name);
        assert!(ids.insert(field.id as u16));
        assert_eq!(FieldId::from_name(field.name), Some(field.id));
        assert_eq!(field.id.definition(), *field);
        compile_known(field.name).unwrap();
        assert!(!field.label.is_empty() && !field.help.is_empty());
        assert_eq!(
            field.protocols.is_empty(),
            field.presence == Presence::Frame
        );
        let ops = field.value_type.operators();
        assert!(ops.contains(&Operator::Bare));
        assert!(ops.contains(&Operator::Compare(CmpOp::Eq)));
        assert!(ops.contains(&Operator::Compare(CmpOp::Matches)));
        assert_eq!(
            ops.contains(&Operator::Mask),
            field.value_type == ValueType::Integer
        );
    }

    // Future additions are fine. Renumbering or losing an old field is not.
    for line in include_str!("field-ids-v1.txt").lines() {
        let (id, name) = line.split_once(' ').unwrap();
        assert_eq!(
            FieldId::from_name(name).unwrap() as u16,
            id.parse::<u16>().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn field_metadata_distinguishes_presence_multiplicity_and_disclosure() {
    use FieldId::*;
    assert_eq!(
        IpSrc.definition().protocols,
        &[Protocol::Ipv4, Protocol::Ipv6]
    );
    assert_eq!(TcpPort.definition().multiplicity, Multiplicity::PortPair);
    assert_eq!(UdpPort.definition().multiplicity, Multiplicity::PortPair);
    assert_eq!(TcpUrgentPointer.definition().presence, Presence::TcpUrg);
    assert_eq!(TcpUrgentPointer.definition().introduced, Introduced::V1_0_3);
    assert_eq!(TcpUrgentPointerRaw.definition().presence, Presence::Layer);
    assert_eq!(DnsAnswer.definition().value_type, ValueType::Boolean);
    assert_eq!(DnsAnswers.definition().value_type, ValueType::Integer);
    assert_eq!(DnsName.definition().privacy, Privacy::Name);
    assert_eq!(DnsName.definition().index, IndexCoverage::NameCandidate);
    assert_eq!(HttpUri.definition().privacy, Privacy::Content);
    assert_eq!(WifiReceiver.definition().privacy, Privacy::Address);
    assert_eq!(TlsRecordVersion.definition().presence, Presence::TlsRecord);
}

#[test]
fn discovered_protocols_and_operator_spellings_compile() {
    use fireshark_filter::ast::Expr;
    let mut names = HashSet::new();
    for &protocol in Protocol::ALL {
        for word in std::iter::once(protocol.keyword()).chain(protocol.aliases().iter().copied()) {
            assert!(names.insert(word));
            assert_eq!(
                fireshark_filter::parse(word).unwrap(),
                Expr::HasProtocol(protocol)
            );
        }
    }
    for field in FIELDS {
        let literal = match field.value_type {
            ValueType::Integer => "1",
            ValueType::Boolean => "true",
            ValueType::Address => "192.0.2.1",
            ValueType::Mac => "02:00:00:00:00:01",
            ValueType::Text => r#""name""#,
        };
        for &op in field.value_type.operators() {
            let name = field.name;
            let symbol = op.spelling();
            let query = match op {
                Operator::Bare => name.to_owned(),
                Operator::In => format!("{name} {symbol} {{{literal}}}"),
                Operator::Compare(CmpOp::Contains | CmpOp::Matches) => {
                    format!(r#"{name} {symbol} "name""#)
                }
                _ => format!("{name} {symbol} {literal}"),
            };
            compile_known(&query).unwrap_or_else(|e| panic!("{query}: {e}"));
        }
    }
}
