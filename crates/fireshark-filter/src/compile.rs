//! Resolve names and validate literals while the parser still has their offsets.
use crate::ast::{Expr, Value};
use crate::catalog::{self, Field, FieldId, Introduced, Operator, ValueType};
use crate::{FilterError, evaluate, lexer, parser};

#[derive(Debug, Clone)]
pub struct CompiledFilter {
    expr: Expr<Option<FieldId>>,
    unknown: Vec<String>,
    field_version: Option<u32>,
    filter_version: Option<u32>,
}

impl CompiledFilter {
    /// Resolved expression for conservative candidate selection. Always apply
    /// `matches` to decide whether a candidate satisfies the whole predicate.
    pub fn expression(&self) -> &Expr<Option<FieldId>> {
        &self.expr
    }
}

/// First filter grammar that accepts IPv6 prefixes.
pub const IPV6_PREFIX_VERSION: u32 = 1;

#[derive(Clone, Copy)]
enum Mode {
    Strict,
    AllowUnknown,
    Historical(Introduced),
    FieldV1,
}

/// Compile a user query, rejecting unknown names and invalid predicates.
pub fn compile_known(input: &str) -> Result<CompiledFilter, FilterError> {
    compile_with(input, Mode::Strict)
}

/// Type-check known fields, retaining unknown names for diagnostics.
/// Unknown fields have no value and match nothing.
pub fn compile(input: &str) -> Result<CompiledFilter, FilterError> {
    compile_with(input, Mode::AllowUnknown)
}

/// Releases through v1.0.2 took each byte for a character.
pub fn compile_v1_0_2(input: &str) -> Result<CompiledFilter, FilterError> {
    let bytes_as_text: String = input.bytes().map(char::from).collect();
    compile_with(&bytes_as_text, Mode::Historical(Introduced::V1_0_2))
}

/// Reproduce unmarked filters saved from v1.0.3 onwards.
pub fn compile_v1_0_3(input: &str) -> Result<CompiledFilter, FilterError> {
    compile_with(input, Mode::Historical(Introduced::V1_0_3))
}

/// Replay only. Version 1 of the field catalog rejected unknown fields
/// but allowed incompatible literals, masks and operators.
pub fn compile_field_v1(input: &str) -> Result<CompiledFilter, FilterError> {
    compile_with(input, Mode::FieldV1)
}

fn compile_with(input: &str, mode: Mode) -> Result<CompiledFilter, FilterError> {
    let mut unknown = Vec::new();
    let mut field_version = None;
    let (expr, ipv6_prefix) = parser::parse_with(input, &mut |name, position| {
        let id = FieldId::from_name(name);
        let id = match mode {
            Mode::Historical(release) => id.and_then(|id| id.historical(release)),
            Mode::Strict | Mode::FieldV1 if id.is_none() => {
                return Err(FilterError::new(catalog::unknown_field(name), position));
            }
            _ => id,
        };
        if let Some(id) = id {
            if !matches!(mode, Mode::Historical(_)) && id.historical(Introduced::V1_0_3) != Some(id)
            {
                field_version = Some(catalog::FIELD_VERSION);
            }
        } else {
            unknown.push(name.to_owned());
        }
        let check = match mode {
            Mode::Strict | Mode::AllowUnknown => id.map(FieldId::definition),
            Mode::Historical(_) | Mode::FieldV1 => None,
        };
        Ok(Binding { key: id, check })
    })?;
    if let Some(position) = ipv6_prefix
        && matches!(mode, Mode::Historical(_) | Mode::FieldV1)
    {
        return Err(FilterError::new(
            "IPv6 prefix requires a versioned filter",
            position,
        ));
    }
    Ok(CompiledFilter {
        expr,
        unknown,
        field_version,
        filter_version: ipv6_prefix.map(|_| IPV6_PREFIX_VERSION),
    })
}

pub fn matches(filter: &CompiledFilter, decoded: &fireshark_core::DecodedFrame) -> bool {
    evaluate::evaluate_with(&filter.expr, decoded, |id| *id)
}

pub fn unknown_field_names(filter: &CompiledFilter) -> Vec<String> {
    filter.unknown.clone()
}

/// Omit the case marker for queries with unchanged field semantics.
pub fn required_field_version(filter: &CompiledFilter) -> Option<u32> {
    filter.field_version
}

/// Record grammar extensions separately from changes in field meaning.
pub fn required_filter_version(filter: &CompiledFilter) -> Option<u32> {
    filter.filter_version
}

/// The parser stores only the key. Validation metadata lives for one predicate.
pub(crate) struct Binding<F> {
    pub key: F,
    check: Option<&'static Field>,
}

impl<F> Binding<F> {
    pub fn unchecked(key: F) -> Self {
        Self { key, check: None }
    }

    pub fn check_operator(&self, op: Operator, position: usize) -> Result<(), FilterError> {
        if let Some(field) = self.check
            && !field.value_type.operators().contains(&op)
        {
            return Err(FilterError::new(
                format!(
                    "operator '{}' requires an integer field, got '{}'",
                    op.spelling(),
                    field.name
                ),
                position,
            ));
        }
        Ok(())
    }

    pub fn check_literal(&self, value: &Value, position: usize) -> Result<(), FilterError> {
        let Some(field) = self.check else {
            return Ok(());
        };
        let expected = match (field.value_type, value) {
            (ValueType::Integer, Value::Integer(n)) => {
                if let Some(max) = field.id.integer_max()
                    && *n > max
                {
                    return Err(FilterError::new(
                        format!("expected integer in 0..={max} for '{}'", field.name),
                        position,
                    ));
                }
                return Ok(());
            }
            (ValueType::Boolean, Value::Bool(_))
            | (ValueType::Text, Value::Str(_))
            | (
                ValueType::Address,
                Value::IpV4(_) | Value::IpV6(_) | Value::Cidr4(..) | Value::Cidr6(..),
            ) => {
                return Ok(());
            }
            (ValueType::Mac, Value::Str(text)) if lexer::is_mac(text) => return Ok(()),
            (ValueType::Mac, _) => "MAC address",
            (ValueType::Integer, _) => "integer",
            (ValueType::Boolean, _) => "boolean",
            (ValueType::Address, _) => "address or IP prefix",
            (ValueType::Text, _) => "string",
        };
        Err(FilterError::new(
            format!("expected {expected} for '{}'", field.name),
            position,
        ))
    }
}
