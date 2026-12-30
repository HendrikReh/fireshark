pub mod ast;
pub mod catalog;
mod error;
mod evaluate;
mod fields;
pub(crate) mod lexer;
mod parser;

use catalog::{FieldId, Introduced};
pub use error::FilterError;
pub use evaluate::evaluate;
pub use parser::parse;

#[derive(Debug, Clone)]
pub struct CompiledFilter(ast::Expr);

pub fn compile(input: &str) -> Result<CompiledFilter, FilterError> {
    parse(input).map(CompiledFilter)
}

/// Compile a filter that v1.0.2 or earlier saved, with the meaning it had there.
/// Those versions took each byte for a character, and a field they did not know
/// matched nothing.
pub fn compile_v1_0_2(input: &str) -> Result<CompiledFilter, FilterError> {
    let bytes_as_text: String = input.bytes().map(char::from).collect();
    compile_previous(&bytes_as_text, Introduced::V1_0_2)
}

/// Reproduce cases exported between v1.0.3 and the first versioned catalog.
pub fn compile_v1_0_3(input: &str) -> Result<CompiledFilter, FilterError> {
    compile_previous(input, Introduced::V1_0_3)
}

fn compile_previous(input: &str, release: Introduced) -> Result<CompiledFilter, FilterError> {
    let mut filter = compile(input)?;
    restore_fields(&mut filter.0, release);
    Ok(filter)
}

fn restore_fields(expr: &mut ast::Expr, release: Introduced) {
    match expr {
        ast::Expr::And(l, r) | ast::Expr::Or(l, r) => {
            restore_fields(l, release);
            restore_fields(r, release);
        }
        ast::Expr::Not(e) => restore_fields(e, release),
        ast::Expr::Compare(field, ..)
        | ast::Expr::Masked(field, ..)
        | ast::Expr::BareField(field) => {
            if let Some(id) = FieldId::from_name(field) {
                match id.historical(release) {
                    None => field.clear(), // no field has an empty name
                    Some(old) if old != id => *field = old.definition().name.into(),
                    Some(_) => {}
                }
            }
        }
        ast::Expr::FrameBytes { .. } | ast::Expr::HasProtocol(_) | ast::Expr::Shorthand(_) => {}
    }
}

/// Compile a filter that someone typed. Unlike [`compile`], this rejects unknown
/// field names, which would otherwise silently match nothing.
pub fn compile_known(input: &str) -> Result<CompiledFilter, FilterError> {
    let filter = compile(input)?;
    match unknown_field_names(&filter).first() {
        Some(name) => Err(FilterError::new(
            format!("unknown field '{name}'"),
            input.find(name.as_str()).unwrap_or(0),
        )),
        None => Ok(filter),
    }
}

pub fn matches(filter: &CompiledFilter, decoded: &fireshark_core::DecodedFrame) -> bool {
    evaluate(&filter.0, decoded)
}

/// Return any unrecognized field names in the filter expression.
///
/// Returns an empty vec if all field names are known.
pub fn unknown_field_names(filter: &CompiledFilter) -> Vec<String> {
    let mut unknown = Vec::new();
    visit_fields(&filter.0, &mut |name| {
        if FieldId::from_name(name).is_none() {
            unknown.push(name.to_owned());
        }
    });
    unknown
}

/// Omit the case marker for queries with unchanged field semantics so older
/// readers can continue verifying them.
pub fn required_field_version(filter: &CompiledFilter) -> Option<u32> {
    let mut version = None;
    visit_fields(&filter.0, &mut |name| {
        if let Some(id) = FieldId::from_name(name)
            && id.historical(Introduced::V1_0_3) != Some(id)
        {
            version = Some(catalog::FIELD_VERSION);
        }
    });
    version
}

fn visit_fields(expr: &ast::Expr, visit: &mut impl FnMut(&str)) {
    match expr {
        ast::Expr::And(l, r) | ast::Expr::Or(l, r) => {
            visit_fields(l, visit);
            visit_fields(r, visit);
        }
        ast::Expr::Not(e) => visit_fields(e, visit),
        ast::Expr::Compare(field, ..)
        | ast::Expr::Masked(field, ..)
        | ast::Expr::BareField(field) => visit(field),
        ast::Expr::FrameBytes { .. } | ast::Expr::HasProtocol(_) | ast::Expr::Shorthand(_) => {}
    }
}
