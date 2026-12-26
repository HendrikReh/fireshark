pub mod ast;
mod error;
mod evaluate;
mod fields;
pub(crate) mod lexer;
mod parser;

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
    let mut filter = compile(&bytes_as_text)?;
    forget_added_fields(&mut filter.0);
    Ok(filter)
}

fn forget_added_fields(expr: &mut ast::Expr) {
    match expr {
        ast::Expr::And(l, r) | ast::Expr::Or(l, r) => {
            forget_added_fields(l);
            forget_added_fields(r);
        }
        ast::Expr::Not(e) => forget_added_fields(e),
        ast::Expr::Compare(field, ..) | ast::Expr::BareField(field) => {
            if fields::ADDED_AFTER_V1_0_2.contains(&field.as_str()) {
                field.clear(); // no field has an empty name
            }
        }
        // Syntax that those versions rejected, or that names no field.
        ast::Expr::Masked(..)
        | ast::Expr::FrameBytes { .. }
        | ast::Expr::HasProtocol(_)
        | ast::Expr::Shorthand(_) => {}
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
    collect_field_names(&filter.0, &mut unknown);
    unknown
}

fn collect_field_names(expr: &ast::Expr, unknown: &mut Vec<String>) {
    match expr {
        ast::Expr::And(l, r) | ast::Expr::Or(l, r) => {
            collect_field_names(l, unknown);
            collect_field_names(r, unknown);
        }
        ast::Expr::Not(e) => collect_field_names(e, unknown),
        ast::Expr::Compare(field, ..)
        | ast::Expr::Masked(field, ..)
        | ast::Expr::BareField(field) => {
            if !fields::KNOWN_FIELDS.contains(&field.as_str()) {
                unknown.push(field.clone());
            }
        }
        ast::Expr::FrameBytes { .. } | ast::Expr::HasProtocol(_) | ast::Expr::Shorthand(_) => {}
    }
}
