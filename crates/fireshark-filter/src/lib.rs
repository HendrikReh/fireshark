/// Current display filter semantics for indexed queries.
pub const FILTER_VERSION: u32 = IPV6_PREFIX_VERSION;

pub mod ast;
pub mod catalog;
mod compile;
mod error;
mod evaluate;
mod fields;
pub(crate) mod lexer;
mod parser;

pub use compile::{
    CompiledFilter, IPV6_PREFIX_VERSION, compile, compile_field_v1, compile_known, compile_v1_0_2,
    compile_v1_0_3, matches, required_field_version, required_filter_version, unknown_field_names,
};
pub use error::FilterError;
pub use evaluate::evaluate;
pub use parser::parse;
