//! List native display filter names directly from the compiled Rust catalog.
fn main() {
    for field in fireshark_filter::catalog::FIELDS {
        println!("{}", field.name);
    }
}
