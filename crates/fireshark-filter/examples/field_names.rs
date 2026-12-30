//! List the compiled field inventory for the offline documentation check.
fn main() {
    for field in fireshark_filter::catalog::FIELDS {
        println!("{}", field.name);
    }
}
