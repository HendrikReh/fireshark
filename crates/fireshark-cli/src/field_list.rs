use std::error::Error;

use fireshark_backend::filter_catalog::list_fields;

#[derive(Debug, clap::Args)]
pub struct FieldsArgs {
    /// Describe an exact field name, for example dns.answer
    name: Option<String>,
    /// Print the versioned catalog as one JSON object
    #[arg(long)]
    json: bool,
}

pub fn run(args: FieldsArgs) -> Result<(), Box<dyn Error>> {
    let catalog = list_fields(args.name.as_deref())?;
    if args.json {
        serde_json::to_writer(crate::output::stdout(), &catalog)?;
        outln!();
        return Ok(());
    }

    if args.name.is_none() {
        outln!("Protocol keywords");
        for p in catalog.protocols {
            let names = std::iter::once(p.keyword)
                .chain(p.aliases.iter().copied())
                .collect::<Vec<_>>();
            outln!("{:<24} {}", names.join(", "), p.label);
        }
        outln!();
    }
    for f in catalog.fields {
        outln!(
            "{} ({}, {}, {})",
            f.name,
            f.value_type,
            f.multiplicity,
            f.presence
        );
        outln!("  {}", f.help);
        outln!("  Operators  {}", f.operators.join(" "));
    }
    Ok(())
}
