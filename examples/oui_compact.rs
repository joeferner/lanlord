//! Converts IEEE OUI CSV files into the compact `data/oui.tsv` that is
//! compiled into lanlord. Used by `scripts/update-oui.sh`.
//!
//! Usage: cargo run --example oui_compact -- oui.csv mam.csv oui36.csv > data/oui.tsv

use std::{fs::File, io::Write};

use anyhow::Context;
use lanlord::oui::Oui;

fn main() -> anyhow::Result<()> {
    let files: Vec<String> = std::env::args().skip(1).collect();
    anyhow::ensure!(!files.is_empty(), "usage: oui_compact <ieee.csv>...");
    let mut oui = Oui::default();
    for file in &files {
        let n = oui
            .add_ieee_csv(File::open(file).with_context(|| format!("cannot open {file}"))?)
            .with_context(|| format!("cannot read {file}"))?;
        eprintln!("{file}: {n} prefixes");
    }
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "# MAC vendor prefixes from the IEEE Registration Authority (MA-L, MA-M, MA-S),"
    )?;
    writeln!(
        out,
        "# generated {} by scripts/update-oui.sh. Format: hex prefix, tab, vendor.",
        chrono::Utc::now().format("%Y-%m-%d")
    )?;
    oui.write_tsv(&mut out)?;
    Ok(())
}
