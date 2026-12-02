//! MAC vendor lookup from the IEEE registry of organizationally unique
//! identifiers (OUI).
//!
//! A snapshot is compiled into the binary (`data/oui.tsv`, refreshed with
//! `scripts/update-oui.sh`). The `oui.path` setting adds newer data from IEEE
//! CSV files without a new release.
//!
//! IEEE assigns blocks of three sizes: MA-L (24-bit prefix), MA-M (28-bit) and
//! MA-S (36-bit). Small blocks are carved out of large ones, so the longest
//! matching prefix wins.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    path::Path,
    sync::Arc,
};

use anyhow::Context;

const BUNDLED: &str = include_str!("../data/oui.tsv");

#[derive(Default)]
pub struct Oui {
    /// Keyed by prefix bit length (24, 28, 36), then the prefix value.
    blocks: [HashMap<u64, Arc<str>>; 3],
    /// One allocation per vendor name, which repeats across many prefixes.
    names: HashSet<Arc<str>>,
}

const BITS: [u32; 3] = [36, 28, 24];

fn slot(bits: u32) -> usize {
    BITS.iter()
        .position(|&b| b == bits)
        .expect("valid prefix length")
}

impl Oui {
    /// The snapshot compiled into the binary.
    pub fn bundled() -> Self {
        let mut oui = Self::default();
        oui.add_tsv(BUNDLED);
        oui
    }

    /// The bundled snapshot plus the IEEE CSV files at `path` (a file, or a
    /// directory whose `*.csv` files are read). Entries from `path` win.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut oui = Self::bundled();
        let Some(path) = path else { return Ok(oui) };
        let files = if path.is_dir() {
            let mut files: Vec<_> = std::fs::read_dir(path)
                .with_context(|| format!("cannot read {}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("csv")))
                .collect();
            files.sort();
            anyhow::ensure!(!files.is_empty(), "no .csv files in {}", path.display());
            files
        } else {
            vec![path.to_path_buf()]
        };
        for file in files {
            let f = std::fs::File::open(&file)
                .with_context(|| format!("cannot open {}", file.display()))?;
            let n = oui
                .add_ieee_csv(f)
                .with_context(|| format!("cannot read OUI file {}", file.display()))?;
            tracing::info!("loaded {n} vendor prefixes from {}", file.display());
        }
        Ok(oui)
    }

    /// Number of prefixes.
    pub fn len(&self) -> usize {
        self.blocks.iter().map(HashMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The vendor of a MAC address (any common notation). `None` if unknown,
    /// and for locally administered addresses (random/private MACs, virtual
    /// interfaces), which belong to no vendor.
    pub fn lookup(&self, mac: &str) -> Option<&str> {
        let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
        if hex.len() != 12 {
            return None;
        }
        if crate::mac::is_locally_administered(&hex) {
            return None;
        }
        let value = u64::from_str_radix(&hex, 16).ok()?;
        BITS.iter().find_map(|&bits| {
            self.blocks[slot(bits)]
                .get(&(value >> (48 - bits)))
                .map(|n| &**n)
        })
    }

    /// Adds one prefix given as 6, 7 or 9 hex digits. Returns `false` if it is
    /// not a valid prefix.
    fn insert(&mut self, prefix: &str, name: &str) -> bool {
        let prefix = prefix.trim();
        let bits = match prefix.len() {
            6 => 24,
            7 => 28,
            9 => 36,
            _ => return false,
        };
        let Ok(value) = u64::from_str_radix(prefix, 16) else {
            return false;
        };
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if name.is_empty() {
            return false;
        }
        let name: Arc<str> = match self.names.get(name.as_str()) {
            Some(n) => n.clone(),
            None => {
                let n: Arc<str> = name.into();
                self.names.insert(n.clone());
                n
            }
        };
        self.blocks[slot(bits)].insert(value, name);
        true
    }

    /// Reads the bundled format: `PREFIX<TAB>Vendor` lines, `#` comments.
    fn add_tsv(&mut self, text: &str) -> usize {
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('\t'))
            .filter(|(prefix, name)| self.insert(prefix, name))
            .count()
    }

    /// Reads an IEEE registry CSV (`oui.csv`, `mam.csv`, `oui36.csv`):
    /// columns `Registry,Assignment,Organization Name,Organization Address`.
    pub fn add_ieee_csv(&mut self, input: impl Read) -> anyhow::Result<usize> {
        let mut reader = csv::Reader::from_reader(input);
        let headers = reader.headers()?.clone();
        let column = |name: &str| {
            headers
                .iter()
                .position(|h| h.trim() == name)
                .with_context(|| format!("missing column \"{name}\" (not an IEEE OUI CSV?)"))
        };
        let (assignment, organization) = (column("Assignment")?, column("Organization Name")?);
        let mut count = 0;
        for record in reader.records() {
            let record = record?;
            let (Some(prefix), Some(name)) = (record.get(assignment), record.get(organization))
            else {
                continue;
            };
            if self.insert(prefix, name) {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Writes the bundled format, sorted by prefix (for `scripts/update-oui.sh`).
    pub fn write_tsv(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        let mut sorted = BTreeMap::new();
        for (i, &bits) in BITS.iter().enumerate() {
            let digits = (bits / 4) as usize;
            for (value, name) in &self.blocks[i] {
                sorted.insert(format!("{value:0digits$X}"), name);
            }
        }
        for (prefix, name) in sorted {
            writeln!(out, "{prefix}\t{name}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Registry,Assignment,Organization Name,Organization Address\n\
        MA-L,00A0DE,YAMAHA CORPORATION,\"Hamamatsu, JP\"\n\
        MA-L,70B3D5,IEEE Registration Authority,Piscataway US\n\
        MA-M,70B3D5F,\"Small  Co, Ltd.\",somewhere\n\
        MA-S,70B3D5F12,Tiny Inc,elsewhere\n";

    #[test]
    fn longest_prefix_wins() {
        let mut oui = Oui::default();
        assert_eq!(oui.add_ieee_csv(SAMPLE.as_bytes()).unwrap(), 4);
        assert_eq!(oui.lookup("00:a0:de:12:34:56"), Some("YAMAHA CORPORATION"));
        assert_eq!(oui.lookup("00-A0-DE-12-34-56"), Some("YAMAHA CORPORATION"));
        assert_eq!(
            oui.lookup("70:b3:d5:01:00:00"),
            Some("IEEE Registration Authority")
        );
        assert_eq!(oui.lookup("70:b3:d5:f0:00:00"), Some("Small Co, Ltd."));
        assert_eq!(oui.lookup("70:b3:d5:f1:20:00"), Some("Tiny Inc"));
        assert_eq!(oui.lookup("11:22:33:44:55:66"), None);
        assert_eq!(oui.lookup("not a mac"), None);
    }

    #[test]
    fn locally_administered_has_no_vendor() {
        let mut oui = Oui::default();
        oui.insert("02A0DE", "Nobody");
        assert_eq!(oui.lookup("02:a0:de:00:00:01"), None);
    }

    #[test]
    fn tsv_round_trip() {
        let mut oui = Oui::default();
        oui.add_ieee_csv(SAMPLE.as_bytes()).unwrap();
        let mut out = Vec::new();
        oui.write_tsv(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("00A0DE\tYAMAHA CORPORATION\n70B3D5\t"));
        let mut back = Oui::default();
        assert_eq!(back.add_tsv(&text), 4);
        assert_eq!(back.lookup("70:b3:d5:f1:20:00"), Some("Tiny Inc"));
    }

    #[test]
    fn bundled_snapshot_loads() {
        let oui = Oui::bundled();
        assert!(oui.len() > 30_000, "only {} prefixes", oui.len());
    }

    #[test]
    fn override_files_add_to_bundled() {
        let dir = std::env::temp_dir().join(format!("lanlord-oui-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("mam.csv");
        std::fs::write(
            &csv,
            "Registry,Assignment,Organization Name,Organization Address\nMA-L,00A0DE,Renamed Yamaha,x\n",
        )
        .unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();

        for path in [&csv, &dir] {
            let oui = Oui::load(Some(path)).unwrap();
            assert_eq!(oui.lookup("00:a0:de:00:00:01"), Some("Renamed Yamaha"));
            assert!(oui.len() > 30_000, "bundled entries kept");
        }
        assert!(Oui::load(Some(&dir.join("missing.csv"))).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_other_csv() {
        let mut oui = Oui::default();
        assert!(oui.add_ieee_csv("a,b\n1,2\n".as_bytes()).is_err());
    }
}
