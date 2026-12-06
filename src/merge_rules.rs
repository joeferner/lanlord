//! Opt-in auto-merge rules: "new devices that send the name `Sams-iPhone`
//! are this device". A phone with a private MAC shows up as a new device
//! when the MAC changes (it forgot the network, its network settings were
//! reset, iOS "Rotating" addresses); with a rule, lanlord merges it into the
//! old device on its own, so the name, Known and Watched flags and history
//! stay put.
//!
//! Only names the device sends itself count: its DHCP host name (option 12)
//! and its mDNS host name. Router names do not: some routers (the Deco) give
//! a client the name of the one that had its address before.
//!
//! A device is merged only when all of these hold:
//!
//! - every MAC is random (locally administered), and lanlord first saw it in
//!   the last [`WINDOW_MINUTES`]: a device known for a while is never merged;
//! - nobody has touched it yet (not Known, not named by a person, not ignored);
//! - exactly one device has a rule for the names it sends;
//! - that device is offline (online, two devices use the name at once) and not
//!   ignored;
//! - when both have a known operating system, it is the same kind (iOS with
//!   iOS), so that a guest's Android sending the same name is left alone.
//!
//! Each merge records a `merged` event naming the rule and the name that
//! matched, since merges cannot be undone.

use crate::{
    db::Db,
    live::{Live, Topic},
    merge_suggest::{Signal, is_specific, letters},
};

/// How long after lanlord first saw a device a rule may still merge it.
pub const WINDOW_MINUTES: i64 = 10;
/// Most rules on one device.
pub const MAX_RULES: usize = 20;
/// Longest rule name: a DNS label.
pub const MAX_NAME_LEN: usize = 63;

/// A rule name as stored (trimmed), or why it is refused.
pub fn validate_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("a rule name cannot be empty".into());
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(format!(
            "rule name \"{name}\" is longer than {MAX_NAME_LEN} characters"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(format!("rule name \"{name}\" has control characters"));
    }
    if !is_specific(name) {
        return Err(format!(
            "\"{name}\" is a generic name that many devices send; rename the device to something \
             specific (e.g. Sams-iPhone) and use that"
        ));
    }
    Ok(name.to_string())
}

/// The key two names are matched by: letters and digits, lowercase.
pub fn key(name: &str) -> String {
    letters(name)
}

/// A rule: new devices that send `name` are device `device_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub device_id: i64,
    pub name: String,
}

/// The rule a new device matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub target_id: i64,
    /// The rule's name, as stored.
    pub rule: String,
    pub signal: Signal,
    /// The name as the new device sent it.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    None,
    One(RuleMatch),
    /// Rules on several devices match: none of them is merged into.
    Ambiguous(Vec<i64>),
}

/// The rule matching the names device `source_id` sent (DHCP first).
pub fn find(source_id: i64, names: &[(Signal, String)], rules: &[Rule]) -> Found {
    let mut hits: Vec<RuleMatch> = Vec::new();
    let mut names: Vec<&(Signal, String)> = names
        .iter()
        .filter(|(s, n)| *s != Signal::Router && is_specific(n))
        .collect();
    names.sort_by_key(|(s, _)| *s);
    for (signal, name) in names {
        let k = key(name);
        for r in rules
            .iter()
            .filter(|r| r.device_id != source_id && key(&r.name) == k)
        {
            hits.push(RuleMatch {
                target_id: r.device_id,
                rule: r.name.clone(),
                signal: *signal,
                name: name.trim().to_string(),
            });
        }
    }
    let mut targets: Vec<i64> = hits.iter().map(|h| h.target_id).collect();
    targets.sort_unstable();
    targets.dedup();
    match targets.len() {
        0 => Found::None,
        1 => Found::One(hits.swap_remove(0)),
        _ => Found::Ambiguous(targets),
    }
}

/// Whether two operating systems are the same kind; unknown matches anything.
pub fn same_os(a: Option<&str>, b: Option<&str>) -> bool {
    let family = |os: &str| {
        os.split(|c: char| c.is_whitespace() || c == '(')
            .next()
            .unwrap_or_default()
            .to_lowercase()
    };
    match (a, b) {
        (Some(a), Some(b)) => family(a) == family(b),
        _ => true,
    }
}

/// How the `merged` event explains an automatic merge.
pub fn note(m: &RuleMatch) -> String {
    let what = match m.signal {
        Signal::Dhcp => "DHCP host name",
        Signal::Mdns => "mDNS host name",
        Signal::Router => "router name",
    };
    format!(
        "merged automatically by the rule \"{}\": it sent the {what} {}",
        m.rule, m.name
    )
}

/// Applies the rules to new devices, and tells the UI about any merge. A
/// failure is logged: it must not hold up whatever saw the device.
/// Returns how many devices were merged.
pub async fn apply(db: &Db, live: &Live) -> usize {
    match db.apply_merge_rules(chrono::Utc::now()).await {
        Ok(merged) => {
            if merged > 0 {
                live.notify(&[Topic::Devices, Topic::Events]);
            }
            merged
        }
        Err(err) => {
            tracing::warn!("cannot apply merge rules: {err:#}");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(device_id: i64, name: &str) -> Rule {
        Rule {
            device_id,
            name: name.into(),
        }
    }

    #[test]
    fn validates_names() {
        assert_eq!(validate_name("  Sams-iPhone ").unwrap(), "Sams-iPhone");
        assert!(validate_name("Sam's iPhone").is_ok());
        for generic in ["iPhone", "iPhone-15-Pro", "android-1234abcd", "", "  "] {
            assert!(validate_name(generic).is_err(), "{generic}");
        }
        assert!(validate_name(&"x".repeat(64)).is_err());
        assert!(validate_name("Sams\niPhone").is_err());
    }

    #[test]
    fn finds_the_one_rule() {
        let rules = [rule(1, "Sam's iPhone"), rule(2, "kitchen-tablet")];
        let names = [
            (Signal::Mdns, "Sams-iPhone".to_string()),
            (Signal::Dhcp, "Sams-iPhone".to_string()),
        ];
        assert_eq!(
            find(9, &names, &rules),
            Found::One(RuleMatch {
                target_id: 1,
                rule: "Sam's iPhone".into(),
                signal: Signal::Dhcp,
                name: "Sams-iPhone".into(),
            })
        );
        // A device does not match its own rule; generic names never match.
        assert_eq!(find(1, &names, &rules), Found::None);
        let generic = [rule(3, "iPhone")];
        assert_eq!(
            find(9, &[(Signal::Dhcp, "iPhone".into())], &generic),
            Found::None
        );
    }

    #[test]
    fn router_names_and_shared_rules_do_not_merge() {
        let rules = [rule(1, "Sams-iPhone"), rule(2, "Sams-iPhone")];
        let names = [(Signal::Dhcp, "Sams-iPhone".to_string())];
        assert_eq!(find(9, &names, &rules), Found::Ambiguous(vec![1, 2]));

        let rules = [rule(1, "Sams-iPhone")];
        let router = [(Signal::Router, "Sams-iPhone".to_string())];
        assert_eq!(find(9, &router, &rules), Found::None);

        // Two names pointing at two devices.
        let rules = [rule(1, "Sams-iPhone"), rule(2, "Sams-Laptop")];
        let names = [
            (Signal::Dhcp, "Sams-iPhone".to_string()),
            (Signal::Mdns, "Sams-Laptop".to_string()),
        ];
        assert_eq!(find(9, &names, &rules), Found::Ambiguous(vec![1, 2]));
    }

    #[test]
    fn compares_os_kinds() {
        assert!(same_os(Some("iOS"), Some("iOS")));
        assert!(same_os(Some("Android 14"), Some("Android 13")));
        assert!(same_os(
            Some("Linux (dhclient)"),
            Some("Linux (NetworkManager)")
        ));
        assert!(same_os(None, Some("iOS")));
        assert!(!same_os(Some("Android 14"), Some("iOS")));
    }
}
