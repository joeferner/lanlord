//! Merge suggestions: a device whose MACs are all random (private) may be a
//! device lanlord already knows that came back under a new MAC, such as a
//! phone that forgot the network. It is suggested for merging into an
//! offline device when both sent the same *specific* identity:
//!
//! - the same DHCP host name (option 12) with the same fingerprint (vendor
//!   class and parameter list),
//! - the same mDNS host name,
//! - the same name in the router's client list.
//!
//! Generic names (`iPhone`, `Galaxy-S23`, `android-…`, `MacBook-Pro`) never
//! count: many devices send them. A router name does not count either when
//! the device itself sent a different host name: some routers (the Deco)
//! give a client the name of the one that had its address before.
//! Accepting a suggestion runs the manual merge (automatic merges are
//! opt-in: see [`crate::merge_rules`]). A suggestion the user turned down is
//! not made again.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use utoipa::ToSchema;

/// Where an identity was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = MergeSignal)]
pub enum Signal {
    /// DHCP host name, with the same fingerprint.
    Dhcp,
    /// mDNS host name.
    Mdns,
    /// The router's name for the client.
    Router,
}

/// A name a device sent, as one of its identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub signal: Signal,
    /// As sent.
    pub name: String,
    /// For DHCP: the vendor class and parameter list, which must match too.
    pub fingerprint: Option<String>,
}

impl Identity {
    /// What two devices must share: the name ignoring case, and for DHCP the
    /// fingerprint.
    fn key(&self) -> (Signal, String, Option<String>) {
        (
            self.signal,
            self.name.trim().to_lowercase(),
            self.fingerprint.clone(),
        )
    }
}

/// What matching needs to know about a device.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub id: i64,
    pub online: bool,
    pub ignored: bool,
    /// It has MACs, and all of them are locally administered.
    pub all_random: bool,
    pub identities: Vec<Identity>,
}

/// One name both devices sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = MergeMatch)]
pub struct Match {
    pub signal: Signal,
    /// As the device to merge sent it.
    #[schema(example = "Sams-iPhone")]
    pub name: String,
}

/// `device_id` (all random MACs) may be `target_id` under a new MAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = MergeSuggestion)]
pub struct Suggestion {
    /// The device to merge: all its MACs are random.
    pub device_id: i64,
    /// The offline device to merge it into.
    pub target_id: i64,
    /// What they have in common.
    pub matches: Vec<Match>,
}

/// The suggestions for these devices, leaving out the `dismissed` pairs
/// (either order). For each device to merge, the targets with the most
/// matches come first.
pub fn suggest(devices: &[Facts], dismissed: &HashSet<(i64, i64)>) -> Vec<Suggestion> {
    // Offline devices by the specific identities they sent.
    let mut targets: HashMap<(Signal, String, Option<String>), Vec<i64>> = HashMap::new();
    for d in devices.iter().filter(|d| !d.online && !d.ignored) {
        for identity in d.identities.iter().filter(|i| is_specific(&i.name)) {
            let ids = targets.entry(identity.key()).or_default();
            if !ids.contains(&d.id) {
                ids.push(d.id);
            }
        }
    }
    let mut out = Vec::new();
    for d in devices.iter().filter(|d| d.all_random && !d.ignored) {
        // The host names the device sent itself.
        let own: HashSet<String> = d
            .identities
            .iter()
            .filter(|i| i.signal != Signal::Router && is_specific(&i.name))
            .map(|i| letters(&i.name))
            .collect();
        let mut found: Vec<(i64, Vec<Match>)> = Vec::new();
        for identity in d.identities.iter().filter(|i| is_specific(&i.name)) {
            if identity.signal == Signal::Router
                && !own.is_empty()
                && !own.contains(&letters(&identity.name))
            {
                continue;
            }
            for &target in targets.get(&identity.key()).into_iter().flatten() {
                if target == d.id
                    || dismissed.contains(&(d.id, target))
                    || dismissed.contains(&(target, d.id))
                {
                    continue;
                }
                let m = Match {
                    signal: identity.signal,
                    name: identity.name.trim().to_string(),
                };
                match found.iter_mut().find(|(t, _)| *t == target) {
                    Some((_, matches)) if !matches.contains(&m) => matches.push(m),
                    Some(_) => {}
                    None => found.push((target, vec![m])),
                }
            }
        }
        found.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(b.0.cmp(&a.0)));
        out.extend(found.into_iter().map(|(target_id, mut matches)| {
            matches.sort_by_key(|a| a.signal);
            Suggestion {
                device_id: d.id,
                target_id,
                matches,
            }
        }));
    }
    out
}

/// A name's letters and digits, lowercase: a router shows `kitchen-tablet`
/// as `Kitchen Tablet`.
pub(crate) fn letters(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Words of device names that many devices send: makes, models, kinds of
/// device and filler.
const GENERIC_WORDS: &[&str] = &[
    // Apple
    "apple",
    "iphone",
    "ipad",
    "ipod",
    "imac",
    "mac",
    "macbook",
    "mbp",
    "mba",
    "watch",
    "homepod",
    "appletv",
    // Phones, tablets and their makes
    "phone",
    "mobile",
    "smartphone",
    "tablet",
    "tab",
    "android",
    "galaxy",
    "samsung",
    "sm",
    "pixel",
    "google",
    "oneplus",
    "xiaomi",
    "redmi",
    "poco",
    "mi",
    "huawei",
    "honor",
    "oppo",
    "realme",
    "vivo",
    "motorola",
    "moto",
    "nokia",
    "sony",
    "xperia",
    "lg",
    "htc",
    "zte",
    "nothing",
    "fairphone",
    "kindle",
    "fire",
    // Computers
    "laptop",
    "desktop",
    "pc",
    "computer",
    "notebook",
    "workstation",
    "thinkpad",
    "surface",
    "chromebook",
    "asus",
    "lenovo",
    "dell",
    "hp",
    "acer",
    "msi",
    "windows",
    "win",
    "linux",
    "ubuntu",
    "raspberrypi",
    "raspberry",
    "pi",
    // Model words
    "pro",
    "air",
    "mini",
    "max",
    "plus",
    "ultra",
    "lite",
    "se",
    "fe",
    "note",
    "edge",
    "neo",
    "fold",
    "flip",
    // Filler
    "my",
    "new",
    "the",
    "of",
    "de",
    "von",
    "unknown",
    "device",
    "host",
    "client",
    "guest",
    "user",
    "owner",
    "home",
    "smart",
    "tv",
    "wifi",
    "wlan",
    "lan",
    "local",
];

/// Whether a name identifies one device rather than a make or model:
/// `Sams-iPhone`, `DESKTOP-K2J8Q3P` or `kitchen-tablet` do, `iPhone`,
/// `iPhone-15-Pro`, `Galaxy-S23` and `android-1a2b…` do not.
pub fn is_specific(name: &str) -> bool {
    let name = name.trim();
    if name.chars().count() < 3 || !crate::mdns::info::meaningful_hostname(name) {
        return false;
    }
    name.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .any(|w| !generic_word(&w.to_lowercase()))
}

fn generic_word(w: &str) -> bool {
    let digits = w.chars().filter(char::is_ascii_digit).count();
    w.chars().count() <= 1
        || GENERIC_WORDS.contains(&w)
        || digits == w.len()
        // Model numbers: `s23`, `a52`, `5g`, `g991b`.
        || (digits > 0 && w.len() <= 6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specific_names() {
        for name in [
            "Sams-iPhone",
            "Sam's iPhone",
            "iPhone-de-Sam",
            "Johns-MacBook-Pro",
            "kitchen-tablet",
            "DESKTOP-K2J8Q3P",
            "nas",
        ] {
            assert!(is_specific(name), "{name}");
        }
        for name in [
            "iPhone",
            "iphone (2)",
            "iPhone-15-Pro-Max",
            "iPad",
            "Galaxy-S23-Ultra",
            "SM-G991B",
            "Pixel-7a",
            "MacBook-Pro",
            "android-1a2b3c4d5e6f7a8b",
            "android",
            "ESP32-CAM",
            "localhost",
            "phone",
            "My Phone",
            "OnePlus 12",
            "pc",
            "",
            "  ",
            "a1",
        ] {
            assert!(!is_specific(name), "{name}");
        }
    }

    fn dhcp(name: &str, fp: &str) -> Identity {
        Identity {
            signal: Signal::Dhcp,
            name: name.into(),
            fingerprint: Some(fp.into()),
        }
    }

    fn named(signal: Signal, name: &str) -> Identity {
        Identity {
            signal,
            name: name.into(),
            fingerprint: None,
        }
    }

    fn device(id: i64, online: bool, all_random: bool, identities: Vec<Identity>) -> Facts {
        Facts {
            id,
            online,
            ignored: false,
            all_random,
            identities,
        }
    }

    #[test]
    fn suggests_offline_devices_with_the_same_identity() {
        let devices = vec![
            // The phone under its old MAC, offline.
            device(
                1,
                false,
                true,
                vec![
                    dhcp("Sams-iPhone", "fp"),
                    named(Signal::Mdns, "Sams-iPhone"),
                ],
            ),
            // Under its new MAC.
            device(
                2,
                true,
                true,
                vec![
                    dhcp("sams-iphone", "fp"),
                    named(Signal::Mdns, "Sams-iPhone"),
                ],
            ),
            // Same DHCP name, other fingerprint (another OS): no match.
            device(3, false, false, vec![dhcp("Sams-iPhone", "other")]),
            // Online: two devices using the name at once.
            device(4, true, false, vec![named(Signal::Mdns, "Sams-iPhone")]),
            // A generic name matches nothing.
            device(5, false, false, vec![dhcp("iPhone", "fp")]),
            device(6, true, true, vec![dhcp("iPhone", "fp")]),
        ];
        let got = suggest(&devices, &HashSet::new());
        assert_eq!(
            got,
            vec![Suggestion {
                device_id: 2,
                target_id: 1,
                matches: vec![
                    Match {
                        signal: Signal::Dhcp,
                        name: "sams-iphone".into()
                    },
                    Match {
                        signal: Signal::Mdns,
                        name: "Sams-iPhone".into()
                    },
                ],
            }]
        );

        // Turned down: not suggested again, whichever way round.
        assert!(suggest(&devices, &HashSet::from([(1, 2)])).is_empty());
        assert!(suggest(&devices, &HashSet::from([(2, 1)])).is_empty());
    }

    #[test]
    fn a_router_name_the_device_contradicts_does_not_count() {
        let devices = vec![
            device(1, false, true, vec![named(Signal::Router, "Sams-iPhone")]),
            // The router passed the old client's name on to a guest's phone,
            // which calls itself something else.
            device(
                2,
                true,
                true,
                vec![
                    named(Signal::Router, "Sams-iPhone"),
                    named(Signal::Mdns, "Guests-Pixel"),
                ],
            ),
            // A device that sent no host name of its own: the router's word counts.
            device(3, true, true, vec![named(Signal::Router, "Sams-iPhone")]),
        ];
        let got = suggest(&devices, &HashSet::new());
        let pairs: Vec<_> = got.iter().map(|s| (s.device_id, s.target_id)).collect();
        assert_eq!(pairs, [(3, 1)]);
    }

    #[test]
    fn only_random_mac_devices_are_merged_and_most_matches_come_first() {
        let devices = vec![
            device(
                1,
                false,
                false,
                vec![named(Signal::Router, "Kitchen Tablet")],
            ),
            device(
                2,
                false,
                false,
                vec![
                    named(Signal::Router, "Kitchen Tablet"),
                    named(Signal::Mdns, "kitchen-tablet"),
                ],
            ),
            device(
                3,
                true,
                true,
                vec![
                    named(Signal::Router, "Kitchen Tablet"),
                    named(Signal::Mdns, "kitchen-tablet"),
                ],
            ),
            // A device with a factory MAC is never the one merged.
            device(
                4,
                true,
                false,
                vec![named(Signal::Router, "Kitchen Tablet")],
            ),
        ];
        let got = suggest(&devices, &HashSet::new());
        let pairs: Vec<_> = got.iter().map(|s| (s.device_id, s.target_id)).collect();
        assert_eq!(pairs, [(3, 2), (3, 1)]);

        let mut ignored = devices.clone();
        ignored[1].ignored = true;
        let got = suggest(&ignored, &HashSet::new());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].target_id, 1);
    }
}
