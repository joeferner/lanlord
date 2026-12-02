//! What mDNS records say about a device: a name, its manufacturer and model,
//! and a hint at its kind.
//!
//! Names, best first:
//! 1. Google Cast `fn` (the name set in the Google Home app; not cast groups,
//!    whose `fn` is the group's name);
//! 2. instance names of services named after the device: AirPlay, RAOP
//!    (`<mac>@<name>`), Apple companion link and device info, HomeKit;
//! 3. printers' instance names;
//! 4. file sharing, SSH, workstation and web instance names;
//! 5. the host name, unless it looks like a serial number or ID
//!    (`YJ00D6294158`, `fuchsia-1cf2-9a0b-540f`, `Android_P10ZXWOO`).

use std::collections::BTreeMap;

use crate::device_type::DeviceType;

/// One DNS-SD service instance as stored.
#[derive(Debug, Clone, Default)]
pub struct ServiceInfo {
    /// e.g. `_airplay._tcp`
    pub service: String,
    pub instance: String,
    pub txt: BTreeMap<String, String>,
}

impl ServiceInfo {
    fn txt(&self, key: &str) -> Option<&str> {
        self.txt
            .get(key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    fn is_cast_group(&self) -> bool {
        self.service == "_googlecast._tcp" && self.txt("md") == Some("Google Cast Group")
    }
}

const PRINTER_SERVICES: &[&str] = &[
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_scanner._tcp",
    "_uscan._tcp",
    "_uscans._tcp",
];

/// Services whose instance name is the device's name, by rank.
fn instance_rank(service: &str) -> Option<u8> {
    Some(match service {
        "_airplay._tcp"
        | "_raop._tcp"
        | "_companion-link._tcp"
        | "_device-info._tcp"
        | "_hap._tcp"
        | "_hap._udp" => 1,
        s if PRINTER_SERVICES.contains(&s) => 2,
        "_smb._tcp" | "_afpovertcp._tcp" | "_adisk._tcp" | "_ssh._tcp" | "_sftp-ssh._tcp"
        | "_workstation._tcp" | "_http._tcp" | "_rfb._tcp" => 3,
        _ => return None,
    })
}

/// The best name; `hostnames` most recently seen first.
pub fn best_name(services: &[ServiceInfo], hostnames: &[&str]) -> Option<String> {
    let mut best: Option<(u8, String)> = None;
    let mut offer = |rank: u8, name: &str| {
        let name = name.trim();
        if name.is_empty() || looks_like_id(name) {
            return;
        }
        if best
            .as_ref()
            .is_none_or(|(r, n)| (rank, name) < (*r, n.as_str()))
        {
            best = Some((rank, name.to_string()));
        }
    };
    for s in services {
        if s.service == "_googlecast._tcp" {
            if !s.is_cast_group()
                && let Some(name) = s.txt("fn")
            {
                offer(0, name);
            }
            continue;
        }
        let Some(rank) = instance_rank(&s.service) else {
            continue;
        };
        let name = match s.service.as_str() {
            // `00A0DEB81940@RX-V677`
            "_raop._tcp" => s.instance.split_once('@').map_or(&*s.instance, |(_, n)| n),
            // `nas [00:11:32:aa:bb:cc]`
            "_workstation._tcp" => s.instance.split(" [").next().unwrap_or(&s.instance),
            _ => &s.instance,
        };
        offer(rank, name);
    }
    if best.is_none()
        && let Some(h) = hostnames.iter().find(|h| meaningful_hostname(h))
    {
        return Some(h.to_string());
    }
    best.map(|(_, n)| n)
}

/// Host names some systems pick themselves rather than a person.
pub fn meaningful_hostname(h: &str) -> bool {
    let lower = h.to_ascii_lowercase();
    !looks_like_id(h)
        && ![
            "android",
            "fuchsia",
            "esp32",
            "esp8266",
            "espressif",
            "localhost",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
}

/// Serial numbers, UUIDs and hex IDs: a word with five or more digits, or a
/// run of ten hex digits (separators ignored) with three or more digits.
pub fn looks_like_id(s: &str) -> bool {
    let many_digits = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w.chars().filter(char::is_ascii_digit).count() >= 5);
    let compact: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ':'))
        .collect();
    let mut run = (0, 0); // (hex chars, digits)
    let mut hex_id = false;
    for c in compact.chars() {
        if c.is_ascii_hexdigit() {
            run.0 += 1;
            run.1 += c.is_ascii_digit() as usize;
            if run.0 >= 10 && run.1 >= 3 {
                hex_id = true;
            }
        } else {
            run = (0, 0);
        }
    }
    many_digits || hex_id
}

/// Manufacturer, model and kind as the services tell them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub type_hint: Option<DeviceType>,
}

pub fn summarize(services: &[ServiceInfo]) -> Summary {
    let find = |service: &str, key: &str| {
        services
            .iter()
            .filter(|s| s.service == service && !s.is_cast_group())
            .find_map(|s| s.txt(key))
            .map(str::to_string)
    };
    let printer = |key: &str| PRINTER_SERVICES.iter().find_map(|svc| find(svc, key));
    let model = find("_googlecast._tcp", "md")
        .or_else(|| find("_device-info._tcp", "model"))
        .or_else(|| find("_airplay._tcp", "model"))
        .or_else(|| printer("usb_MDL"))
        .or_else(|| printer("ty"))
        .or_else(|| find("_raop._tcp", "am"))
        .or_else(|| find("_hap._tcp", "md"));
    let apple = model.as_deref().and_then(apple_model);
    let manufacturer = find("_airplay._tcp", "manufacturer")
        .or_else(|| printer("usb_MFG"))
        .or_else(|| apple.map(|_| "Apple".to_string()));
    let has = |list: &[&str]| services.iter().any(|s| list.contains(&s.service.as_str()));
    let type_hint = apple.or_else(|| {
        if has(PRINTER_SERVICES) {
            Some(DeviceType::Printer)
        } else if has(&[
            "_hap._tcp",
            "_hap._udp",
            "_matter._tcp",
            "_smartthings._tcp",
        ]) {
            Some(DeviceType::SmartHome)
        } else {
            None
        }
    });
    Summary {
        manufacturer,
        model: model.map(|m| m.chars().take(128).collect()),
        type_hint,
    }
}

/// The kind of device an Apple model identifier (`MacBookPro18,3`) names.
fn apple_model(model: &str) -> Option<DeviceType> {
    const PREFIXES: &[(&str, DeviceType)] = &[
        ("MacBook", DeviceType::Laptop),
        ("iMac", DeviceType::Computer),
        ("Macmini", DeviceType::Computer),
        ("MacPro", DeviceType::Computer),
        ("Mac", DeviceType::Computer), // `Mac14,3` and newer
        ("iPhone", DeviceType::Phone),
        ("iPad", DeviceType::Tablet),
        ("iPod", DeviceType::Phone),
        ("AppleTV", DeviceType::MediaPlayer),
        ("AudioAccessory", DeviceType::Speaker), // HomePod
        ("Watch", DeviceType::Wearable),
    ];
    // Identifiers end in `<major>,<minor>`.
    let (head, minor) = model.rsplit_once(',')?;
    if minor.is_empty() || !minor.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let base = head.trim_end_matches(|c: char| c.is_ascii_digit());
    if base.len() == head.len() {
        return None;
    }
    PREFIXES
        .iter()
        .find(|(p, _)| base == *p || (base.starts_with(p) && *p != "Mac"))
        .map(|(_, t)| *t)
}

/// The TXT strings as a map: `key=value`, or a bare `key` with an empty
/// value. Keys are case-insensitive (RFC 6763): lowercased, except the
/// printer keys `usb_MFG`, `usb_MDL` and `usb_CMD`, which are written that
/// way. The first of repeated keys wins.
pub fn txt_map(strings: &[Vec<u8>]) -> BTreeMap<String, String> {
    const MAX_KEYS: usize = 48;
    const MAX_VALUE: usize = 256;
    let mut out = BTreeMap::new();
    for s in strings {
        let s = String::from_utf8_lossy(s);
        let (k, v) = s.split_once('=').unwrap_or((&s, ""));
        let k = k.trim();
        if k.is_empty() || out.len() >= MAX_KEYS {
            continue;
        }
        let key = match k.to_ascii_lowercase().as_str() {
            "usb_mfg" => "usb_MFG".to_string(),
            "usb_mdl" => "usb_MDL".to_string(),
            "usb_cmd" => "usb_CMD".to_string(),
            lower => lower.to_string(),
        };
        out.entry(key)
            .or_insert_with(|| v.chars().take(MAX_VALUE).collect());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(service: &str, instance: &str, txt: &[(&str, &str)]) -> ServiceInfo {
        ServiceInfo {
            service: service.into(),
            instance: instance.into(),
            txt: txt
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn names() {
        // Cast name beats instance names; cast groups are not the device.
        let s = [
            svc(
                "_googlecast._tcp",
                "Google-Cast-Group-50e3",
                &[("fn", "Main Floor"), ("md", "Google Cast Group")],
            ),
            svc(
                "_googlecast._tcp",
                "Google-Home-Mini-bf7f",
                &[("fn", "Kitchen speaker"), ("md", "Google Home Mini")],
            ),
            svc("_spotify-connect._tcp", "ce714afd-8262", &[]),
        ];
        assert_eq!(best_name(&s, &[]).as_deref(), Some("Kitchen speaker"));
        assert_eq!(best_name(&s[..1], &["den"]).as_deref(), Some("den"));

        let roku = [
            svc("_spotify-connect._tcp", "ce714afd-8262-57cb-9de6", &[]),
            svc("_airplay._tcp", "Master Bedroom Roku", &[]),
        ];
        assert_eq!(
            best_name(&roku, &["YJ00D6294158"]).as_deref(),
            Some("Master Bedroom Roku")
        );
        let yamaha = [
            svc("_http._tcp", "RX-V677", &[]),
            svc("_raop._tcp", "00A0DEB81940@Living Room", &[]),
            svc("_JB2XiOSApp._tcp", "iOSApp_B81940", &[]),
        ];
        assert_eq!(best_name(&yamaha, &[]).as_deref(), Some("Living Room"));
        let printer = [svc("_ipp._tcp", "Brother MFC-L3750CDW series", &[])];
        assert_eq!(
            best_name(&printer, &["BRN3C2AF4D73263"]).as_deref(),
            Some("Brother MFC-L3750CDW series")
        );
        let nas = [svc("_workstation._tcp", "nas [00:11:32:aa:bb:cc]", &[])];
        assert_eq!(best_name(&nas, &[]).as_deref(), Some("nas"));
    }

    #[test]
    fn hostnames() {
        for h in [
            "home",
            "nas",
            "RX-V677",
            "fernejo-laptop",
            "Joes-MacBook-Pro",
            "DESKTOP-4F2K9B1",
        ] {
            assert_eq!(best_name(&[], &[h]).as_deref(), Some(h), "{h}");
        }
        for h in [
            "YJ00D6294158",
            "BRN3C2AF4D73263",
            "hubv2-024fd5b000000b4ce",
            "7c5c541e329e45c38ebf5ec420633f22",
            "957a42d8-a89f-fbed-d00c-27f42ef90429",
            "fuchsia-1cf2-9a0b-540f",
            "Android_P10ZXWOO",
            "ZZCC61445",
        ] {
            assert_eq!(best_name(&[], &[h]), None, "{h}");
        }
        // The most recent meaningful one.
        assert_eq!(
            best_name(&[], &["YJ00D6294158", "den", "old"]).as_deref(),
            Some("den")
        );
    }

    #[test]
    fn summaries() {
        let cast = [svc(
            "_googlecast._tcp",
            "Chromecast-957a",
            &[("md", "Chromecast"), ("fn", "Backyard TV")],
        )];
        assert_eq!(
            summarize(&cast),
            Summary {
                manufacturer: None,
                model: Some("Chromecast".into()),
                type_hint: None
            }
        );
        let roku = [svc(
            "_airplay._tcp",
            "Den",
            &[("manufacturer", "Roku"), ("model", "4660X")],
        )];
        assert_eq!(summarize(&roku).manufacturer.as_deref(), Some("Roku"));
        assert_eq!(summarize(&roku).model.as_deref(), Some("4660X"));
        let printer = [
            svc("_http._tcp", "Brother", &[]),
            svc(
                "_ipp._tcp",
                "Brother MFC-L3750CDW series",
                &[
                    ("ty", "Brother MFC-L3750CDW series"),
                    ("usb_MFG", "Brother"),
                    ("usb_MDL", "MFC-L3750CDW series"),
                ],
            ),
        ];
        assert_eq!(
            summarize(&printer),
            Summary {
                manufacturer: Some("Brother".into()),
                model: Some("MFC-L3750CDW series".into()),
                type_hint: Some(DeviceType::Printer)
            }
        );
        let mac = [svc(
            "_device-info._tcp",
            "Joe's MacBook Pro",
            &[("model", "MacBookPro18,3")],
        )];
        assert_eq!(
            summarize(&mac),
            Summary {
                manufacturer: Some("Apple".into()),
                model: Some("MacBookPro18,3".into()),
                type_hint: Some(DeviceType::Laptop)
            }
        );
        let hub = [svc("_matter._tcp", "963403BDCD9A98C4", &[])];
        assert_eq!(summarize(&hub).type_hint, Some(DeviceType::SmartHome));
    }

    #[test]
    fn apple_models() {
        assert_eq!(apple_model("MacBookAir10,1"), Some(DeviceType::Laptop));
        assert_eq!(apple_model("Mac14,3"), Some(DeviceType::Computer));
        assert_eq!(apple_model("Macmini9,1"), Some(DeviceType::Computer));
        assert_eq!(apple_model("iPhone15,2"), Some(DeviceType::Phone));
        assert_eq!(apple_model("AppleTV6,2"), Some(DeviceType::MediaPlayer));
        assert_eq!(apple_model("AudioAccessory5,1"), Some(DeviceType::Speaker));
        assert_eq!(apple_model("4660X"), None);
        assert_eq!(apple_model("Machine1,2"), None);
    }

    #[test]
    fn txt_maps() {
        let m = txt_map(&[
            b"MD=Chromecast".to_vec(),
            b"md=second".to_vec(),
            b"usb_mfg=Brother".to_vec(),
            b"flag".to_vec(),
            b"=x".to_vec(),
        ]);
        assert_eq!(m.get("md").map(String::as_str), Some("Chromecast"));
        assert_eq!(m.get("usb_MFG").map(String::as_str), Some("Brother"));
        assert_eq!(m.get("flag").map(String::as_str), Some(""));
        assert_eq!(m.len(), 3);
    }
}
