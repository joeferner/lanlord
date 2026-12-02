//! Operating system guesses from DHCP fingerprints.
//!
//! The vendor class (option 60) names the DHCP client when present
//! (`MSFT 5.0`, `android-dhcp-14`, `dhcpcd-10.0.6:Linux-6.6.31:aarch64:...`,
//! `udhcp 1.36.1`). Without one, the parameter request list (option 55), the
//! options a client asks for in its own order, tells the client apart: each
//! DHCP implementation asks in a fixed order. Only well-known lists are
//! matched; anything else stays unknown rather than guessed.

use crate::device_type::DeviceType;

/// What a fingerprint says about the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsGuess {
    /// e.g. `Windows`, `Android 14`, `macOS`, `Linux (dhcpcd, Raspberry Pi)`.
    pub os: String,
    /// What the guess is based on: `vendor class` or `parameter list`.
    pub basis: &'static str,
    pub type_hint: Option<DeviceType>,
}

pub fn guess(vendor_class: Option<&str>, parameter_list: Option<&[u8]>) -> Option<OsGuess> {
    vendor_class
        .and_then(from_vendor_class)
        .map(|(os, hint)| OsGuess {
            os,
            basis: "vendor class",
            type_hint: hint,
        })
        .or_else(|| {
            parameter_list
                .and_then(from_parameter_list)
                .map(|(os, hint)| OsGuess {
                    os: os.to_string(),
                    basis: "parameter list",
                    type_hint: hint,
                })
        })
}

fn from_vendor_class(vc: &str) -> Option<(String, Option<DeviceType>)> {
    let lower = vc.to_ascii_lowercase();
    if lower.starts_with("msft") {
        return Some(("Windows".into(), Some(DeviceType::Computer)));
    }
    if let Some(version) = lower.strip_prefix("android-dhcp-") {
        let version = version.trim();
        let os = if version.is_empty() {
            "Android".to_string()
        } else {
            format!("Android {version}")
        };
        // Android also runs tablets, TVs and picture frames: no type.
        return Some((os, None));
    }
    if lower.starts_with("dhcpcd") {
        // dhcpcd-<version>:<os>-<kernel>:<arch>:<hardware>
        let mut parts = vc.split(':');
        let _client = parts.next();
        let os = parts
            .next()
            .and_then(|o| o.split('-').next())
            .filter(|o| !o.is_empty())
            .unwrap_or("Linux");
        let hardware = parts.nth(1).map(str::trim).filter(|h| !h.is_empty());
        return Some((
            match hardware {
                Some(h) => format!("{os} (dhcpcd, {h})"),
                None => format!("{os} (dhcpcd)"),
            },
            None,
        ));
    }
    if lower.starts_with("udhcp") {
        return Some(("Embedded Linux (BusyBox)".into(), None));
    }
    None
}

/// Parameter request lists of common DHCP clients, exactly as sent.
const PARAMETER_LISTS: &[(&[u8], &str, Option<DeviceType>)] = &[
    // Windows 10/11 (also sends vendor class `MSFT 5.0`).
    (
        &[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
        "Windows",
        Some(DeviceType::Computer),
    ),
    // macOS: Apple's client asks for NetBIOS (44, 46) and LDAP (95).
    (
        &[1, 121, 3, 6, 15, 108, 114, 119, 252, 95, 44, 46],
        "macOS",
        Some(DeviceType::Computer),
    ),
    (
        &[1, 121, 3, 6, 15, 119, 252, 95, 44, 46],
        "macOS",
        Some(DeviceType::Computer),
    ),
    // iOS / iPadOS / watchOS / tvOS: the same client without them.
    (
        &[1, 121, 3, 6, 15, 108, 114, 119, 252],
        "iOS",
        Some(DeviceType::Phone),
    ),
    (
        &[1, 121, 3, 6, 15, 108, 114, 119, 162, 252],
        "iOS",
        Some(DeviceType::Phone),
    ),
    (
        &[1, 121, 3, 6, 15, 119, 252],
        "iOS",
        Some(DeviceType::Phone),
    ),
    // ISC dhclient (Debian, Ubuntu servers, older NetworkManager).
    (
        &[1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42],
        "Linux (dhclient)",
        None,
    ),
    // NetworkManager's internal client (desktop Linux: Fedora, Ubuntu, ...).
    (
        &[
            1, 2, 6, 12, 15, 26, 28, 121, 3, 33, 40, 41, 42, 119, 249, 252,
        ],
        "Linux (NetworkManager)",
        None,
    ),
    // lwIP (ESP8266/ESP32 and other microcontrollers).
    (
        &[1, 3, 28, 6],
        "Embedded (lwIP)",
        Some(DeviceType::SmartHome),
    ),
    (
        &[1, 3, 28, 6, 15, 44, 46, 47, 31, 33, 121, 43],
        "Embedded (lwIP)",
        Some(DeviceType::SmartHome),
    ),
];

fn from_parameter_list(list: &[u8]) -> Option<(&'static str, Option<DeviceType>)> {
    PARAMETER_LISTS
        .iter()
        .find(|(l, _, _)| *l == list)
        .map(|(_, os, hint)| (*os, *hint))
}

/// `1,3,6,15`
pub fn format_list(list: &[u8]) -> String {
    list.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
}

/// The inverse of [`format_list`]; skips anything that is not a number.
pub fn parse_list(s: &str) -> Vec<u8> {
    s.split(',').filter_map(|p| p.trim().parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(vc: Option<&str>, list: &[u8]) -> Option<String> {
        guess(vc, Some(list)).map(|g| g.os)
    }

    #[test]
    fn vendor_classes() {
        assert_eq!(os(Some("MSFT 5.0"), &[]).as_deref(), Some("Windows"));
        let a = guess(Some("android-dhcp-14"), None).unwrap();
        assert_eq!(a.os, "Android 14");
        assert_eq!(a.basis, "vendor class");
        assert_eq!(a.type_hint, None, "Android is not only phones");
        assert_eq!(
            os(
                Some("dhcpcd-9.4.1:Linux-6.1.21-v8+:aarch64:Raspberry Pi"),
                &[]
            )
            .as_deref(),
            Some("Linux (dhcpcd, Raspberry Pi)")
        );
        assert_eq!(
            os(Some("dhcpcd-10.0.6"), &[]).as_deref(),
            Some("Linux (dhcpcd)")
        );
        assert_eq!(
            os(Some("udhcp 1.36.1"), &[]).as_deref(),
            Some("Embedded Linux (BusyBox)")
        );
    }

    #[test]
    fn parameter_lists() {
        assert_eq!(
            os(None, &[1, 121, 3, 6, 15, 108, 114, 119, 252, 95, 44, 46]).as_deref(),
            Some("macOS")
        );
        let ios = guess(None, Some(&[1, 121, 3, 6, 15, 108, 114, 119, 252])).unwrap();
        assert_eq!((ios.os.as_str(), ios.basis), ("iOS", "parameter list"));
        // iOS 18+ also asks for option 162 (DNR).
        assert_eq!(
            os(None, &[1, 121, 3, 6, 15, 108, 114, 119, 162, 252]).as_deref(),
            Some("iOS")
        );
        assert_eq!(os(None, &[1, 3, 28, 6]).as_deref(), Some("Embedded (lwIP)"));
        assert_eq!(
            os(
                None,
                &[
                    1, 2, 6, 12, 15, 26, 28, 121, 3, 33, 40, 41, 42, 119, 249, 252
                ]
            )
            .as_deref(),
            Some("Linux (NetworkManager)")
        );
        // Unknown vendor class: the list still counts.
        assert_eq!(
            os(
                Some("Roku"),
                &[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]
            )
            .as_deref(),
            Some("Windows")
        );
        assert_eq!(os(None, &[1, 3, 6]), None, "no guess for unknown lists");
        assert_eq!(guess(None, None), None);
    }

    #[test]
    fn lists_round_trip() {
        assert_eq!(format_list(&[1, 3, 6, 252]), "1,3,6,252");
        assert_eq!(parse_list("1,3, 6,x,252"), vec![1, 3, 6, 252]);
    }
}
