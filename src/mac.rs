//! MAC address parsing and normalization.

/// Normalizes a MAC address to lowercase, colon-separated form
/// (`aa:bb:cc:dd:ee:ff`). Accepts `:`, `-` or `.` separators, or none.
pub fn normalize(input: &str) -> Option<String> {
    let hex: String = input
        .trim()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let hex = hex.to_ascii_lowercase();
    let parts: Vec<&str> = (0..6).map(|i| &hex[i * 2..i * 2 + 2]).collect();
    Some(parts.join(":"))
}

/// Whether `mac` is already in normalized form. Everything is matched by
/// MAC, so a MAC in another notation would make a second device.
pub fn is_normalized(mac: &str) -> bool {
    normalize(mac).as_deref() == Some(mac)
}

/// Whether a MAC (any notation) is locally administered: the second-lowest
/// bit of the first octet is set (second hex digit 2, 6, A or E). Phones and
/// laptops use such random/private MACs for privacy, and so do virtual
/// interfaces; they belong to no vendor.
pub fn is_locally_administered(mac: &str) -> bool {
    mac.chars()
        .filter(char::is_ascii_hexdigit)
        .nth(1)
        .and_then(|c| c.to_digit(16))
        .is_some_and(|d| d & 0x2 != 0)
}

#[cfg(test)]
mod tests {
    use super::{is_locally_administered, is_normalized, normalize};

    #[test]
    fn locally_administered() {
        for mac in [
            "da:a1:19:00:00:01",
            "f6:00:00:00:00:00",
            "02-00-00-00-00-00",
            "AE:00:00:00:00:00",
        ] {
            assert!(is_locally_administered(mac), "{mac}");
        }
        for mac in [
            "00:a0:de:12:34:56",
            "08:bf:b8:17:24:0a",
            "fc:00:00:00:00:00",
            "",
        ] {
            assert!(!is_locally_administered(mac), "{mac}");
        }
    }

    #[test]
    fn normalized_form() {
        assert!(is_normalized("aa:bb:cc:dd:ee:ff"));
        for mac in [
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "aabbccddeeff",
            " aa:bb:cc:dd:ee:ff",
            "",
        ] {
            assert!(!is_normalized(mac), "{mac:?}");
        }
    }

    #[test]
    fn normalizes_formats() {
        for s in [
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "aabb.ccdd.eeff",
            " aabbccddeeff ",
        ] {
            assert_eq!(normalize(s).as_deref(), Some("aa:bb:cc:dd:ee:ff"), "{s}");
        }
    }

    #[test]
    fn rejects_invalid() {
        for s in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:gg",
            "aa:bb:cc:dd:ee:ff:00",
        ] {
            assert_eq!(normalize(s), None, "{s}");
        }
    }
}
