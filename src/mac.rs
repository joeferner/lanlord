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

#[cfg(test)]
mod tests {
    use super::normalize;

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
