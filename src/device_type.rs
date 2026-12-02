//! Kinds of devices, and guessing one from what is known about a device.
//!
//! The guess uses the device name (set by the user or, later, from mDNS, DHCP
//! or the router) and the MAC vendor. Vendors that make many kinds of devices
//! (Apple, Samsung, Google, TP-Link, ...) are not used on their own.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

macro_rules! device_types {
    ($($variant:ident = $name:literal),+ $(,)?) => {
        /// What kind of device it is; the UI shows a matching icon.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum DeviceType {
            $($variant),+
        }

        impl DeviceType {
            pub const ALL: &[DeviceType] = &[$(DeviceType::$variant),+];

            /// The name used in the API and the database.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(DeviceType::$variant => $name),+
                }
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $($name => Some(DeviceType::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

device_types! {
    Router = "router",
    AccessPoint = "access_point",
    Switch = "switch",
    Computer = "computer",
    Laptop = "laptop",
    Phone = "phone",
    Tablet = "tablet",
    Tv = "tv",
    MediaPlayer = "media_player",
    Speaker = "speaker",
    SmartHome = "smart_home",
    Camera = "camera",
    Printer = "printer",
    Nas = "nas",
    Server = "server",
    GameConsole = "game_console",
    Wearable = "wearable",
    Other = "other",
}

use DeviceType::*;

/// Name keywords, checked in order (more specific first). `true` means the
/// keyword must be a whole word; otherwise it may be part of a word, as in
/// hostnames like `LGwebOSTV` or `DESKTOP-4F2K`.
const NAME_RULES: &[(&str, bool, DeviceType)] = &[
    ("nintendo", false, GameConsole),
    ("xbox", false, GameConsole),
    ("playstation", false, GameConsole),
    ("ps4", true, GameConsole),
    ("ps5", true, GameConsole),
    ("steamdeck", false, GameConsole),
    ("steam deck", false, GameConsole),
    ("iphone", false, Phone),
    ("android", false, Phone),
    ("galaxy", false, Phone),
    ("pixel", true, Phone),
    ("oneplus", false, Phone),
    ("phone", false, Phone),
    ("ipad", false, Tablet),
    ("tablet", false, Tablet),
    ("kindle", false, Tablet),
    ("macbook", false, Laptop),
    ("thinkpad", false, Laptop),
    ("laptop", false, Laptop),
    ("notebook", false, Laptop),
    ("chromebook", false, Laptop),
    ("imac", false, Computer),
    ("desktop", false, Computer),
    ("workstation", false, Computer),
    ("raspberrypi", false, Computer),
    ("raspberry", false, Computer),
    ("pc", true, Computer),
    ("printer", false, Printer),
    ("laserjet", false, Printer),
    ("officejet", false, Printer),
    ("deskjet", false, Printer),
    ("chromecast", false, MediaPlayer),
    ("appletv", false, MediaPlayer),
    ("apple tv", false, MediaPlayer),
    ("firetv", false, MediaPlayer),
    ("fire tv", false, MediaPlayer),
    ("roku", false, MediaPlayer),
    ("shield", true, MediaPlayer),
    ("webos", false, Tv),
    ("bravia", false, Tv),
    ("tv", true, Tv),
    ("television", false, Tv),
    ("homepod", false, Speaker),
    ("sonos", false, Speaker),
    ("echo", true, Speaker),
    ("speaker", false, Speaker),
    ("nest mini", false, Speaker),
    ("home mini", false, Speaker),
    ("nest audio", false, Speaker),
    ("google home", false, Speaker),
    ("soundbar", false, Speaker),
    ("nest hub", false, SmartHome),
    ("doorbell", false, Camera),
    ("camera", false, Camera),
    ("cam", true, Camera),
    ("synology", false, Nas),
    ("diskstation", false, Nas),
    ("nas", true, Nas),
    ("server", false, Server),
    ("router", false, Router),
    ("gateway", false, Router),
    ("deco", true, Router),
    ("access point", false, AccessPoint),
    ("ap", true, AccessPoint),
    ("switch", true, Switch),
    ("watch", false, Wearable),
    ("thermostat", false, SmartHome),
    ("plug", false, SmartHome),
    ("bulb", false, SmartHome),
    ("lamp", false, SmartHome),
    ("light", false, SmartHome),
    ("sensor", false, SmartHome),
    ("hue", true, SmartHome),
];

/// Vendors (IEEE organization names, lowercase substrings) that make one kind
/// of networked device.
const VENDOR_RULES: &[(&str, DeviceType)] = &[
    ("brother industries", Printer),
    ("seiko epson", Printer),
    ("lexmark", Printer),
    ("kyocera", Printer),
    ("ricoh", Printer),
    ("xerox", Printer),
    ("zebra technologies", Printer),
    ("sonos", Speaker),
    ("roku", MediaPlayer),
    ("nintendo", GameConsole),
    ("sony interactive entertainment", GameConsole),
    ("synology", Nas),
    ("qnap", Nas),
    ("raspberry pi", Computer),
    ("espressif", SmartHome),
    ("tuya", SmartHome),
    ("shelly", SmartHome),
    ("allterco", SmartHome),
    ("ecobee", SmartHome),
    ("nest labs", SmartHome),
    ("signify", SmartHome),
    ("philips lighting", SmartHome),
    ("lifx", SmartHome),
    ("smartthings", SmartHome),
    ("ikea of sweden", SmartHome),
    ("hikvision", Camera),
    ("dahua", Camera),
    ("axis communications", Camera),
    ("reolink", Camera),
    ("wyze", Camera),
    ("arlo", Camera),
    ("vizio", Tv),
    ("hisense", Tv),
    ("fitbit", Wearable),
    ("garmin", Wearable),
    ("eero", Router),
    ("ubiquiti", AccessPoint),
    ("ruckus", AccessPoint),
    ("aruba", AccessPoint),
    // PC motherboard and network-card makers.
    ("micro-star", Computer),
    ("asrock", Computer),
    ("giga-byte", Computer),
    ("intel corporate", Computer),
];

/// Guesses the kind of device from its name and MAC vendor; the name wins.
pub fn infer(name: Option<&str>, vendor: Option<&str>) -> Option<DeviceType> {
    name.and_then(infer_from_name)
        .or_else(|| vendor.and_then(infer_from_vendor))
}

/// Guesses from everything known, in order: the name, the model a device
/// reports, its UPnP device type, other hints in order (what its mDNS
/// services suggest, its operating system), then the vendors (MAC registry,
/// reported manufacturer).
pub fn infer_full(
    name: Option<&str>,
    model: Option<&str>,
    upnp_device_type: Option<&str>,
    hints: &[Option<DeviceType>],
    vendors: &[Option<&str>],
) -> Option<DeviceType> {
    name.and_then(infer_from_name)
        .or_else(|| model.and_then(infer_from_name))
        .or_else(|| upnp_device_type.and_then(infer_from_upnp))
        .or_else(|| hints.iter().flatten().next().copied())
        .or_else(|| vendors.iter().flatten().find_map(|v| infer_from_vendor(v)))
}

/// UPnP device types that tell the kind of device. Media renderers, servers
/// and DIAL receivers are left out: TVs, speakers, PCs and sticks all are.
fn infer_from_upnp(device_type: &str) -> Option<DeviceType> {
    let short = crate::ssdp::description::short_type(device_type).to_ascii_lowercase();
    Some(match short.as_str() {
        "internetgatewaydevice" => Router,
        "wlanaccesspointdevice" => AccessPoint,
        "printer" | "printerbasic" | "printerenhanced" | "scanner" => Printer,
        "digitalsecuritycamera" => Camera,
        "zoneplayer" => Speaker,
        "remotecontrolreceiver" => Tv,
        _ => return None,
    })
}

fn infer_from_name(name: &str) -> Option<DeviceType> {
    // Separators become spaces so "Living-Room_TV" matches "tv" as a word.
    let text: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let words: Vec<&str> = text.split_whitespace().collect();
    let joined = words.join(" ");
    NAME_RULES.iter().find_map(|&(keyword, whole_word, kind)| {
        let hit = if whole_word {
            if keyword.contains(' ') {
                format!(" {joined} ").contains(&format!(" {keyword} "))
            } else {
                words.contains(&keyword)
            }
        } else {
            joined.contains(keyword) || words.concat().contains(&keyword.replace(' ', ""))
        };
        hit.then_some(kind)
    })
}

fn infer_from_vendor(vendor: &str) -> Option<DeviceType> {
    let vendor = vendor.to_lowercase();
    VENDOR_RULES
        .iter()
        .find_map(|&(needle, kind)| vendor.contains(needle).then_some(kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_from_upnp_data() {
        // The name wins, then the model, then the UPnP type, then vendors.
        assert_eq!(
            infer_full(Some("Kitchen TV"), Some("Sonos One"), None, &[], &[]),
            Some(Tv)
        );
        assert_eq!(
            infer_full(None, Some("Sonos One"), None, &[], &[]),
            Some(Speaker)
        );
        assert_eq!(
            infer_full(
                None,
                Some("HL-L2350DW"),
                Some("urn:schemas-upnp-org:device:Printer:1"),
                &[],
                &[]
            ),
            Some(Printer)
        );
        assert_eq!(
            infer_full(
                None,
                None,
                Some("urn:schemas-upnp-org:device:InternetGatewayDevice:2"),
                &[],
                &[]
            ),
            Some(Router)
        );
        assert_eq!(
            infer_full(
                None,
                None,
                Some("urn:schemas-upnp-org:device:MediaRenderer:1"),
                &[],
                &[None, Some("Roku, Inc.")]
            ),
            Some(MediaPlayer)
        );
        assert_eq!(
            infer_full(
                None,
                None,
                Some("urn:schemas-upnp-org:device:MediaRenderer:1"),
                &[],
                &[]
            ),
            None
        );
        // mDNS services come after the UPnP type, before vendors.
        assert_eq!(
            infer_full(
                None,
                None,
                None,
                &[None, Some(Printer)],
                &[Some("Roku, Inc.")]
            ),
            Some(Printer)
        );
        assert_eq!(
            infer_full(None, Some("Google Nest Hub"), None, &[], &[]),
            Some(SmartHome)
        );
        assert_eq!(
            infer_full(None, Some("Google Home"), None, &[], &[]),
            Some(Speaker)
        );
    }

    #[test]
    fn names() {
        let cases = [
            ("Pixel 9", Some(Phone)),
            ("Johns-iPhone", Some(Phone)),
            ("Galaxy-S21", Some(Phone)),
            ("LGwebOSTV", Some(Tv)),
            ("Living-Room_TV", Some(Tv)),
            ("DESKTOP-4F2K9", Some(Computer)),
            ("raspberrypi", Some(Computer)),
            ("HP LaserJet Pro", Some(Printer)),
            ("Nintendo Switch", Some(GameConsole)),
            ("Office switch", Some(Switch)),
            ("Kitchen Echo", Some(Speaker)),
            ("Front doorbell", Some(Camera)),
            ("Apple Watch", Some(Wearable)),
            ("Hallway light", Some(SmartHome)),
            // Whole-word keywords do not match inside other words.
            ("Captain", None),
            ("Pixelbook Go", None),
            ("Tvheadend box", None),
            ("Home", None),
        ];
        for (name, want) in cases {
            assert_eq!(infer(Some(name), None), want, "{name}");
        }
    }

    #[test]
    fn vendors() {
        assert_eq!(infer(None, Some("Brother Industries, LTD.")), Some(Printer));
        assert_eq!(infer(None, Some("Espressif Inc.")), Some(SmartHome));
        assert_eq!(infer(None, Some("Apple, Inc.")), None);
        assert_eq!(infer(None, None), None);
    }

    #[test]
    fn name_beats_vendor() {
        assert_eq!(
            infer(Some("NAS"), Some("Micro-Star INTL CO., LTD.")),
            Some(Nas)
        );
        assert_eq!(
            infer(Some("Home"), Some("Micro-Star INTL CO., LTD.")),
            Some(Computer)
        );
    }

    #[test]
    fn names_round_trip() {
        for &kind in DeviceType::ALL {
            assert_eq!(DeviceType::parse(kind.as_str()), Some(kind));
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
        }
    }
}
