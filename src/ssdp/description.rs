//! UPnP device descriptions: the XML document at an SSDP `LOCATION`.
//!
//! ```xml
//! <root xmlns="urn:schemas-upnp-org:device-1-0">
//!   <device>
//!     <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
//!     <friendlyName>Living Room</friendlyName>
//!     <manufacturer>Sonos, Inc.</manufacturer>
//!     <modelName>Sonos One</modelName>
//!     ...
//!     <deviceList>...embedded devices...</deviceList>
//!   </device>
//! </root>
//! ```
//!
//! Only the root device's own fields are read, not those of embedded devices.

use quick_xml::{Reader, events::Event};

/// What a device description says about the root device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Description {
    /// e.g. `urn:schemas-upnp-org:device:MediaRenderer:1`
    pub device_type: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub model_description: Option<String>,
}

const MAX_FIELD: usize = 256;

pub fn parse(xml: &str) -> anyhow::Result<Description> {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut out = Description::default();
    let mut saw_root_device = false;
    loop {
        match reader.read_event()? {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_string();
                path.push(name);
                text.clear();
                if path.len() == 2 && path[0] == "root" && path[1] == "device" {
                    saw_root_device = true;
                }
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::CData(t) => text.push_str(&t.into_inner()),
            Event::GeneralRef(r) => {
                if let Ok(Some(c)) = r.resolve_char_ref() {
                    text.push(c);
                } else {
                    text.push_str(match r.xml10_content().as_ref() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        _ => "",
                    });
                }
            }
            Event::End(_) => {
                // root / device / <field>
                if path.len() == 3 && path[0] == "root" && path[1] == "device" {
                    let value = Some(text.trim())
                        .filter(|v| !v.is_empty())
                        .map(|v| v.chars().take(MAX_FIELD).collect::<String>());
                    let slot = match path[2].as_str() {
                        "deviceType" => Some(&mut out.device_type),
                        "friendlyName" => Some(&mut out.friendly_name),
                        "manufacturer" => Some(&mut out.manufacturer),
                        "modelName" => Some(&mut out.model_name),
                        "modelNumber" => Some(&mut out.model_number),
                        "modelDescription" => Some(&mut out.model_description),
                        _ => None,
                    };
                    if let Some(slot) = slot
                        && slot.is_none()
                    {
                        *slot = value;
                    }
                }
                path.pop();
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    anyhow::ensure!(
        saw_root_device,
        "not a UPnP device description (no root/device)"
    );
    Ok(out)
}

/// The short form of a UPnP device type, e.g. `MediaRenderer` for
/// `urn:schemas-upnp-org:device:MediaRenderer:1`.
pub fn short_type(device_type: &str) -> &str {
    let mut parts = device_type.rsplit(':');
    let last = parts.next().unwrap_or(device_type);
    // The version: `1`, or `1-0` (Roku).
    if !last.is_empty()
        && last
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '.')
    {
        parts.next().unwrap_or(last)
    } else {
        last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SONOS: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>
    <friendlyName>192.168.1.20 - Sonos One - RINCON_000E58</friendlyName>
    <manufacturer>Sonos, Inc.</manufacturer>
    <modelNumber>S18</modelNumber>
    <modelDescription>Sonos One</modelDescription>
    <modelName>Sonos One</modelName>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
        <friendlyName>Living Room - Sonos One Media Renderer</friendlyName>
        <manufacturer>Embedded Inc.</manufacturer>
      </device>
    </deviceList>
  </device>
</root>"#;

    #[test]
    fn root_device_fields_only() {
        let d = parse(SONOS).unwrap();
        assert_eq!(
            d.device_type.as_deref(),
            Some("urn:schemas-upnp-org:device:ZonePlayer:1")
        );
        assert_eq!(
            d.friendly_name.as_deref(),
            Some("192.168.1.20 - Sonos One - RINCON_000E58")
        );
        assert_eq!(d.manufacturer.as_deref(), Some("Sonos, Inc."));
        assert_eq!(d.model_name.as_deref(), Some("Sonos One"));
        assert_eq!(d.model_number.as_deref(), Some("S18"));
        assert_eq!(d.model_description.as_deref(), Some("Sonos One"));
    }

    #[test]
    fn entities_prefixes_and_cdata() {
        let xml = r#"<s:root xmlns:s="urn:schemas-upnp-org:device-1-0"><s:device>
            <s:friendlyName>Tom &amp; Jerry&#39;s TV</s:friendlyName>
            <s:manufacturer><![CDATA[LG Electronics]]></s:manufacturer>
            <s:modelName>   </s:modelName>
        </s:device></s:root>"#;
        let d = parse(xml).unwrap();
        assert_eq!(d.friendly_name.as_deref(), Some("Tom & Jerry's TV"));
        assert_eq!(d.manufacturer.as_deref(), Some("LG Electronics"));
        assert_eq!(d.model_name, None, "blank is no value");
    }

    #[test]
    fn rejects_other_documents() {
        assert!(parse("<html><body>hello</body></html>").is_err());
        assert!(parse("<root><device><friendlyName>x</root>").is_err());
    }

    #[test]
    fn short_types() {
        assert_eq!(
            short_type("urn:schemas-upnp-org:device:MediaRenderer:1"),
            "MediaRenderer"
        );
        assert_eq!(short_type("urn:dial-multiscreen-org:device:dial:1"), "dial");
        assert_eq!(short_type("Basic"), "Basic");
        assert_eq!(short_type("urn:roku-com:device:player:1-0"), "player");
    }
}
