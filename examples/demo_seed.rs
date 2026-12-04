//! Fills a new SQLite database with a made-up home network, for screenshots
//! and demos. Nothing in it comes from a real network: the device names,
//! host names and addresses are invented (the MACs use real vendor prefixes,
//! so vendors show, with made-up device parts).
//!
//! It goes through the same database code as the scanner and the listeners:
//! a week of sweeps (so presence, IP history and the events feed are real
//! history), one Deco poll, DHCP messages, UPnP descriptions and mDNS
//! announcements, then the edits a user would make. Times are relative to
//! now, so online states and "new" badges are right whenever it runs.
//!
//! SSDP, mDNS and DHCP listening are turned off in the settings it saves, so
//! a lanlord serving the database adds nothing from the network it runs on;
//! run it with `LANLORD_SCAN__ENABLED=false` (see `scripts/screenshots.sh`).
//!
//! Usage: cargo run --example demo_seed -- demo.db

use std::{collections::BTreeMap, net::Ipv4Addr};

use anyhow::Context;
use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc, Weekday};
use lanlord::{
    db::{Db, DeviceChanges, MdnsServiceSeen, NewDevice, SeenHost, Settings, UpnpFetch},
    device_type::DeviceType,
    dhcp::packet::ClientMessage,
    router::{Reservation, RouterClient, RouterNode, RouterSnapshot},
};

/// Hours from UTC of the made-up household's clock (US Central, winter), for
/// daily routines. `scripts/screenshots.mjs` shows the pages in that zone.
const LOCAL_OFFSET_HOURS: i64 = -6;
/// History length and sweep interval.
const DAYS: i64 = 7;
const SWEEP_MINUTES: i64 = 10;

/// When a device is on the network.
#[derive(Debug, Clone, Copy, Default)]
enum Presence {
    #[default]
    Always,
    /// Between these local hours every day (`from` > `to` wraps midnight).
    Hours(u32, u32),
    /// Away between these local hours on weekdays.
    AwayWeekdays(u32, u32),
    /// Only between these many hours ago.
    Window(i64, i64),
    /// Joined this many hours ago.
    Since(i64),
}

impl Presence {
    fn at(self, t: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        let local = t + TimeDelta::hours(LOCAL_OFFSET_HOURS);
        let hour = local.hour();
        let between = |from: u32, to: u32| {
            if from <= to {
                (from..to).contains(&hour)
            } else {
                hour >= from || hour < to
            }
        };
        match self {
            Presence::Always => true,
            Presence::Hours(from, to) => between(from, to),
            Presence::AwayWeekdays(from, to) => {
                matches!(local.weekday(), Weekday::Sat | Weekday::Sun) || !between(from, to)
            }
            Presence::Window(from, to) => {
                t >= now - TimeDelta::hours(from) && t < now - TimeDelta::hours(to)
            }
            Presence::Since(ago) => t >= now - TimeDelta::hours(ago),
        }
    }
}

/// What the Deco says about a client.
#[derive(Debug, Clone, Copy)]
struct Client {
    name: &'static str,
    connection: &'static str,
    client_type: &'static str,
    /// MAC of the Deco unit it is connected to (Wi-Fi only).
    access_point: Option<&'static str>,
}

/// One of the Deco's own units.
#[derive(Debug, Clone, Copy)]
struct Unit {
    name: &'static str,
    role: &'static str,
    backhaul: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
struct Dhcp {
    hostname: Option<&'static str>,
    vendor_class: Option<&'static str>,
    parameter_list: &'static [u8],
}

#[derive(Debug, Clone, Copy)]
struct Upnp {
    /// Path of the description URL on the device.
    path: &'static str,
    port: u16,
    server: &'static str,
    device_type: &'static str,
    friendly_name: &'static str,
    manufacturer: &'static str,
    model_name: &'static str,
    model_number: Option<&'static str>,
    model_description: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
struct Service {
    service: &'static str,
    instance: &'static str,
    port: u16,
    txt: &'static [(&'static str, &'static str)],
}

/// What the user sets on the device page.
#[derive(Debug, Clone, Copy, Default)]
struct User {
    name: Option<&'static str>,
    location: Option<&'static str>,
    tags: &'static [&'static str],
    known: bool,
    watched: bool,
    device_type: Option<DeviceType>,
    comments: Option<&'static str>,
    /// MAC (or name, for a device without one) of the device it is plugged
    /// into, and the port.
    connected_to: Option<(&'static str, &'static str)>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Demo {
    mac: &'static str,
    ip: &'static str,
    /// The address it had until this many hours ago.
    old_ip: Option<(i64, &'static str)>,
    presence: Presence,
    client: Option<Client>,
    unit: Option<Unit>,
    reserved: bool,
    dhcp: Option<Dhcp>,
    upnp: &'static [Upnp],
    mdns_host: Option<&'static str>,
    mdns: &'static [Service],
    user: User,
}

const DECO_OFFICE: &str = "00:14:78:4e:21:a0";
const DECO_LIVING: &str = "00:14:78:4e:21:b4";
const DECO_BASEMENT: &str = "00:14:78:4e:21:c8";
const OFFICE_SWITCH: &str = "Office switch";

const WINDOWS: &[u8] = &[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252];
const MACOS: &[u8] = &[1, 121, 3, 6, 15, 108, 114, 119, 252, 95, 44, 46];
const IOS: &[u8] = &[1, 121, 3, 6, 15, 108, 114, 119, 252];
const LWIP: &[u8] = &[1, 3, 28, 6];
const ANDROID: &[u8] = &[1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 114, 108];
const DHCPCD: &[u8] = &[1, 121, 33, 3, 6, 12, 15, 26, 28, 42, 51, 54, 58, 59, 119];

fn network() -> Vec<Demo> {
    let deco = |name, role, backhaul| Unit {
        name,
        role,
        backhaul,
    };
    let wifi = |name, client_type, connection, ap| Client {
        name,
        connection,
        client_type,
        access_point: Some(ap),
    };
    let wired = |name, client_type| Client {
        name,
        connection: "wired",
        client_type,
        access_point: None,
    };
    vec![
        Demo {
            mac: DECO_OFFICE,
            ip: "192.168.68.1",
            unit: Some(deco("Office", "main", None)),
            user: User {
                location: Some("Office"),
                known: true,
                watched: true,
                device_type: Some(DeviceType::Router),
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: DECO_LIVING,
            ip: "192.168.68.2",
            unit: Some(deco("Living Room", "satellite", Some("5 GHz"))),
            user: User {
                location: Some("Living Room"),
                known: true,
                device_type: Some(DeviceType::AccessPoint),
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: DECO_BASEMENT,
            ip: "192.168.68.3",
            unit: Some(deco("Basement", "satellite", Some("wired"))),
            user: User {
                location: Some("Basement"),
                known: true,
                device_type: Some(DeviceType::AccessPoint),
                ..User::default()
            },
            ..Demo::default()
        },
        // The device the device-page screenshot shows: every card has data.
        Demo {
            mac: "00:a1:59:3c:7d:12",
            ip: "192.168.68.20",
            old_ip: Some((5 * 24 + 3, "192.168.68.57")),
            client: Some(wifi("LG webOS TV", "entertainment", "5 GHz", DECO_LIVING)),
            reserved: true,
            dhcp: Some(Dhcp {
                hostname: Some("LGwebOSTV"),
                vendor_class: Some("udhcp 1.31.1"),
                parameter_list: &[1, 3, 6, 12, 15, 28, 42],
            }),
            upnp: &[
                Upnp {
                    path: "/udap/api/data?target=rootservice.xml",
                    port: 1690,
                    server: "WebOS/1.5 UPnP/1.0 webOS TV/Version 0.9",
                    device_type: "urn:schemas-upnp-org:device:MediaRenderer:1",
                    friendly_name: "[LG] webOS TV OLED55C3PUA",
                    manufacturer: "LG Electronics",
                    model_name: "OLED55C3PUA",
                    model_number: Some("1.0"),
                    model_description: Some("LG WebOSTV"),
                },
                Upnp {
                    path: "/dial/description.xml",
                    port: 36866,
                    server: "Linux/4.4.84 UPnP/1.0 LGE WebOS TV LGE_DLNA_SDK/1.6.0/04.30.13 DLNADOC/1.50",
                    device_type: "urn:dial-multiscreen-org:device:dial:1",
                    friendly_name: "[LG] webOS TV OLED55C3PUA",
                    manufacturer: "LG Electronics",
                    model_name: "OLED55C3PUA",
                    model_number: None,
                    model_description: None,
                },
            ],
            mdns_host: Some("LGwebOSTV"),
            mdns: &[
                Service {
                    service: "_airplay._tcp",
                    instance: "Living Room TV",
                    port: 7000,
                    txt: &[
                        ("manufacturer", "LG Electronics"),
                        ("model", "OLED55C3PUA"),
                        ("srcvers", "377.40.00"),
                        ("features", "0x7F8AD0,0x38BCF46"),
                    ],
                },
                Service {
                    service: "_hap._tcp",
                    instance: "Living Room TV",
                    port: 44201,
                    txt: &[("md", "OLED55C3PUA"), ("ci", "31"), ("sf", "0")],
                },
                Service {
                    service: "_raop._tcp",
                    instance: "7A2C4E9D1B03@Living Room TV",
                    port: 7000,
                    txt: &[("am", "OLED55C3PUA"), ("tp", "UDP")],
                },
            ],
            user: User {
                name: Some("Living Room TV"),
                location: Some("Living Room"),
                tags: &["Media"],
                known: true,
                comments: Some("Wall-mounted above the fireplace."),
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:04:3c:91:a2:5e",
            ip: "192.168.68.21",
            client: Some(wifi("Sonos One", "entertainment", "2.4 GHz", DECO_LIVING)),
            dhcp: Some(Dhcp {
                hostname: Some("SonosZP"),
                vendor_class: None,
                parameter_list: &[1, 3, 6, 12, 15, 28, 42, 40],
            }),
            upnp: &[Upnp {
                path: "/xml/device_description.xml",
                port: 1400,
                server: "Linux UPnP/1.0 Sonos/79.1-52020 (ZPS18)",
                device_type: "urn:schemas-upnp-org:device:ZonePlayer:1",
                friendly_name: "192.168.68.21 - Sonos One - RINCON_00043C91A25E01400",
                manufacturer: "Sonos, Inc.",
                model_name: "Sonos One",
                model_number: Some("S18"),
                model_description: Some("Sonos One"),
            }],
            mdns_host: Some("Sonos-00043C91A25E"),
            mdns: &[
                Service {
                    service: "_sonos._tcp",
                    instance: "Kitchen",
                    port: 1443,
                    txt: &[("info", "/api/v1/players/RINCON_00043C91A25E01400/info")],
                },
                Service {
                    service: "_raop._tcp",
                    instance: "00043C91A25E@Kitchen",
                    port: 7000,
                    txt: &[("am", "One"), ("tp", "UDP")],
                },
                Service {
                    service: "_spotify-connect._tcp",
                    instance: "Kitchen",
                    port: 1400,
                    txt: &[("CPath", "/spotifyzc"), ("VERSION", "1.0")],
                },
            ],
            user: User {
                location: Some("Kitchen"),
                tags: &["Media"],
                known: true,
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:11:32:6e:0f:4b",
            ip: "192.168.68.10",
            client: Some(wired("DS920plus", "pc")),
            reserved: true,
            upnp: &[Upnp {
                path: "/description.xml",
                port: 5000,
                server: "Synology/DSM/192.168.68.10",
                device_type: "urn:schemas-upnp-org:device:Basic:1",
                friendly_name: "DS920plus (DS920+)",
                manufacturer: "Synology",
                model_name: "DS920+",
                model_number: Some("DS920+"),
                model_description: Some("Synology NAS"),
            }],
            mdns_host: Some("DS920plus"),
            mdns: &[
                Service {
                    service: "_device-info._tcp",
                    instance: "DS920plus",
                    port: 0,
                    txt: &[("model", "Xserve")],
                },
                Service {
                    service: "_smb._tcp",
                    instance: "DS920plus",
                    port: 445,
                    txt: &[],
                },
                Service {
                    service: "_http._tcp",
                    instance: "DS920plus",
                    port: 5000,
                    txt: &[
                        ("vendor", "Synology"),
                        ("model", "DS920+"),
                        ("version_major", "7"),
                    ],
                },
            ],
            user: User {
                name: Some("Synology NAS"),
                location: Some("Office"),
                tags: &["Backup", "Server"],
                known: true,
                watched: true,
                device_type: Some(DeviceType::Nas),
                comments: Some("Nightly backups of both laptops; Time Machine share."),
                connected_to: Some((OFFICE_SWITCH, "3")),
            },
            ..Demo::default()
        },
        Demo {
            mac: "28:cd:c1:07:5a:e3",
            ip: "192.168.68.11",
            client: Some(wired("pihole", "pc")),
            reserved: true,
            dhcp: Some(Dhcp {
                hostname: Some("pihole"),
                vendor_class: Some("dhcpcd-9.4.1:Linux-6.6.31+rpt-rpi-v8:aarch64:Raspberry Pi"),
                parameter_list: DHCPCD,
            }),
            mdns_host: Some("pihole"),
            mdns: &[
                Service {
                    service: "_ssh._tcp",
                    instance: "pihole",
                    port: 22,
                    txt: &[],
                },
                Service {
                    service: "_workstation._tcp",
                    instance: "pihole [28:cd:c1:07:5a:e3]",
                    port: 9,
                    txt: &[],
                },
            ],
            user: User {
                name: Some("Pi-hole"),
                location: Some("Basement"),
                tags: &["Server"],
                known: true,
                watched: true,
                device_type: Some(DeviceType::Server),
                comments: Some("DNS for the whole house: if it is down, nothing resolves."),
                connected_to: Some((DECO_BASEMENT, "LAN 1")),
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:1b:a9:52:c8:30",
            ip: "192.168.68.30",
            // No name from the Deco or DHCP: mDNS names it after its model.
            client: Some(wifi("", "printer", "2.4 GHz", DECO_OFFICE)),
            dhcp: Some(Dhcp {
                hostname: None,
                vendor_class: None,
                parameter_list: &[1, 3, 6, 15, 44, 46, 47, 12],
            }),
            mdns_host: Some("BRW001BA952C830"),
            mdns: &[
                Service {
                    service: "_ipp._tcp",
                    instance: "Brother HL-L2350DW series",
                    port: 631,
                    txt: &[
                        ("ty", "Brother HL-L2350DW series"),
                        ("product", "(Brother HL-L2350DW series)"),
                        ("note", "Office"),
                        ("Color", "F"),
                        ("Duplex", "T"),
                    ],
                },
                Service {
                    service: "_printer._tcp",
                    instance: "Brother HL-L2350DW series",
                    port: 515,
                    txt: &[("ty", "Brother HL-L2350DW series")],
                },
            ],
            user: User {
                location: Some("Office"),
                known: true,
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "f0:18:98:3a:61:d7",
            ip: "192.168.68.40",
            presence: Presence::Hours(7, 23),
            client: Some(wifi("Alexs-MacBook-Air", "pc", "5 GHz", DECO_OFFICE)),
            dhcp: Some(Dhcp {
                hostname: Some("Alexs-MacBook-Air"),
                vendor_class: None,
                parameter_list: MACOS,
            }),
            mdns_host: Some("Alexs-MacBook-Air"),
            mdns: &[
                Service {
                    service: "_companion-link._tcp",
                    instance: "Alex's MacBook Air",
                    port: 49152,
                    txt: &[("rpBA", "3A:1C:9E:44:0B:7F"), ("rpVr", "550.13")],
                },
                Service {
                    service: "_device-info._tcp",
                    instance: "Alex's MacBook Air",
                    port: 0,
                    txt: &[("model", "Mac15,12"), ("osxvers", "25")],
                },
            ],
            user: User {
                location: Some("Office"),
                tags: &["Family"],
                known: true,
                device_type: Some(DeviceType::Laptop),
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            // A private (randomized) MAC, as phones use.
            mac: "a6:5c:12:9e:44:01",
            ip: "192.168.68.41",
            old_ip: Some((3 * 24 + 8, "192.168.68.63")),
            presence: Presence::AwayWeekdays(8, 18),
            client: Some(wifi("Alexs-iPhone", "phone", "5 GHz", DECO_LIVING)),
            dhcp: Some(Dhcp {
                hostname: Some("Alexs-iPhone"),
                vendor_class: None,
                parameter_list: IOS,
            }),
            user: User {
                name: Some("Alex's iPhone"),
                tags: &["Family"],
                known: true,
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "e2:7b:30:c4:19:8a",
            ip: "192.168.68.42",
            presence: Presence::AwayWeekdays(7, 17),
            client: Some(wifi("Pixel-8", "phone", "5 GHz", DECO_BASEMENT)),
            dhcp: Some(Dhcp {
                hostname: Some("Pixel-8"),
                vendor_class: Some("android-dhcp-15"),
                parameter_list: ANDROID,
            }),
            user: User {
                name: Some("Sam's Pixel"),
                tags: &["Family"],
                known: true,
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "44:61:32:8b:d0:17",
            ip: "192.168.68.50",
            client: Some(wifi("ecobee", "iot_device", "2.4 GHz", DECO_LIVING)),
            dhcp: Some(Dhcp {
                hostname: Some("ecobee"),
                vendor_class: None,
                parameter_list: LWIP,
            }),
            mdns_host: Some("ecobee-8bd017"),
            mdns: &[Service {
                service: "_hap._tcp",
                instance: "Hallway Thermostat",
                port: 1200,
                txt: &[("md", "ecobee3 lite"), ("ci", "9"), ("sf", "0")],
            }],
            user: User {
                name: Some("Thermostat"),
                location: Some("Living Room"),
                tags: &["IoT"],
                known: true,
                watched: true,
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:17:88:a4:6c:2f",
            ip: "192.168.68.51",
            client: Some(wired("Hue Bridge", "iot_device")),
            dhcp: Some(Dhcp {
                hostname: Some("Philips-hue"),
                vendor_class: None,
                parameter_list: &[1, 3, 28, 6, 15, 44, 46, 47, 31, 33, 121, 43],
            }),
            upnp: &[Upnp {
                path: "/description.xml",
                port: 80,
                server: "Hue/1.0 UPnP/1.0 IpBridge/1.66.0",
                device_type: "urn:schemas-upnp-org:device:Basic:1",
                friendly_name: "Hue Bridge (192.168.68.51)",
                manufacturer: "Signify",
                model_name: "Philips hue bridge 2015",
                model_number: Some("BSB002"),
                model_description: Some("Philips hue Personal Wireless Lighting"),
            }],
            mdns_host: Some("Philips-hue"),
            mdns: &[
                Service {
                    service: "_hue._tcp",
                    instance: "Hue Bridge - 6C2FA4",
                    port: 443,
                    txt: &[("bridgeid", "001788fffea46c2f"), ("modelid", "BSB002")],
                },
                Service {
                    service: "_hap._tcp",
                    instance: "Hue Bridge - 6C2FA4",
                    port: 8080,
                    txt: &[("md", "BSB002"), ("ci", "2")],
                },
            ],
            user: User {
                location: Some("Living Room"),
                tags: &["IoT"],
                known: true,
                connected_to: Some((DECO_LIVING, "LAN 2")),
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:4b:12:3a:7f:1c",
            ip: "192.168.68.52",
            client: Some(wifi(
                "shellyplug-s-3A7F1C",
                "iot_device",
                "2.4 GHz",
                DECO_BASEMENT,
            )),
            dhcp: Some(Dhcp {
                hostname: Some("shellyplug-s-3A7F1C"),
                vendor_class: None,
                parameter_list: LWIP,
            }),
            user: User {
                location: Some("Basement"),
                tags: &["IoT"],
                known: true,
                comments: Some("Dehumidifier."),
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:0d:4b:6e:93:b2",
            ip: "192.168.68.22",
            client: Some(wifi("Bedroom Roku", "entertainment", "5 GHz", DECO_OFFICE)),
            dhcp: Some(Dhcp {
                hostname: Some("Bedroom-Roku"),
                vendor_class: None,
                parameter_list: &[1, 3, 6, 15, 12, 28, 42],
            }),
            upnp: &[Upnp {
                path: "/",
                port: 8060,
                server: "Roku/12.5.0 UPnP/1.0 Roku/12.5.0",
                device_type: "urn:roku-com:device:player:1-0",
                friendly_name: "Bedroom Roku",
                manufacturer: "Roku",
                model_name: "Roku Express 4K+",
                model_number: Some("3941X"),
                model_description: Some("Roku Streaming Player Network Media"),
            }],
            mdns_host: Some("Bedroom-Roku"),
            mdns: &[Service {
                service: "_airplay._tcp",
                instance: "Bedroom Roku",
                port: 7000,
                txt: &[("manufacturer", "Roku"), ("model", "3941X")],
            }],
            user: User {
                location: Some("Bedroom"),
                tags: &["Media"],
                known: true,
                ..User::default()
            },
            ..Demo::default()
        },
        Demo {
            mac: "00:09:bf:d2:44:6e",
            ip: "192.168.68.43",
            presence: Presence::Hours(17, 22),
            client: Some(wifi("Nintendo Switch", "game", "5 GHz", DECO_LIVING)),
            dhcp: Some(Dhcp {
                hostname: None,
                vendor_class: None,
                parameter_list: &[1, 3, 6, 15, 28, 33],
            }),
            user: User {
                name: Some("Switch"),
                location: Some("Living Room"),
                tags: &["Family"],
                known: true,
                device_type: Some(DeviceType::GameConsole),
                ..User::default()
            },
            ..Demo::default()
        },
        // A visitor's laptop: here for a couple of days, never named.
        Demo {
            mac: "00:12:f0:8c:5d:21",
            ip: "192.168.68.61",
            presence: Presence::Window(4 * 24 + 6, 2 * 24 + 15),
            client: Some(wifi("DESKTOP-7QK2M4L", "pc", "5 GHz", DECO_LIVING)),
            dhcp: Some(Dhcp {
                hostname: Some("DESKTOP-7QK2M4L"),
                vendor_class: Some("MSFT 5.0"),
                parameter_list: WINDOWS,
            }),
            ..Demo::default()
        },
        // Joined a few hours ago and nobody looked at it yet.
        Demo {
            mac: "00:71:47:b9:0e:63",
            ip: "192.168.68.64",
            presence: Presence::Since(3),
            client: Some(Client {
                name: "",
                connection: "2.4 GHz",
                client_type: "other",
                access_point: Some(DECO_BASEMENT),
            }),
            dhcp: Some(Dhcp {
                hostname: Some("amazon-4c0e9b2a71"),
                vendor_class: Some("android-dhcp-9"),
                parameter_list: ANDROID,
            }),
            ..Demo::default()
        },
    ]
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().expect("demo addresses are valid")
}

/// The device's address at `t`.
fn ip_at(d: &Demo, t: DateTime<Utc>, now: DateTime<Utc>) -> &'static str {
    match d.old_ip {
        Some((ago, old)) if t < now - TimeDelta::hours(ago) => old,
        _ => d.ip,
    }
}

fn upnp_xml(d: &Demo, u: &Upnp, uuid: &str) -> String {
    let opt = |tag: &str, v: Option<&str>| {
        v.map(|v| format!("    <{tag}>{v}</{tag}>\n"))
            .unwrap_or_default()
    };
    format!(
        "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\n  \
         <specVersion><major>1</major><minor>0</minor></specVersion>\n  <device>\n    \
         <deviceType>{}</deviceType>\n    <friendlyName>{}</friendlyName>\n    \
         <manufacturer>{}</manufacturer>\n    <modelName>{}</modelName>\n{}{}    \
         <UDN>uuid:{uuid}</UDN>\n    <presentationURL>http://{}:{}/</presentationURL>\n  \
         </device>\n</root>\n",
        u.device_type,
        u.friendly_name,
        u.manufacturer,
        u.model_name,
        opt("modelNumber", u.model_number),
        opt("modelDescription", u.model_description),
        d.ip,
        u.port,
    )
}

/// A stable made-up UUID for a root device.
fn uuid(mac: &str, n: usize) -> String {
    let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    format!("6a1f0c3e-5b2d-4e8a-9c7{n:x}-{hex}")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let path = std::env::args()
        .nth(1)
        .context("usage: demo_seed <new-database.db>")?;
    anyhow::ensure!(
        !std::path::Path::new(&path).exists(),
        "{path} exists; demo_seed only fills a new database"
    );
    let db = Db::connect(&format!("sqlite://{path}?mode=rwc"), None).await?;

    // Listeners off: a server on this database learns nothing from the
    // network it runs on.
    let settings = Settings {
        scan_interval_secs: (SWEEP_MINUTES * 60) as u32,
        ssdp_enabled: false,
        mdns_enabled: false,
        dhcp_enabled: false,
        passive_presence_enabled: false,
        ..Settings::default()
    };
    db.save_settings(&settings).await?;

    let devices = network();
    let now = Utc::now() - TimeDelta::minutes(2);
    let start = now - TimeDelta::days(DAYS);

    // A week of sweeps.
    let mut first_seen = BTreeMap::new();
    let mut last_seen = BTreeMap::new();
    let mut t = start;
    while t <= now {
        let hosts: Vec<SeenHost> = devices
            .iter()
            .filter(|d| d.presence.at(t, now))
            .map(|d| {
                first_seen.entry(d.mac).or_insert(t);
                last_seen.insert(d.mac, t);
                SeenHost {
                    mac: d.mac.into(),
                    ip: ip_at(d, t, now).into(),
                }
            })
            .collect();
        db.apply_sweep(&hosts, t, settings.offline_after_sweeps)
            .await?;
        t += TimeDelta::minutes(SWEEP_MINUTES);
    }
    let last_sweep = t - TimeDelta::minutes(SWEEP_MINUTES);
    let online = |d: &Demo| d.presence.at(last_sweep, now);

    // The Deco, as of the last sweep.
    let snapshot = RouterSnapshot {
        clients: Some(
            devices
                .iter()
                .filter_map(|d| {
                    let c = d.client?;
                    let name = Some(c.name.to_string()).filter(|n| !n.is_empty());
                    Some(RouterClient {
                        mac: d.mac.into(),
                        ip: Some(ip(d.ip)),
                        name: name.clone(),
                        online: online(d),
                        connection: Some(c.connection.into()),
                        client_type: Some(c.client_type.into()),
                        access_point: c.access_point.map(Into::into),
                        raw: serde_json::json!({
                            "mac": d.mac.replace(':', "-").to_uppercase(),
                            "name": name,
                            "ip": d.ip,
                            "client_type": c.client_type,
                            "connection_type": c.connection,
                            "online": online(d),
                        }),
                    })
                })
                .collect(),
        ),
        reservations: Some(
            devices
                .iter()
                .filter(|d| d.reserved)
                .map(|d| Reservation {
                    mac: d.mac.into(),
                    ip: Some(ip(d.ip)),
                })
                .collect(),
        ),
        nodes: Some(
            devices
                .iter()
                .filter_map(|d| {
                    let u = d.unit?;
                    Some(RouterNode {
                        mac: d.mac.into(),
                        name: Some(u.name.into()),
                        model: Some("X55".into()),
                        role: Some(u.role.into()),
                        ip: Some(ip(d.ip)),
                        firmware: Some("1.2.7 Build 20240517 Rel. 61025".into()),
                        hardware: Some("1.0".into()),
                        online: true,
                        backhaul: u.backhaul.map(Into::into),
                        raw: serde_json::json!({
                            "device_model": "X55",
                            "nickname": u.name,
                            "role": u.role,
                            "device_ip": d.ip,
                        }),
                    })
                })
                .collect(),
        ),
        online_macs: None,
        problems: Vec::new(),
    };
    db.apply_router(
        &snapshot.names("Deco"),
        snapshot.reserved_macs().as_deref(),
        last_sweep,
    )
    .await?;
    db.apply_router_links(&snapshot.links(), last_sweep).await?;
    db.record_router_details(&snapshot, last_sweep).await?;

    // DHCP, UPnP and mDNS: first heard when the device showed up, last when
    // it was last seen.
    for d in &devices {
        let (first, last) = (first_seen[d.mac], last_seen[d.mac]);
        if let Some(h) = d.dhcp {
            let msg = |message_type: u8| ClientMessage {
                mac: d.mac.into(),
                message_type,
                hostname: h.hostname.map(Into::into),
                vendor_class: h.vendor_class.map(Into::into),
                parameter_list: Some(h.parameter_list.to_vec()),
                fqdn: None,
                requested_ip: Some(ip(d.ip)),
                server_id: None,
                option_codes: [53, 61, 50, 12, 60, 55]
                    .into_iter()
                    .filter(|o| match o {
                        12 => h.hostname.is_some(),
                        60 => h.vendor_class.is_some(),
                        _ => true,
                    })
                    .collect(),
            };
            db.record_dhcp(&msg(1), first).await?;
            // A renewal every 12 hours while it is around.
            let mut at = first + TimeDelta::hours(12);
            while at < last {
                if d.presence.at(at, now) {
                    db.record_dhcp(&msg(3), at).await?;
                }
                at += TimeDelta::hours(12);
            }
            db.record_dhcp(&msg(3), last).await?;
        }
        for (n, u) in d.upnp.iter().enumerate() {
            let location = format!("http://{}:{}{}", d.ip, u.port, u.path);
            let uuid = uuid(d.mac, n);
            for at in [first, last] {
                db.record_upnp_seen(
                    d.mac,
                    &uuid,
                    &location,
                    Some(u.server),
                    Some("1"),
                    Some("1"),
                    at,
                )
                .await?;
            }
            let fetch = UpnpFetch::Ok {
                device_type: Some(u.device_type.into()),
                friendly_name: Some(u.friendly_name.into()),
                manufacturer: Some(u.manufacturer.into()),
                model_name: Some(u.model_name.into()),
                model_number: u.model_number.map(Into::into),
                model_description: u.model_description.map(Into::into),
                xml: upnp_xml(d, u, &uuid),
            };
            db.record_upnp_fetch(d.mac, &location, &fetch, first)
                .await?;
        }
        if !d.upnp.is_empty() {
            // Sonos puts its address in front of the name.
            let prefix = format!("{} - ", d.ip);
            db.refresh_ssdp_name(d.mac, Some(&prefix)).await?;
        }
        if let Some(host) = d.mdns_host {
            for at in [first, last] {
                db.record_mdns_host(d.mac, host, at).await?;
            }
        }
        for s in d.mdns {
            let seen = MdnsServiceSeen {
                service: s.service.into(),
                instance: s.instance.into(),
                hostname: d.mdns_host.map(Into::into),
                port: Some(s.port),
                txt: Some(
                    s.txt
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ),
            };
            for at in [first, last] {
                db.record_mdns_service(d.mac, &seen, at).await?;
            }
        }
        if d.mdns_host.is_some() || !d.mdns.is_empty() {
            db.refresh_mdns_name(d.mac).await?;
        }
    }
    db.sync_dhcp_names(None).await?;

    // What the user did: locations, a switch without a MAC, names, tags.
    let mut locations = BTreeMap::new();
    for name in ["Office", "Living Room", "Kitchen", "Bedroom", "Basement"] {
        locations.insert(name, db.create_location(name).await?.id);
    }
    let mut ids = BTreeMap::new();
    for d in &devices {
        let id = db
            .device_for_mac(d.mac)
            .await?
            .context("swept devices exist")?;
        ids.insert(d.mac, id);
    }
    let switch = db
        .create_device(NewDevice {
            name: Some(OFFICE_SWITCH.into()),
            name_source: Some("user".into()),
            location_id: Some(locations["Office"]),
            connected_to_id: Some(ids[DECO_OFFICE]),
            connected_port: Some("LAN 1".into()),
            connected_source: Some("user".into()),
            comments: Some("8-port unmanaged switch under the desk.".into()),
            known: true,
            device_type: Some(DeviceType::Switch),
            ..NewDevice::default()
        })
        .await?;
    ids.insert(OFFICE_SWITCH, switch.id);

    for d in &devices {
        let u = d.user;
        let id = ids[d.mac];
        let device = db.get_device(id).await?.context("device exists")?;
        let mut c = DeviceChanges::from(&device);
        if let Some(name) = u.name {
            c.name = Some(name.into());
            c.name_source = Some("user".into());
        }
        c.location_id = u.location.map(|l| locations[l]);
        c.tags = u.tags.iter().map(|t| t.to_string()).collect();
        c.known = u.known;
        c.watched = u.watched;
        c.device_type = u.device_type.or(c.device_type);
        c.comments = u.comments.map(Into::into);
        if let Some((to, port)) = u.connected_to {
            c.connected_to_id = Some(ids[to]);
            c.connected_port = Some(port.into());
            c.connected_source = Some("user".into());
        }
        db.update_device(id, c).await?;
    }

    eprintln!(
        "{path}: {} devices, {} days of history",
        devices.len() + 1,
        DAYS
    );
    Ok(())
}
