//! The nmap probe with a fake `nmap` (a shell script): finding it at
//! startup, falling back without raw sockets, the arguments it runs nmap
//! with and reading its output. Also: SNMP's answers outrank nmap's guesses.

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use chrono::Utc;
use lanlord::{
    db::{Db, ProbeFields, SeenHost},
    device_type::DeviceType,
    probe::{Probe, Readiness, Target, nmap::NmapProbe},
};

const ROUTER_XML: &str = include_str!("../src/probe/nmap/testdata/router.xml");

/// A directory of its own for each test.
fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("nmap-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A fake nmap in `dir` that answers `--version`, passes the raw-socket
/// check if `raw`, records the arguments of scans in `args.txt` and prints
/// the router fixture.
fn fake_nmap(dir: &Path, raw: bool) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(dir.join("scan.xml"), ROUTER_XML).unwrap();
    let raw_check = if raw {
        "exit 0"
    } else {
        "echo \"Couldn't open a raw socket. Error: Operation not permitted (1)\" >&2; exit 1"
    };
    let script = format!(
        r#"#!/bin/sh
d="$(dirname "$0")"
case "$*" in
  --version) echo "Nmap version 7.95 ( https://nmap.org )"; echo "Platform: x86_64-pc-linux-gnu" ;;
  *-sS*127.0.0.1) {raw_check} ;;
  *) echo "$*" > "$d/args.txt"; cat "$d/scan.xml" ;;
esac
"#
    );
    let path = dir.join("nmap");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn target() -> Target {
    Target {
        device_id: 1,
        ip: Ipv4Addr::new(192, 168, 1, 1),
        macs: vec!["50:d4:f7:00:00:01".into()],
    }
}

#[tokio::test]
async fn missing_nmap_is_reported() {
    let err = NmapProbe::detect(Path::new("lanlord-test-no-such-nmap"))
        .await
        .err()
        .unwrap();
    assert!(err.contains("nmap is not installed"), "{err}");
    assert!(err.contains("not found on the PATH"), "{err}");

    let err = NmapProbe::detect(Path::new("/nonexistent/nmap"))
        .await
        .err()
        .unwrap();
    assert!(err.contains("`/nonexistent/nmap` does not exist"), "{err}");

    // Something else at the path.
    let err = NmapProbe::detect(Path::new("/bin/true"))
        .await
        .err()
        .unwrap();
    assert!(err.contains("does not look like nmap"), "{err}");
}

#[tokio::test]
async fn with_raw_sockets_it_guesses_the_os() {
    let dir = dir("raw");
    let probe = NmapProbe::detect(&fake_nmap(&dir, true)).await.unwrap();
    assert_eq!(probe.readiness(), Readiness::Ready);

    let out = probe.run(&target()).await.unwrap();
    let args = std::fs::read_to_string(dir.join("args.txt")).unwrap();
    assert_eq!(
        args.trim(),
        "--privileged -O -sV --version-light -n --max-retries 2 --host-timeout 240s -oX - 192.168.1.1"
    );
    assert!(out.raw.contains("<nmaprun"), "raw XML is kept");
    assert_eq!(out.fields.os.as_deref(), Some("Linux"));
    assert_eq!(out.fields.ports.len(), 4);
    assert_eq!(
        out.fields.ports[3].product.as_deref(),
        Some("MiniUPnP 2.3.3 (UPnP 1.1)")
    );
}

#[tokio::test]
async fn without_raw_sockets_it_still_finds_ports() {
    let dir = dir("noraw");
    let probe = NmapProbe::detect(&fake_nmap(&dir, false)).await.unwrap();
    let Readiness::Limited(why) = probe.readiness() else {
        panic!("{:?}", probe.readiness());
    };
    assert!(why.contains("raw sockets"), "{why}");

    probe.run(&target()).await.unwrap();
    let args = std::fs::read_to_string(dir.join("args.txt")).unwrap();
    assert!(
        args.starts_with("--unprivileged -sT -sV -Pn "),
        "no OS detection, no ping: {args}"
    );
    assert!(!args.contains("-O"), "{args}");
}

#[tokio::test]
async fn a_failing_nmap_is_the_runs_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = dir("fail");
    let path = dir.join("nmap");
    std::fs::write(
        &path,
        "#!/bin/sh\ncase \"$*\" in --version) echo 'Nmap version 7.95';; *-sS*) exit 0;; \
         *) echo 'Starting Nmap' >&2; echo 'Failed to resolve given hostname/IP' >&2; exit 1;; esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let probe = NmapProbe::detect(&path).await.unwrap();
    let err = probe.run(&target()).await.unwrap_err().to_string();
    assert!(
        err.contains("Failed to resolve given hostname/IP"),
        "the last line nmap wrote: {err}"
    );
}

#[tokio::test]
async fn snmp_outranks_nmap() {
    let db = match std::env::var("LANLORD_TEST_DATABASE_URL") {
        Ok(url) => {
            let db = Db::connect_with(&url, 2).await.unwrap();
            db.reset_for_tests().await.unwrap();
            db
        }
        Err(_) => Db::connect_with("sqlite::memory:", 1).await.unwrap(),
    };
    let host = SeenHost {
        mac: "aa:00:00:00:09:01".into(),
        ip: "192.168.1.91".into(),
    };
    db.apply_sweep(std::slice::from_ref(&host), Utc::now(), 3)
        .await
        .unwrap();
    let id = db.device_for_mac(&host.mac).await.unwrap().unwrap();
    let fields = |os: &str, kind| ProbeFields {
        os: Some(os.into()),
        type_hint: Some(kind),
        ..Default::default()
    };
    let now = Utc::now();
    db.record_probe_result(
        id,
        "nmap",
        &host.ip,
        &Ok((String::new(), fields("Linux", DeviceType::AccessPoint))),
        now,
    )
    .await
    .unwrap();
    db.record_probe_result(
        id,
        "snmp",
        &host.ip,
        &Ok((String::new(), fields("Linux 5.15", DeviceType::Nas))),
        now,
    )
    .await
    .unwrap();
    let device = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(device.os.as_deref(), Some("Linux 5.15"));
    assert_eq!(device.probe_type_hint, Some(DeviceType::Nas));
}
