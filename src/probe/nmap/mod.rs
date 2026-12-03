//! The nmap probe: open TCP ports, the services and versions on them and a
//! guess at the operating system (`nmap -O -sV`).
//!
//! nmap is a separate program: the container image installs it, elsewhere
//! it has to be installed (or `nmap.path` pointed at it). Whether it is
//! there, and whether it may open raw sockets, is checked once at startup:
//!
//! - Not installed: the probe is unavailable, which the settings page shows.
//! - No raw-socket rights: it runs without OS detection, finding ports with
//!   plain TCP connections (`-sT`), and says so.
//!
//! nmap needs `CAP_NET_RAW` for raw sockets, like lanlord's ARP sweep. When
//! lanlord has it (the file capability on its binary), it hands it on to
//! nmap as an ambient capability, so nmap needs no capability of its own.
//!
//! A scan uses nmap's default 1000 TCP ports and light version detection
//! (`--version-light`), which finds the same products on home devices in
//! about a third of the time of the full probe set: under a minute for most
//! devices.

pub mod xml;

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::Context;
use futures_util::future::BoxFuture;
use tokio::process::Command;

use super::{Probe, ProbeOutput, Readiness, Target};

/// nmap's own limit per device; under the queue's 5 minutes, so nmap ends
/// the scan and reports instead of being killed.
const HOST_TIMEOUT: &str = "240s";
/// How long the startup checks may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs nmap against devices.
pub struct NmapProbe {
    path: PathBuf,
    /// Whether nmap may open raw sockets: OS detection and SYN scans.
    raw_sockets: bool,
    readiness: Readiness,
}

impl NmapProbe {
    /// Checks that nmap runs and whether it may open raw sockets. `Err`
    /// says why it cannot be used.
    pub async fn detect(path: &Path) -> Result<Self, String> {
        let version = version(path).await?;
        let raw_sockets = match raw_socket_check(path).await {
            Ok(()) => true,
            Err(err) => {
                tracing::debug!("nmap raw-socket check: {err:#}");
                false
            }
        };
        tracing::info!(
            "found {version} at {}{}",
            path.display(),
            if raw_sockets { "" } else { " (no raw sockets)" }
        );
        Ok(Self {
            path: path.to_path_buf(),
            raw_sockets,
            readiness: if raw_sockets {
                Readiness::Ready
            } else {
                Readiness::Limited(
                    "nmap cannot open raw sockets, so it does not guess operating systems. \
                     lanlord needs the NET_RAW capability (as for its ARP sweep), which it \
                     passes on to nmap."
                        .into(),
                )
            },
        })
    }

    /// The arguments for scanning `ip`.
    fn args(&self, ip: Ipv4Addr) -> Vec<String> {
        let mut args: Vec<String> = if self.raw_sockets {
            // nmap only checks for root; `--privileged` tells it that
            // capabilities do. Without `-Pn` it pings by ARP, so a device
            // that has gone offline is done in two seconds.
            ["--privileged", "-O", "-sV"].map(String::from).to_vec()
        } else {
            // Without raw sockets nmap pings by connecting to ports 80 and
            // 443, which many devices refuse: skip the ping.
            ["--unprivileged", "-sT", "-sV", "-Pn"]
                .map(String::from)
                .to_vec()
        };
        args.extend(
            [
                "--version-light",
                "-n",
                "--max-retries",
                "2",
                "--host-timeout",
                HOST_TIMEOUT,
                "-oX",
                "-",
            ]
            .map(String::from),
        );
        args.push(ip.to_string());
        args
    }
}

impl Probe for NmapProbe {
    fn name(&self) -> &'static str {
        "nmap"
    }

    fn run<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>> {
        Box::pin(async move {
            let out = command(&self.path)
                .args(self.args(target.ip))
                .output()
                .await
                .map_err(|err| spawn_error(&self.path, err))?;
            let raw = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.status.success() {
                anyhow::bail!("nmap failed ({}): {}", out.status, last_line(&out.stderr));
            }
            let scan = xml::parse(&raw).context("cannot read nmap's output")?;
            let fields = xml::interpret(&scan, self.raw_sockets)?;
            Ok(ProbeOutput { raw, fields })
        })
    }

    fn readiness(&self) -> Readiness {
        self.readiness.clone()
    }
}

/// A command for nmap that is killed when its future is dropped (the
/// queue's timeout) and gets lanlord's raw-socket right.
fn command(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    caps::pass_net_raw(&mut cmd);
    cmd
}

/// `Nmap version 7.93`, from `nmap --version`.
async fn version(path: &Path) -> Result<String, String> {
    let out = tokio::time::timeout(CHECK_TIMEOUT, command(path).arg("--version").output())
        .await
        .map_err(|_| format!("`{} --version` did not finish", path.display()))?
        .map_err(|err| format!("{:#}", spawn_error(path, err)))?;
    if !out.status.success() {
        return Err(format!(
            "`{} --version` failed ({}): {}",
            path.display(),
            out.status,
            last_line(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().find(|l| l.starts_with("Nmap version"));
    match line {
        Some(l) => Ok(l.split(" (").next().unwrap_or(l).trim().to_string()),
        None => Err(format!(
            "`{}` does not look like nmap (no version in `--version`)",
            path.display()
        )),
    }
}

/// Whether nmap may open raw sockets: a SYN scan of one port on the
/// loopback address, which takes a fraction of a second.
async fn raw_socket_check(path: &Path) -> anyhow::Result<()> {
    let out = tokio::time::timeout(
        CHECK_TIMEOUT,
        command(path)
            .args([
                "--privileged",
                "-sS",
                "-p",
                "1",
                "-n",
                "-Pn",
                "-oX",
                "-",
                "127.0.0.1",
            ])
            .output(),
    )
    .await
    .context("did not finish")??;
    if !out.status.success() {
        anyhow::bail!("{}", last_line(&out.stderr));
    }
    Ok(())
}

fn spawn_error(path: &Path, err: std::io::Error) -> anyhow::Error {
    if err.kind() == std::io::ErrorKind::NotFound {
        let place = if path.components().count() > 1 {
            "does not exist"
        } else {
            "was not found on the PATH"
        };
        anyhow::anyhow!(
            "nmap is not installed (`{}` {place}). Install nmap, or set nmap.path",
            path.display()
        )
    } else {
        anyhow::Error::new(err).context(format!("cannot run `{}`", path.display()))
    }
}

/// The last line nmap wrote to stderr: its error message.
fn last_line(stderr: &[u8]) -> String {
    let s = String::from_utf8_lossy(stderr);
    s.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("no message")
        .to_string()
}

mod caps {
    //! Handing lanlord's `CAP_NET_RAW` on to nmap.
    //!
    //! File capabilities (on lanlord's binary) do not survive `exec`: nmap
    //! would start without them. An ambient capability does, so the child
    //! raises `CAP_NET_RAW` into its ambient set between `fork` and `exec`.
    //! That needs it in the permitted set (lanlord has it, or not) and the
    //! inheritable set (added here). If lanlord does not have it, nothing
    //! changes and the startup check finds nmap without raw sockets.

    use tokio::process::Command;

    #[cfg(target_os = "linux")]
    pub fn pass_net_raw(cmd: &mut Command) {
        // SAFETY: the closure runs in the child after `fork`. It only makes
        // system calls on stack memory: no allocation, no locks.
        unsafe {
            cmd.pre_exec(|| {
                raise_ambient_net_raw();
                Ok(())
            });
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn pass_net_raw(_cmd: &mut Command) {}

    #[cfg(target_os = "linux")]
    fn raise_ambient_net_raw() {
        const CAP_NET_RAW: u32 = 13;
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

        #[repr(C)]
        struct Header {
            version: u32,
            pid: libc::c_int,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }

        let mut header = Header {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [Data {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        let bit = 1u32 << CAP_NET_RAW;
        // SAFETY: capget and capset read and write the two structs above,
        // laid out as the kernel's version 3 header and data.
        unsafe {
            if libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) != 0
                || data[0].permitted & bit == 0
            {
                return;
            }
            data[0].inheritable |= bit;
            if libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) != 0 {
                return;
            }
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong,
                CAP_NET_RAW as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            );
        }
    }
}
