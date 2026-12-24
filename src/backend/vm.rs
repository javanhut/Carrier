//! macOS Linux micro-VM via Apple's built-in Virtualization.framework, driven
//! from pure Rust through the objc2 bindings — no Swift toolchain, no extra app.
//!
//! This module owns the VM *configuration* path: turn a [`VmSpec`] into a
//! validated `VZVirtualMachineConfiguration` for a Linux guest (kernel + initrd
//! + a virtio-block rootfs). Config construction and `validateWithError` need
//! no special privileges and are exercised by the test below.
//!
//! Actually *starting* the VM (`VZVirtualMachine` on a serial dispatch queue,
//! run loop, host<->guest command proxy) is Phase 3 — and it additionally
//! requires the `com.apple.security.virtualization` entitlement + a codesigned
//! binary, plus a real kernel/rootfs to boot. We build that once the artifacts
//! exist, so it can be written against something runnable rather than blind.

// ponytail: build_config/validate are the tested Phase 2 output; the
// `carrier machine` command wires them in Phase 3 (provisioning). Allowed dead
// until then so the warning doesn't mask real ones.
#![allow(dead_code)]

use std::net::{TcpListener, TcpStream};
use std::os::fd::{FromRawFd, IntoRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::AllocAnyThread;
use objc2::rc::Retained;
use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSURL};
use objc2_virtualization::{
    VZDiskImageStorageDeviceAttachment, VZFileHandleSerialPortAttachment, VZLinuxBootLoader,
    VZNATNetworkDeviceAttachment, VZSharedDirectory, VZSingleDirectoryShare,
    VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
    VZVirtioEntropyDeviceConfiguration, VZVirtioFileSystemDeviceConfiguration,
    VZVirtioNetworkDeviceConfiguration, VZVirtioSocketConnection, VZVirtioSocketDevice,
    VZVirtioSocketDeviceConfiguration, VZVirtualMachine, VZVirtualMachineConfiguration,
};

/// What to boot. Paths point at host files; the rootfs is a raw disk image
/// attached as the guest's virtio root block device. Provisioning these
/// (kernel + rootfs containing carrier-linux + runc) is Phase 3.
pub struct VmSpec<'a> {
    pub cpus: usize,
    pub memory_mib: u64,
    pub kernel: &'a Path,
    pub initrd: Option<&'a Path>,
    pub rootfs: &'a Path,
    pub cmdline: &'a str,
}

fn file_url(p: &Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&p.to_string_lossy()))
}

/// Build a `VZVirtualMachineConfiguration` for a Linux guest from `spec`.
/// Touches the filesystem only to open the rootfs disk image (via the disk
/// attachment); the kernel/initrd URLs are validated at boot, not here.
pub fn build_config(spec: &VmSpec) -> Result<Retained<VZVirtualMachineConfiguration>, String> {
    // SAFETY: every call below is a plain Objective-C message send to a freshly
    // allocated, owned object; objc2 enforces the type signatures.
    unsafe {
        let boot = VZLinuxBootLoader::new();
        boot.setKernelURL(&file_url(spec.kernel));
        boot.setCommandLine(&NSString::from_str(spec.cmdline));
        if let Some(initrd) = spec.initrd {
            boot.setInitialRamdiskURL(Some(&file_url(initrd)));
        }

        let attach = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
            VZDiskImageStorageDeviceAttachment::alloc(),
            &file_url(spec.rootfs),
            false,
        )
        .map_err(|e| format!("attach root disk {}: {e:?}", spec.rootfs.display()))?;
        let block = VZVirtioBlockDeviceConfiguration::initWithAttachment(
            VZVirtioBlockDeviceConfiguration::alloc(),
            &attach,
        );

        let cfg = VZVirtualMachineConfiguration::new();
        cfg.setCPUCount(spec.cpus);
        cfg.setMemorySize(spec.memory_mib * 1024 * 1024);
        cfg.setBootLoader(Some(&*boot)); // VZLinuxBootLoader derefs to VZBootLoader

        // Upcast the concrete configs to the abstract array element types.
        cfg.setStorageDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            block,
        )]));
        let entropy = VZVirtioEntropyDeviceConfiguration::new();
        cfg.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            entropy,
        )]));

        Ok(cfg)
    }
}

/// Build and validate a VM configuration, surfacing why it's invalid. Used by
/// `carrier machine` (Phase 3) to fail fast before attempting to boot.
pub fn validate(spec: &VmSpec) -> Result<(), String> {
    let cfg = build_config(spec)?;
    // SAFETY: validateWithError: only reads the config; no preconditions.
    unsafe { cfg.validateWithError() }.map_err(|e| format!("invalid VM configuration: {e:?}"))
}

// ---------------------------------------------------------------------------
// Provisioning layout
//
// VM artifacts live under the same root as the runc state (~/.local/share/
// carrier), so everything Carrier owns is in one place. `init` downloads the
// kernel + rootfs here; `boot` reads them. Actual fetch URLs + rootfs strategy
// (virtio-block vs virtiofs) are being finalized — see Phase 3 research.
// ---------------------------------------------------------------------------

/// `~/.local/share/carrier/vm` — home for the bundled VM artifacts.
pub fn vm_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/carrier/vm")
}

pub fn kernel_path() -> PathBuf {
    vm_dir().join("Image") // uncompressed arm64 kernel (VZ won't boot gzip)
}
pub fn initrd_path() -> PathBuf {
    vm_dir().join("initramfs.cpio.gz") // userland runs from RAM; no host mkfs
}

/// Provisioned == the artifacts needed to boot are present.
pub fn is_provisioned() -> bool {
    kernel_path().exists() && initrd_path().exists()
}

/// OCI/Kata/runc architecture name ("arm64"/"amd64") for this binary. macOS VZ
/// runs a *same-arch* Linux guest, so the host binary's arch is the guest arch.
fn guest_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        _ => "arm64", // aarch64
    }
}

// Kata Containers kernel: raw arm64, with the cgroups/namespaces/vsock/virtiofs
// runc needs (PUI PUI's minimal kernel lacks cgroups). Pinned to a release.
// ponytail: 664MB bundle streamed to extract one 18MB kernel — wasteful, but the
// only public source. Upgrade path: host the extracted vmlinux and fetch that.
const KATA_VER: &str = "3.32.0";
const KATA_KERNEL: &str = "./opt/kata/share/kata-containers/vmlinux-6.18.35-197";

/// Write the compiled-in guest (kernel + agent initramfs) to vm_dir if missing.
/// When the artifacts are embedded (carrier_embedded), the VM self-installs on
/// first run — no download, no toolchain. Otherwise a no-op; provision()
/// downloads.
fn ensure_guest() {
    #[cfg(carrier_embedded)]
    {
        const KERNEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/Image"));
        const INITRD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/initramfs.cpio.gz"));
        let _ = std::fs::create_dir_all(vm_dir());
        // Refresh when the embedded guest changes (new carrier build) so an
        // upgrade doesn't keep booting a stale on-disk guest. Length tag is a
        // cheap content marker.
        let ver = vm_dir().join("guest.version");
        let tag = format!("{}-{}", KERNEL.len(), INITRD.len());
        if std::fs::read_to_string(&ver).unwrap_or_default() != tag {
            let _ = std::fs::write(kernel_path(), KERNEL);
            let _ = std::fs::write(initrd_path(), INITRD);
            let _ = std::fs::write(&ver, &tag);
        }
    }
}

/// Fetch the runc-capable guest kernel into `vm_dir()`. The agent initramfs is a
/// build artifact (`vmagent/build.sh`), reported if missing.
fn provision() -> Result<(), String> {
    std::fs::create_dir_all(vm_dir()).map_err(|e| format!("mkdir {}: {e}", vm_dir().display()))?;

    ensure_guest(); // instant if the guest is embedded in the binary
    if is_provisioned() {
        eprintln!("guest ready (embedded).");
        return Ok(());
    }

    if kernel_path().exists() {
        eprintln!("kernel already present.");
    } else {
        eprintln!("downloading container kernel (Kata {KATA_VER}, ~664MB one-time, keeps 18MB)...");
        let url = format!(
            "https://github.com/kata-containers/kata-containers/releases/download/{KATA_VER}/kata-static-{KATA_VER}-{arch}.tar.zst",
            arch = guest_arch()
        );
        // Stream the bundle, write only the kernel member (tar -O). Needs curl +
        // a zstd-capable tar — both ship with macOS.
        let pipe = format!(
            "curl -fL '{url}' | tar --zstd -xO -f - '{KATA_KERNEL}' > '{}'",
            kernel_path().display()
        );
        let ok = std::process::Command::new("sh")
            .arg("-c")
            .arg(&pipe)
            .status()
            .map_err(|e| format!("spawn download: {e}"))?
            .success();
        // tar -O can write a partial file on failure; verify a real kernel landed.
        let size = std::fs::metadata(kernel_path())
            .map(|m| m.len())
            .unwrap_or(0);
        if !ok || size < 1_000_000 {
            let _ = std::fs::remove_file(kernel_path());
            return Err("kernel download/extract failed (need curl + zstd-capable tar)".into());
        }
    }

    if !initrd_path().exists() {
        return Err(format!(
            "kernel ready. Build the guest agent initramfs to finish: run `vmagent/build.sh` \
             (one-time first: `rustup target add aarch64-unknown-linux-musl`)."
        ));
    }
    Ok(())
}

/// A `-v host:container[:ro]` mount, with `host` made absolute.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Volume {
    host: PathBuf,
    container: String,
    readonly: bool,
}

/// virtiofs tag for the `-v` directory at `index`.
fn volume_tag(index: usize) -> String {
    format!("carriervol{index}")
}

fn parse_volumes(specs: &[String]) -> Result<Vec<Volume>, String> {
    specs
        .iter()
        .map(|spec| {
            let (host, container, readonly) =
                crate::commands::parse_volume_spec(spec).map_err(|e| e.to_string())?;
            let host =
                std::fs::canonicalize(&host).map_err(|e| format!("volume source {host}: {e}"))?;
            if !host.is_dir() && !host.is_file() {
                return Err(format!(
                    "volume source {} is not a file or directory",
                    host.display()
                ));
            }
            Ok(Volume {
                host,
                container,
                readonly,
            })
        })
        .collect()
}

/// OCI mounts for `volumes`. runc mounts directories straight from their
/// virtiofs share. virtiofs can't share a single file, so files are hard-linked
/// into the bundle (already shared) and bind-mounted from there: same inode, so
/// writes go both ways, and the guest never sees the file's siblings.
fn volume_mounts(bundle: &Path, volumes: &[Volume]) -> Result<Vec<serde_json::Value>, String> {
    let mut mounts = Vec::new();
    for (index, volume) in volumes.iter().enumerate() {
        let mode = if volume.readonly { "ro" } else { "rw" };
        if volume.host.is_dir() {
            mounts.push(serde_json::json!({
                "destination": volume.container,
                "type": "virtiofs",
                "source": volume_tag(index),
                "options": [mode]
            }));
            continue;
        }
        let files = bundle.join("files");
        std::fs::create_dir_all(&files).map_err(|e| e.to_string())?;
        std::fs::hard_link(&volume.host, files.join(index.to_string())).map_err(|e| {
            format!(
                "cannot mount file {}: {e} (files must be on the same disk as Carrier's data; \
                 mount the containing directory instead)",
                volume.host.display()
            )
        })?;
        mounts.push(serde_json::json!({
            "destination": volume.container,
            "type": "bind",
            "source": format!("/bundle/files/{index}"), // guest path of the bundle share
            "options": ["bind", mode]
        }));
    }
    Ok(mounts)
}

/// Apply `-e KEY=VALUE` on top of the image's environment, replacing duplicates.
fn merge_env(env: &mut Vec<String>, extra: &[String]) {
    let key = |var: &str| var.split('=').next().unwrap_or_default().to_string();
    for var in extra {
        env.retain(|existing| key(existing) != key(var));
        env.push(var.clone());
    }
}

/// A virtiofs device sharing host directory `path` under `tag`.
///
/// # Safety
/// Must be called on the VM's dispatch queue, like all VZ object construction.
unsafe fn directory_share(
    tag: &str,
    path: &Path,
    readonly: bool,
) -> Retained<VZVirtioFileSystemDeviceConfiguration> {
    unsafe {
        let shared = VZSharedDirectory::initWithURL_readOnly(
            VZSharedDirectory::alloc(),
            &file_url(path),
            readonly,
        );
        let share =
            VZSingleDirectoryShare::initWithDirectory(VZSingleDirectoryShare::alloc(), &shared);
        let device = VZVirtioFileSystemDeviceConfiguration::initWithTag(
            VZVirtioFileSystemDeviceConfiguration::alloc(),
            &NSString::from_str(tag),
        );
        device.setShare(Some(&*share));
        device
    }
}

/// A running VM. The VM object is leaked for the life of the process and only
/// ever touched on `queue`, so a handle is just its address.
#[derive(Clone)]
struct Vm {
    queue: DispatchRetained<DispatchQueue>,
    ptr: usize,
}

impl Vm {
    /// Open a vsock connection to `port` in the guest.
    fn connect(&self, port: u32) -> Result<RawFd, String> {
        let vm_ptr = self.ptr;
        let (fd_tx, fd_rx) = std::sync::mpsc::channel::<Result<RawFd, String>>();
        self.queue.exec_async(move || unsafe {
            let vm = &*(vm_ptr as *const VZVirtualMachine);
            let dev = match vm.socketDevices().firstObject() {
                Some(d) => d,
                None => {
                    let _ = fd_tx.send(Err("guest has no vsock device".into()));
                    return;
                }
            };
            let dev = match dev.downcast::<VZVirtioSocketDevice>() {
                Ok(d) => d,
                Err(_) => {
                    let _ = fd_tx.send(Err("unexpected vsock device type".into()));
                    return;
                }
            };
            let tx = fd_tx.clone();
            let handler = RcBlock::new(
                move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
                    if !err.is_null() {
                        let _ = tx.send(Err(format!(
                            "vsock connect to port {port} failed: {:?}",
                            &*err
                        )));
                        return;
                    }
                    // dup so the fd outlives the connection object.
                    let fd = libc::dup((*conn).fileDescriptor());
                    let _ = tx.send(if fd >= 0 {
                        Ok(fd)
                    } else {
                        Err("dup vsock fd failed".into())
                    });
                },
            );
            dev.connectToPort_completionHandler(port, &handler);
        });

        fd_rx
            .recv()
            .map_err(|_| "vsock connect: channel closed".to_string())?
    }
}

/// Guest port where the agent serves everything that may overlap: `-p`
/// connections, container logs and exit, run, exec, stop and signals
/// (vmagent FORWARD_PORT).
const FORWARD_PORT: u32 = 1025;

fn connect_forward(vm: &Vm, request: &str) -> Result<UnixStream, String> {
    use std::io::Write;
    let fd = vm.connect(FORWARD_PORT).map_err(|e| {
        format!("guest agent is out of date (rebuild it with vmagent/build.sh): {e}")
    })?;
    let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
    stream
        .write_all(format!("{request}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

/// Host listeners for `-p` specs, each paired with its container port. Binds
/// all interfaces, like Docker.
fn bind_ports(specs: &[String]) -> Result<Vec<(TcpListener, u16)>, String> {
    specs
        .iter()
        .map(|spec| {
            let (host, container, _) =
                crate::commands::parse_port_spec(spec).map_err(|e| e.to_string())?;
            let failed = |e: std::io::Error| format!("cannot publish port {host}: {e}");
            // macOS lets a wildcard bind succeed while another process holds
            // 127.0.0.1:port, and that process would then get our traffic.
            if let Err(e) = TcpListener::bind(("127.0.0.1", host)) {
                // Other errors are expected: ports below 1024 need the wildcard.
                if e.kind() == std::io::ErrorKind::AddrInUse {
                    return Err(failed(e));
                }
            }
            let listener = TcpListener::bind(("0.0.0.0", host)).map_err(failed)?;
            Ok((listener, container))
        })
        .collect()
}

/// Forward connections on `listeners` into the guest for the life of the process.
fn publish(vm: &Vm, listeners: Vec<(TcpListener, u16)>) -> Result<(), String> {
    if listeners.is_empty() {
        return Ok(());
    }
    // Fail now, rather than on every connection, if the agent can't forward.
    connect_forward(vm, "")?;
    for (listener, container_port) in listeners {
        let vm = vm.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else {
                    // Likely out of fds; don't spin until a connection closes.
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                };
                let vm = vm.clone();
                // On any failure the client just sees its connection close.
                let _ =
                    std::thread::Builder::new().spawn(move || forward(&vm, client, container_port));
            }
        });
    }
    Ok(())
}

fn forward(vm: &Vm, client: TcpStream, container_port: u16) -> Option<()> {
    let guest = connect_forward(vm, &container_port.to_string()).ok()?;
    // Only a byte stream from here on; the address family doesn't matter.
    splice(UnixStream::from(std::os::fd::OwnedFd::from(client)), guest)
}

/// Copy both ways between two connections until both directions are done.
fn splice(mut client: UnixStream, mut guest: UnixStream) -> Option<()> {
    use std::net::Shutdown;
    let mut upload_from = client.try_clone().ok()?;
    let mut upload_to = guest.try_clone().ok()?;
    // Pass each side's EOF on as a half-close so the other direction can finish.
    std::thread::Builder::new()
        .spawn(move || {
            let _ = std::io::copy(&mut upload_from, &mut upload_to);
            let _ = upload_to.shutdown(Shutdown::Write);
        })
        .ok()?;
    let _ = std::io::copy(&mut guest, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    Some(())
}

/// Longest log entry; a longer line is split, bounding memory use.
const MAX_LOG_LINE: u64 = 16 * 1024;

/// Copy container output to `log` until EOF, in the format `carrier logs` reads:
/// one "<RFC3339> <text>" entry per line. Entries are written whole so a reader
/// following the file never sees half a line. Stamped here, not in the guest,
/// whose clock stops while the Mac sleeps.
fn write_log(output: impl std::io::Read, mut log: impl std::io::Write) -> std::io::Result<()> {
    use std::io::{BufRead, Read};
    let mut output = std::io::BufReader::new(output);
    let mut line = Vec::new();
    loop {
        line.clear();
        if output
            .by_ref()
            .take(MAX_LOG_LINE)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.strip_suffix('\n').unwrap_or(&text);
        let time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        log.write_all(format!("{time} {text}\n").as_bytes())?;
    }
}

/// Boot the provisioned guest and open a vsock channel to `port` inside it,
/// returning the connected socket fd. objc2 objects aren't `Send`, so the VM is
/// built and operated on a serial dispatch queue; we leak the VM and pass its
/// pointer (a Send `usize`) between queue stages. The guest serial console is
/// wired to our stdin/stdout so the boot is visible. The VM keeps running on the
/// queue, so the caller must keep the process alive. Needs the virtualization
/// entitlement (macos/sign.sh) — VZVirtualMachine throws without it.
fn boot_and_connect(
    bundle: &Path,
    volumes: &[Volume],
    port: u32,
    console: bool,
) -> Result<(Vm, RawFd), String> {
    if !is_provisioned() {
        return Err("not provisioned — run `carrier machine init` first".into());
    }
    let kernel = kernel_path();
    let initrd = initrd_path();
    let bundle = bundle.to_path_buf(); // host-prepared OCI bundle, shared via virtiofs
    let volumes = volumes.to_vec();
    let queue = DispatchQueue::new("dev.carrier.vm", None); // None attr => serial

    // Stage 1: build + start the VM; report its leaked pointer once started.
    let q1 = queue.clone();
    let (start_tx, start_rx) = std::sync::mpsc::channel::<Result<usize, String>>();
    queue.exec_async(move || {
        // SAFETY: every VZ object is created and used on this serial queue.
        let build: Result<(), String> = (|| unsafe {
            let boot = VZLinuxBootLoader::new();
            boot.setKernelURL(&file_url(&kernel));
            boot.setInitialRamdiskURL(Some(&file_url(&initrd)));
            boot.setCommandLine(&NSString::from_str("console=hvc0"));

            let cfg = VZVirtualMachineConfiguration::new();
            cfg.setCPUCount(2);
            cfg.setMemorySize(512 * 1024 * 1024);
            cfg.setBootLoader(Some(&*boot));
            // Serial console: always present so the kernel's `console=hvc0` has a
            // device (dropping it disturbs boot). Write to our stdout only for
            // machine start; `carrier run` sends it to the null device — clean
            // terminal, container output comes over vsock. Never read host stdin:
            // it hijacks and closes the terminal.
            // VZ wants real fds (the null-device handle throws). Read from
            // /dev/null (never host stdin — it hijacks the terminal). Write to our
            // stdout for `machine start`, or to console.log for `carrier run`
            // (clean terminal; container output comes over vsock). closeOnDealloc
            // owns the fd (into_raw_fd hands it over, no double close).
            let null_in = std::fs::File::open("/dev/null")
                .map_err(|e| e.to_string())?
                .into_raw_fd();
            let reader = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                NSFileHandle::alloc(),
                null_in,
                true,
            );
            let writer = if console {
                NSFileHandle::fileHandleWithStandardOutput()
            } else {
                let log = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(vm_dir().join("console.log"))
                    .map_err(|e| e.to_string())?
                    .into_raw_fd();
                NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                    NSFileHandle::alloc(),
                    log,
                    true,
                )
            };
            let attach =
                VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                    VZFileHandleSerialPortAttachment::alloc(),
                    Some(&reader),
                    Some(&writer),
                );
            let serial = VZVirtioConsoleDeviceSerialPortConfiguration::new();
            serial.setAttachment(Some(&*attach));
            cfg.setSerialPorts(&NSArray::from_retained_slice(&[Retained::into_super(
                serial,
            )]));
            cfg.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(
                VZVirtioEntropyDeviceConfiguration::new(),
            )]));
            // vsock: the host<->guest transport for the command proxy.
            cfg.setSocketDevices(&NSArray::from_retained_slice(&[Retained::into_super(
                VZVirtioSocketDeviceConfiguration::new(),
            )]));
            // virtiofs: share the host-prepared OCI bundle into the guest (tag
            // "carrierbundle"), read-write so runc can create mountpoints and the
            // container can write to its rootfs. Each VM has its own bundle, so
            // host-side mutation never reaches another container.
            let mut shares = vec![Retained::into_super(directory_share(
                "carrierbundle",
                &bundle,
                false,
            ))];
            // `-v` directories: one share each, mounted by runc (bundle_config).
            for (index, volume) in volumes.iter().enumerate() {
                if volume.host.is_dir() {
                    shares.push(Retained::into_super(directory_share(
                        &volume_tag(index),
                        &volume.host,
                        volume.readonly,
                    )));
                }
            }
            cfg.setDirectorySharingDevices(&NSArray::from_retained_slice(&shares));
            // NAT networking so the guest (and the container, which shares its
            // netns) can reach the internet (apt/curl/etc.).
            let net = VZVirtioNetworkDeviceConfiguration::new();
            net.setAttachment(Some(&*VZNATNetworkDeviceAttachment::new()));
            cfg.setNetworkDevices(&NSArray::from_retained_slice(&[Retained::into_super(net)]));
            cfg.validateWithError()
                .map_err(|e| format!("invalid VM config: {e:?}"))?;

            let vm =
                VZVirtualMachine::initWithConfiguration_queue(VZVirtualMachine::alloc(), &cfg, &q1);
            let ptr = Retained::into_raw(vm) as usize; // leak: VM lives for the process
            let vm_ref = &*(ptr as *const VZVirtualMachine);
            let tx = start_tx.clone();
            let handler = RcBlock::new(move |err: *mut NSError| {
                let _ = tx.send(if err.is_null() {
                    Ok(ptr)
                } else {
                    Err(format!("VM start failed: {:?}", &*err))
                });
            });
            vm_ref.startWithCompletionHandler(&handler);
            Ok(())
        })();
        if let Err(e) = build {
            let _ = start_tx.send(Err(e));
        }
    });

    let vm_ptr = start_rx
        .recv()
        .map_err(|_| "vm start: channel closed".to_string())??;

    // ponytail: fixed wait for the guest's vsock listener to come up; swap for
    // a connect-retry loop if this proves flaky on slower machines.
    std::thread::sleep(std::time::Duration::from_secs(4));

    // Stage 2: connect to the guest vsock `port`, hand back the socket fd.
    let vm = Vm { queue, ptr: vm_ptr };
    let fd = vm.connect(port)?;
    Ok((vm, fd))
}

/// `carrier run <image> [cmd]` on macOS: build the OCI bundle on the host (which
/// already pulls/extracts images cross-platform), share it into the guest over
/// virtiofs, boot, run it via the agent, and print the output.
#[allow(clippy::too_many_arguments)]
pub async fn run_in_vm(
    image: String,
    command: Vec<String>,
    interactive: bool,
    tty: bool,
    detach: bool,
    name: Option<String>,
    volumes: Vec<String>,
    ports: Vec<String>,
    env: Vec<String>,
    verbose: bool,
) {
    // Reject bad flags before pulling anything.
    crate::commands::validate_runtime_inputs(&volumes, &ports, &env)
        .unwrap_or_else(|e| fatal(&e.to_string()));
    let volumes = parse_volumes(&volumes).unwrap_or_else(|e| fatal(&e));
    let listeners = bind_ports(&ports).unwrap_or_else(|e| fatal(&e));
    // Like `carrier sh`: a lone shell run from a terminal gets a terminal, or it
    // would exit at once without a word. -i asks for plain stdin instead.
    let on_terminal = {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    };
    let shell_tty = !detach && !interactive && on_terminal;
    ensure_guest(); // self-install the embedded guest on first run
    if !is_provisioned() {
        eprintln!("carrier: VM not provisioned — run `carrier machine init` first");
        std::process::exit(1);
    }
    let bundle = new_run_bundle().unwrap_or_else(|e| fatal(&e));
    let args = match prepare_bundle(
        &bundle, &image, &command, tty, shell_tty, detach, &volumes, &env, verbose,
    )
    .await
    {
        Ok(args) => args,
        Err(e) => {
            remove_tree(&bundle);
            fatal(&e);
        }
    };
    if detach {
        drop(listeners); // the supervisor process binds its own
        start_detached(&bundle, &image, &args, name, &volumes, &ports);
    }
    let tty = wants_terminal(&args, tty, shell_tty);
    let code = run_foreground(&bundle, &volumes, listeners, &image, interactive, tty);
    remove_tree(&bundle);
    // The VM is leaked + running; exiting the process tears it down.
    std::process::exit(code);
}

/// Boot a VM on `bundle`, run its container attached to this terminal, and
/// return the exit code. Returns (never exits) so the caller can clean up.
fn run_foreground(
    bundle: &Path,
    volumes: &[Volume],
    listeners: Vec<(TcpListener, u16)>,
    image: &str,
    interactive: bool,
    tty: bool,
) -> i32 {
    use std::io::{IsTerminal, Write};
    // An embedded terminal pane (ratatui + vt100) if there is a terminal to draw on.
    let pane = tty && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let (cols, rows) = if pane {
        super::vm_tui::pane_size(terminal_size())
    } else {
        terminal_size()
    };
    let forced = Arc::new(AtomicI32::new(0));
    let result = (|| {
        let (vm, fd) = boot_and_connect(bundle, volumes, 1024, false)?;
        drop(unsafe { UnixStream::from_raw_fd(fd) }); // only showed the agent is up
        publish(&vm, listeners)?;
        let request = format!("run {} {cols} {rows}", u8::from(tty));
        let mut session = connect_forward(&vm, &request)?;
        forward_signals(&vm, &session, forced.clone()).map_err(|e| e.to_string())?;
        if pane {
            return super::vm_tui::session(session, image);
        }
        if !(interactive || tty) {
            session
                .write_all(&exec_message(EXEC_STDIN, &[]))
                .map_err(|e| e.to_string())?;
        }
        attach(session, interactive || tty, tty)
    })();
    match (forced.load(Ordering::SeqCst), result) {
        (0, Ok(code)) => code,
        (0, Err(e)) => {
            eprintln!("carrier: {e}");
            1
        }
        (forced, _) => forced,
    }
}

/// Pass SIGINT, SIGTERM and SIGHUP on to the container, so it can shut down
/// cleanly. A process that is PID 1 ignores signals it has no handler for, so a
/// second signal, or 10 seconds after a SIGTERM or SIGHUP, ends the session
/// instead: `forced` is set to the exit code and `session` is shut down.
fn forward_signals(vm: &Vm, session: &UnixStream, forced: Arc<AtomicI32>) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::time::{Duration, Instant, sleep_until};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let session = session.try_clone()?;
    let vm = vm.clone();
    tokio::spawn(async move {
        let mut first = None;
        let mut deadline = None;
        loop {
            let received = tokio::select! {
                _ = interrupt.recv() => Some(libc::SIGINT),
                _ = terminate.recv() => Some(libc::SIGTERM),
                _ = hangup.recv() => Some(libc::SIGHUP),
                () = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => None,
            };
            match (first, received) {
                (None, Some(signal)) => {
                    first = received;
                    let vm = vm.clone();
                    // Blocking, and must not hold up a second signal.
                    std::thread::spawn(move || {
                        // Hold the connection until the agent has acted on it.
                        if let Ok(mut done) = connect_forward(&vm, &format!("signal {signal}")) {
                            let _ = std::io::copy(&mut done, &mut std::io::sink());
                        }
                    });
                    let grace = if signal == libc::SIGINT { 1 } else { 10 };
                    deadline = Some(Instant::now() + Duration::from_secs(grace));
                }
                // The container may handle an interrupt and carry on, so only
                // offer to end it.
                (Some(libc::SIGINT), None) => {
                    eprintln!("carrier: still running; press Ctrl-C again to kill the container");
                    deadline = None;
                }
                (Some(signal), _) => {
                    forced.store(128 + received.unwrap_or(signal), Ordering::SeqCst);
                    let _ = session.shutdown(std::net::Shutdown::Both);
                    return;
                }
                (None, None) => {}
            }
        }
    });
    Ok(())
}

/// Create a private bundle directory for one run. Sharing a single bundle let
/// a second `carrier run` replace the rootfs under a live VM. The owning pid is
/// in the name so bundles orphaned by a killed run are swept by the next one.
fn new_run_bundle() -> Result<PathBuf, String> {
    let layout = crate::storage::StorageLayout::new().map_err(|e| e.to_string())?;
    let root = layout.base.join("run/bundles");
    std::fs::create_dir_all(&root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    sweep_orphaned_bundles(&root);
    let dir = root.join(format!(
        "{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}

fn sweep_orphaned_bundles(root: &Path) {
    use nix::{errno::Errno, sys::signal::kill, unistd::Pid};
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let pid = name
            .to_str()
            .and_then(|n| n.split_once('-'))
            .and_then(|(pid, _)| pid.parse::<i32>().ok())
            .filter(|pid| *pid > 0);
        if pid.is_some_and(|pid| kill(Pid::from_raw(pid), None) == Err(Errno::ESRCH)) {
            remove_tree(&entry.path());
        }
    }
}

/// Delete a rootfs tree. Images may contain directories we can't write to, so
/// on failure restore owner access and retry.
fn remove_tree(path: &Path) {
    fn unlock(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            // file_type() doesn't follow symlinks, so this stays in the tree.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                unlock(&entry.path());
            }
        }
    }
    if !path.is_dir() || std::fs::remove_dir_all(path).is_ok() {
        return;
    }
    unlock(path);
    if let Err(e) = std::fs::remove_dir_all(path) {
        eprintln!("carrier: could not remove {}: {e}", path.display());
    }
}

/// Before a container directory is deleted: stop its VM if one is running (it
/// is using the bundle inside that directory), then delete the bundle.
pub fn release_container(dir: &Path) -> Result<(), String> {
    let id = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid container directory")?;
    let socket = control_socket(id)?;
    // A refused connection means the supervisor is gone and the socket is stale.
    if is_running(id) {
        // Kill it: its files are about to be deleted. The socket going away is
        // the signal that the supervisor is done, whatever it replied.
        let _ = control(id, "stop 0");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while socket.exists() {
            if std::time::Instant::now() > deadline {
                return Err("VM did not stop".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    } else {
        let _ = std::fs::remove_file(&socket);
    }
    remove_tree(&dir.join("bundle"));
    Ok(())
}

fn container_dir(id: &str) -> Result<PathBuf, String> {
    let layout = crate::storage::StorageLayout::new().map_err(|e| e.to_string())?;
    Ok(layout.container_path(id))
}

pub fn control_socket(id: &str) -> Result<PathBuf, String> {
    // In run/, not the container dir: the deep overlay-containers path exceeds
    // SUN_LEN (~104 bytes) and unix-socket bind fails.
    let layout = crate::storage::StorageLayout::new().map_err(|e| e.to_string())?;
    Ok(layout.base.join("run").join(format!("{id}.sock")))
}

fn start_detached(
    bundle: &Path,
    image: &str,
    command: &[String],
    name: Option<String>,
    volumes: &[Volume],
    ports: &[String],
) -> ! {
    use std::process::{Command, Stdio};
    let id = crate::storage::generate_container_id();
    let dir = container_dir(&id).unwrap_or_else(|e| fatal(&e));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| fatal(&e.to_string()));
    let metadata = serde_json::json!({
        "id": id,
        "name": name.unwrap_or_else(|| format!("car_{}", &id[..6])),
        "image": image,
        "created": chrono::Utc::now().to_rfc3339(),
        "rootfs": dir.join("bundle/rootfs"),
        "command": command,
        // The supervisor re-creates the shares and listeners from these.
        "volumes": volumes,
        "ports": ports,
        "status": "starting",
        "backend": "macos-vm"
    });
    crate::storage::atomic_write(&dir.join("metadata.json"), metadata.to_string().as_bytes())
        .unwrap_or_else(|e| fatal(&e.to_string()));
    // The container now owns its bundle; `carrier rm` deletes both together.
    if let Err(e) = std::fs::rename(bundle, dir.join("bundle")) {
        remove_tree(bundle);
        let _ = std::fs::remove_dir_all(&dir);
        fatal(&format!("move bundle into container: {e}"));
    }
    let log_path = dir.join("container.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .unwrap_or_else(|e| fatal(&e.to_string()));
    let log_err = log.try_clone().unwrap_or_else(|e| fatal(&e.to_string()));
    let mut supervisor =
        Command::new(std::env::current_exe().unwrap_or_else(|e| fatal(&e.to_string())))
            .args(["__vm-daemon", &id])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .unwrap_or_else(|e| fatal(&format!("start VM supervisor: {e}")));
    let socket = control_socket(&id).unwrap_or_else(|e| fatal(&e));
    for _ in 0..200 {
        if socket.exists() {
            println!("{id}");
            std::process::exit(0);
        }
        if let Ok(Some(status)) = supervisor.try_wait() {
            if status.success() {
                // Started, and already finished.
                println!("{id}");
                std::process::exit(0);
            }
            set_vm_status(&id, "exited", None);
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            fatal(&format!("container {id} failed to start:\n{}", log.trim()));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // Don't leave a half-started VM running behind a failed command.
    let _ = supervisor.kill();
    let _ = supervisor.wait();
    set_vm_status(&id, "exited", None);
    fatal(&format!(
        "VM supervisor did not become ready; see {}",
        log_path.display()
    ))
}

fn fatal(message: &str) -> ! {
    eprintln!("carrier: {message}");
    std::process::exit(1)
}

fn read_frame(stream: &mut std::os::unix::net::UnixStream) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut size = [0u8; 8];
    stream.read_exact(&mut size).map_err(|e| e.to_string())?;
    let len = u64::from_be_bytes(size);
    // ponytail: 64MiB cap — a text reply here means the guest agent is stale
    // (predates framing) and would otherwise parse as an exabyte allocation.
    if len > 64 << 20 {
        return Err(format!(
            "guest sent an unframed reply (stale agent initramfs? re-run vmagent/build.sh): {:?}",
            String::from_utf8_lossy(&size)
        ));
    }
    let mut data = vec![0; len as usize];
    stream.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(data)
}

/// Hidden background process that owns the VZ VM and proxies local requests to
/// the long-lived guest-agent connection.
pub fn daemon(container: String) {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;
    let dir = container_dir(&container).unwrap_or_else(|e| fatal(&e));
    let (volumes, ports) = read_run_options(&dir).unwrap_or_else(|e| fatal(&e));
    let listeners = bind_ports(&ports).unwrap_or_else(|e| fatal(&e));
    let (vm, fd) =
        boot_and_connect(&dir.join("bundle"), &volumes, 1024, false).unwrap_or_else(|e| fatal(&e));
    publish(&vm, listeners).unwrap_or_else(|e| fatal(&e));
    let mut guest = unsafe { UnixStream::from_raw_fd(fd) };
    guest
        .write_all(b"supervise\n")
        .unwrap_or_else(|e| fatal(&e.to_string()));
    guest
        .write_all(b"detach\n")
        .unwrap_or_else(|e| fatal(&e.to_string()));
    let reply = read_frame(&mut guest).unwrap_or_else(|e| fatal(&e));
    if !reply.starts_with(b"EXIT 0\n") {
        fatal(&String::from_utf8_lossy(&reply));
    }
    let output = connect_forward(&vm, "logs").unwrap_or_else(|e| fatal(&e));
    let mut exit = BufReader::new(connect_forward(&vm, "wait").unwrap_or_else(|e| fatal(&e)));
    let mut ack = String::new();
    if exit.read_line(&mut ack).is_err() || ack != "waiting\n" {
        fatal("guest agent is out of date (rebuild it with vmagent/build.sh)");
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("container.log"))
        .unwrap_or_else(|e| fatal(&format!("open container log: {e}")));
    let (logs_open, logs_done) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let _logs_open = logs_open; // dropped at EOF, which wakes logs_done
        if let Err(e) = write_log(output, log) {
            eprintln!("carrier: container logging stopped: {e}");
        }
    });
    set_vm_status(&container, "running", None);
    let socket = control_socket(&container).unwrap_or_else(|e| fatal(&e));
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap_or_else(|e| fatal(&e.to_string()));

    // Clients are served on their own threads, so a long exec can't hold up a
    // stop. This thread only decides when the VM, and this process, ends.
    let (events_tx, events) = std::sync::mpsc::channel();
    let exit_tx = events_tx.clone();
    std::thread::spawn(move || {
        let mut code = String::new();
        let _ = exit.read_line(&mut code);
        // No code means the VM died under the container.
        let _ = exit_tx.send(Event::Exited(code.trim().parse().ok()));
    });
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(client) = client else {
                // Likely out of fds; don't spin until a connection closes.
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            let (vm, events) = (vm.clone(), events_tx.clone());
            let _ = std::thread::Builder::new().spawn(move || serve_client(&vm, client, &events));
        }
    });

    let (exit_code, stopping) = wait_for_end(&events);
    if let Some(Some(_)) = exit_code {
        // Its last output is already in flight; let it land.
        let _ = logs_done.recv_timeout(Duration::from_secs(10));
    }
    // Killed: the VM dies with this process. 128 + SIGKILL, as for any process.
    set_vm_status(&container, "exited", exit_code.unwrap_or(Some(137)));
    for mut client in stopping {
        let _ = client.write_all(b"EXIT 0\n");
    }
    // Socket removal goes last: release_container deletes the container directory
    // once it is gone, and a later status write would recreate that directory.
    let _ = std::fs::remove_file(socket);
}

/// What can end a detached container.
enum Event {
    /// It exited, with this code unless the VM went down with it.
    Exited(Option<i32>),
    /// `client` asked to stop it, allowing `timeout` for a clean shutdown.
    Stop {
        client: UnixStream,
        timeout: std::time::Duration,
    },
}

/// Wait until the container exits, or a stop request's time runs out (None).
/// Also returns the clients waiting to hear that it stopped. With several stop
/// requests the earliest deadline wins, so `stop --force` can overtake a stop.
fn wait_for_end(
    events: &std::sync::mpsc::Receiver<Event>,
) -> (Option<Option<i32>>, Vec<UnixStream>) {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Instant;
    let mut deadline: Option<Instant> = None;
    let mut stopping = Vec::new();
    loop {
        let event = match deadline {
            Some(at) => events.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => events.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match event {
            Ok(Event::Exited(code)) => return (Some(code), stopping),
            Ok(Event::Stop { client, timeout }) => {
                // A timeout too large to represent means no deadline.
                let requested = Instant::now().checked_add(timeout);
                deadline = deadline.into_iter().chain(requested).min();
                stopping.push(client);
            }
            Err(RecvTimeoutError::Timeout) => return (None, stopping),
            Err(RecvTimeoutError::Disconnected) => return (Some(None), stopping),
        }
    }
}

/// Handle one control-socket request line: "stop <seconds>", or "exec ..." which
/// the guest agent answers directly. Anything else, including the empty probe
/// from is_running, is ignored.
fn serve_client(vm: &Vm, mut client: UnixStream, events: &std::sync::mpsc::Sender<Event>) {
    use std::io::Read;
    // Unbuffered: what follows the line belongs to the exec session.
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    while matches!(client.read(&mut byte), Ok(1)) && byte[0] != b'\n' {
        request.push(byte[0]);
    }
    let Ok(request) = String::from_utf8(request) else {
        return;
    };
    if request.starts_with("exec ") {
        // On failure the client sees the connection close.
        if let Ok(guest) = connect_forward(vm, &request) {
            splice(client, guest);
        }
    } else if let Some(Ok(seconds)) = request.strip_prefix("stop ").map(str::parse) {
        let timeout = std::time::Duration::from_secs(seconds);
        let _ = events.send(Event::Stop { client, timeout });
        if seconds > 0 {
            // SIGTERM. Failure means it is exiting already; the deadline holds
            // either way.
            let _ = connect_forward(vm, "stop").and_then(|mut guest| read_frame(&mut guest));
        }
    }
}

/// Whether a supervisor is serving container `id`. The socket file alone proves
/// nothing: it outlives a supervisor that was killed or lost to a reboot.
pub fn is_running(id: &str) -> bool {
    control_socket(id).is_ok_and(|socket| UnixStream::connect(socket).is_ok())
}

/// `carrier stop`: succeeds if the container is stopped afterwards, whether or
/// not it was running. It gets `timeout` seconds to shut down cleanly before it is
/// killed; `force` kills it right away.
pub fn stop(container: &str, force: bool, timeout: u64) -> Result<(), String> {
    let (id, dir) = find_vm_container(container)?;
    if is_running(&id) {
        println!("Stopping container {id}...");
        let timeout = if force { 0 } else { timeout };
        match control(&id, &format!("stop {timeout}")) {
            // It exited by itself just before the supervisor read our request.
            Err(_) if !is_running(&id) => {}
            result => {
                result?;
            }
        }
        println!("Container {id} stopped");
        return Ok(());
    }
    println!("Container {id} is not running");
    // A killed supervisor never got to record the exit.
    let _ = std::fs::remove_file(control_socket(&id)?);
    let status = std::fs::read_to_string(dir.join("metadata.json")).unwrap_or_default();
    if serde_json::from_str::<serde_json::Value>(&status).is_ok_and(|m| m["status"] == "running") {
        set_vm_status(&id, "exited", None);
    }
    Ok(())
}

/// The `-v` and `-p` options start_detached recorded for the supervisor.
fn read_run_options(container_dir: &Path) -> Result<(Vec<Volume>, Vec<String>), String> {
    #[derive(serde::Deserialize)]
    struct RunOptions {
        volumes: Vec<Volume>,
        ports: Vec<String>,
    }
    let text = std::fs::read_to_string(container_dir.join("metadata.json"))
        .map_err(|e| format!("read container metadata: {e}"))?;
    let options: RunOptions =
        serde_json::from_str(&text).map_err(|e| format!("parse container metadata: {e}"))?;
    Ok((options.volumes, options.ports))
}

fn set_vm_status(id: &str, status: &str, exit_code: Option<i32>) {
    let Ok(dir) = container_dir(id) else { return };
    let path = dir.join("metadata.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let Ok(mut metadata) = serde_json::from_str::<serde_json::Value>(&text) else {
        return;
    };
    metadata["status"] = serde_json::json!(status);
    if let Some(code) = exit_code {
        metadata["exit_code"] = serde_json::json!(code);
    }
    let _ = crate::storage::atomic_write(&path, metadata.to_string().as_bytes());
}

fn find_vm_container(query: &str) -> Result<(String, PathBuf), String> {
    let layout = crate::storage::StorageLayout::new().map_err(|e| e.to_string())?;
    let root = layout.base.join("storage/overlay-containers");
    let mut matches = Vec::new();
    for entry in std::fs::read_dir(root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let id = entry.file_name().to_string_lossy().into_owned();
        let metadata =
            std::fs::read_to_string(entry.path().join("metadata.json")).unwrap_or_default();
        let name_matches = serde_json::from_str::<serde_json::Value>(&metadata)
            .ok()
            .and_then(|m| m["name"].as_str().map(|n| n == query))
            .unwrap_or(false);
        if id.starts_with(query) || name_matches {
            matches.push((id, entry.path()));
        }
    }
    match matches.len() {
        0 => Err(format!("container {query} not found")),
        1 => Ok(matches.remove(0)),
        _ => Err(format!("container identifier {query} is ambiguous")),
    }
}

pub fn control(container: &str, request: &str) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    let (id, _) = find_vm_container(container)?;
    let mut stream = UnixStream::connect(control_socket(&id)?)
        .map_err(|_| "container is not running".to_string())?;
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|e| e.to_string())?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|e| e.to_string())?;
    if response.is_empty() {
        return Err("container stopped".into()); // while serving this request
    }
    if !response.starts_with(b"EXIT 0\n") {
        return Err(String::from_utf8_lossy(&response).trim().to_string());
    }
    Ok(response[7..].to_vec())
}

// Run and exec session messages: [type u8][length u32 BE][payload]; see vmagent.
pub(super) const EXEC_STDIN: u8 = 0; // empty payload = end of input
pub(super) const EXEC_RESIZE: u8 = 1; // cols, rows as u16 BE
pub(super) const EXEC_STDOUT: u8 = 1;
pub(super) const EXEC_STDERR: u8 = 2;
pub(super) const EXEC_EXIT: u8 = 3; // i32 BE

pub(super) fn exec_message(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(5 + payload.len());
    message.push(kind);
    message.extend((payload.len() as u32).to_be_bytes());
    message.extend(payload);
    message
}

/// Size of the terminal on stdin or stdout as (cols, rows); zeros if neither is.
fn terminal_size() -> (u16, u16) {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    for fd in [libc::STDOUT_FILENO, libc::STDIN_FILENO] {
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) } == 0 {
            return (size.ws_col, size.ws_row);
        }
    }
    (0, 0)
}

/// Same rule as on Linux: `carrier terminal` always gets a terminal, and
/// `carrier sh` does for a lone shell, unless its input or output is redirected.
fn wants_terminal(command: &[String], force: bool, on_terminal: bool) -> bool {
    let shell =
        matches!(command, [arg] if matches!(arg.as_str(), "sh" | "bash" | "/bin/sh" | "/bin/bash"));
    force || (shell && on_terminal)
}

/// Run a command in a running container attached to this process's stdio, and
/// return its exit code. Must be called within the tokio runtime.
pub fn exec(container: &str, mut command: Vec<String>, force_tty: bool) -> Result<i32, String> {
    use std::io::{IsTerminal, Write};
    if command.is_empty() {
        command.push("/bin/sh".into());
    }
    let on_terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let tty = wants_terminal(&command, force_tty, on_terminal);
    let (cols, rows) = terminal_size();
    let mut request = format!("exec {} {cols} {rows}", u8::from(tty));
    for arg in &command {
        request.push(' ');
        request.push_str(&hex::encode(arg));
    }

    let (id, _) = find_vm_container(container)?;
    let mut session = UnixStream::connect(control_socket(&id)?)
        .map_err(|_| "container is not running".to_string())?;
    session
        .write_all(format!("{request}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    attach(session, true, tty)
}

/// Connect our stdin (if `forward_stdin`), stdout and stderr to a run or exec
/// session until it ends, and return the exit code. With `tty` our terminal goes
/// into raw mode and its size is kept in sync.
fn attach(session: UnixStream, forward_stdin: bool, tty: bool) -> Result<i32, String> {
    use std::io::{Read, Write};
    let input = Arc::new(Mutex::new(session.try_clone().map_err(|e| e.to_string())?));
    let stdin_to = input.clone();
    let pump_stdin = move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 16 * 1024];
        loop {
            // 0 at end of input, which is also what the empty message means.
            let n = stdin.read(&mut buf).unwrap_or(0);
            let message = exec_message(EXEC_STDIN, &buf[..n]);
            let sent = stdin_to.lock().map(|mut to| to.write_all(&message));
            if n == 0 || !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
    };
    if forward_stdin {
        std::thread::spawn(pump_stdin);
    }
    if tty {
        use tokio::signal::unix::{SignalKind, signal};
        let mut resized = signal(SignalKind::window_change()).map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            while resized.recv().await.is_some() {
                let (cols, rows) = terminal_size();
                let size = [cols.to_be_bytes(), rows.to_be_bytes()].concat();
                if let Ok(mut to) = input.lock() {
                    let _ = to.write_all(&exec_message(EXEC_RESIZE, &size));
                }
            }
        });
    }

    let original = if tty { set_raw_mode() } else { None };
    let result = show_exec_output(session);
    restore_raw_mode(original);
    result
}

/// Copy an exec session's output to our stdout and stderr until it reports the
/// command's exit code.
fn show_exec_output(session: UnixStream) -> Result<i32, String> {
    use std::io::Write;
    let mut session = std::io::BufReader::new(session);
    loop {
        let (kind, payload) = read_exec_message(&mut session)?;
        let written = match kind {
            EXEC_STDOUT => {
                let mut out = std::io::stdout().lock();
                out.write_all(&payload).and_then(|()| out.flush())
            }
            EXEC_STDERR => std::io::stderr().write_all(&payload),
            EXEC_EXIT => return exit_code(&payload),
            _ => Ok(()),
        };
        if written.is_err() {
            return Ok(128 + libc::SIGPIPE); // our reader went away, e.g. `| head`
        }
    }
}

pub(super) fn read_exec_message(session: &mut impl std::io::Read) -> Result<(u8, Vec<u8>), String> {
    let lost = |_| "lost the connection to the container (it may have stopped)".to_string();
    let mut header = [0u8; 5];
    session.read_exact(&mut header).map_err(lost)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if len > 1 << 20 {
        return Err("invalid reply from the guest agent".into());
    }
    let mut payload = vec![0; len as usize];
    session.read_exact(&mut payload).map_err(lost)?;
    Ok((header[0], payload))
}

pub(super) fn exit_code(payload: &[u8]) -> Result<i32, String> {
    let code = payload.try_into().map_err(|_| "invalid exit code")?;
    Ok(i32::from_be_bytes(code))
}

/// Put stdin in raw mode (only if it's a TTY) so keystrokes pass straight to the
/// container's PTY. Returns the original termios to restore.
fn set_raw_mode() -> Option<libc::termios> {
    unsafe {
        if libc::isatty(0) == 0 {
            return None;
        }
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(0, &mut t) != 0 {
            return None;
        }
        let orig = t;
        libc::cfmakeraw(&mut t);
        libc::tcsetattr(0, libc::TCSANOW, &t);
        Some(orig)
    }
}

fn restore_raw_mode(orig: Option<libc::termios>) {
    if let Some(t) = orig {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &t);
        }
    }
}

/// Pull `image` (reusing carrier's cross-platform pull), merge its layers into a
/// rootfs, and write an OCI config running `command` — all under `bundle`, which
/// boot_and_connect shares into the guest via virtiofs. The caller owns `bundle`
/// and removes it on error. Returns the command the container will run.
#[allow(clippy::too_many_arguments)]
async fn prepare_bundle(
    bundle: &Path,
    image: &str,
    command: &[String],
    tty: bool,
    shell_tty: bool,
    detach: bool,
    volumes: &[Volume],
    extra_env: &[String],
    verbose: bool,
) -> Result<Vec<String>, String> {
    use crate::cli::RegistryImage;
    use crate::storage::{StorageLayout, apply_layer_rootless, atomic_write};

    // 1. Pull into the shared blob cache (guest matches the host arch).
    crate::commands::pull_image(
        image.to_string(),
        Some(format!("linux/{}", guest_arch())),
        verbose,
    )
    .await;

    // 2. Read the manifest's ordered layer digests.
    let parsed = RegistryImage::parse(image)?;
    let layout = StorageLayout::new().map_err(|e| e.to_string())?;
    let meta = layout.image_metadata_path(&parsed.image, &parsed.tag);
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&meta)
            .map_err(|e| format!("read manifest {}: {e}", meta.display()))?,
    )
    .map_err(|e| format!("parse manifest: {e}"))?;
    let layers = manifest["layers"]
        .as_array()
        .ok_or("manifest has no layers")?;

    // 3. Merge layers into the rootfs, applying OCI whiteouts.
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir_all(&rootfs).map_err(|e| e.to_string())?;
    for layer in layers {
        let digest = layer["digest"].as_str().ok_or("layer missing digest")?;
        apply_layer_rootless(&layout.blob_cache_path(digest), &rootfs)
            .map_err(|e| format!("apply {digest}: {e}"))?;
    }
    // 4. Take the image's default entrypoint/cmd/env/cwd from its config blob, so
    // `carrier run <image>` (no command) runs the image as built. A user command
    // replaces Cmd (Docker semantics: Entrypoint is kept).
    let icfg = manifest["config"]["digest"]
        .as_str()
        .and_then(|d| std::fs::read_to_string(layout.blob_cache_path(d)).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .map(|j| j["config"].clone())
        .unwrap_or(serde_json::Value::Null);
    let strs = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let entrypoint = strs(&icfg["Entrypoint"]);
    let args = container_args(entrypoint, strs(&icfg["Cmd"]), command, detach);
    if args.is_empty() {
        return Err("image has no default command — pass one: `carrier run <image> <cmd>`".into());
    }
    let mut env = strs(&icfg["Env"]);
    merge_env(&mut env, extra_env);
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    }
    if !env.iter().any(|e| e.starts_with("TERM=")) {
        env.push("TERM=xterm".into()); // so clear/ncurses work under the PTY
    }
    let cwd = icfg["WorkingDir"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let tty = wants_terminal(&args, tty, shell_tty);
    let config = bundle_config(&args, &env, cwd, tty, volume_mounts(bundle, volumes)?);

    atomic_write(&bundle.join("config.json"), config.as_bytes()).map_err(|e| e.to_string())?;
    Ok(args)
}

/// Docker semantics: a user command replaces the image's Cmd and keeps its
/// Entrypoint. A detached lone shell would exit at once (stdin is /dev/null),
/// so it becomes an idle container to `carrier sh` into.
fn container_args(
    entrypoint: Vec<String>,
    image_cmd: Vec<String>,
    command: &[String],
    detach: bool,
) -> Vec<String> {
    let is_shell = |args: &[String]| matches!(args, [arg] if matches!(arg.as_str(), "sh" | "bash" | "/bin/sh" | "/bin/bash"));
    let idle = || vec!["sleep".to_string(), "infinity".to_string()];
    let cmd = if command.is_empty() {
        image_cmd
    } else {
        command.to_vec()
    };
    if detach && is_shell(&cmd) {
        return [entrypoint, idle()].concat();
    }
    let args = [entrypoint, cmd].concat();
    if detach && (args.is_empty() || is_shell(&args)) {
        return idle();
    }
    args
}

/// Docker's default container capabilities.
const DEFAULT_CAPS: [&str; 14] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FSETID",
    "CAP_FOWNER",
    "CAP_MKNOD",
    "CAP_NET_RAW",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETFCAP",
    "CAP_SETPCAP",
    "CAP_NET_BIND_SERVICE",
    "CAP_SYS_CHROOT",
    "CAP_KILL",
    "CAP_AUDIT_WRITE",
];

/// Minimal OCI runtime spec. `terminal` true makes runc allocate a PTY (for -it).
fn bundle_config(
    args: &[String],
    env: &[String],
    cwd: &str,
    terminal: bool,
    volume_mounts: Vec<serde_json::Value>,
) -> String {
    let mut config = serde_json::json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": terminal,
            "user": { "uid": 0, "gid": 0 },
            "args": args,
            "env": env,
            "cwd": cwd,
            // Docker's default capability set — apt's http method drops to the
            // _apt user, so it needs CAP_SETUID/SETGID etc.
            "capabilities": {
                "bounding": DEFAULT_CAPS,
                "effective": DEFAULT_CAPS,
                "permitted": DEFAULT_CAPS
            },
            "noNewPrivileges": true
        },
        "root": { "path": "rootfs", "readonly": false },
        "hostname": "carrier",
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc" },
            { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] },
            // devpts: required for terminal:true so runc can open /dev/pts/ptmx.
            { "destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"] },
            { "destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"] },
            // DNS: the container shares the guest netns; bind the guest's resolver.
            { "destination": "/etc/resolv.conf", "type": "bind", "source": "/etc/resolv.conf", "options": ["bind", "ro"] }
        ],
        "linux": { "namespaces": [ {"type":"pid"}, {"type":"ipc"}, {"type":"uts"}, {"type":"mount"} ] }
    });
    // Last, so a volume may be mounted over (or inside) a default mount.
    if let Some(mounts) = config["mounts"].as_array_mut() {
        mounts.extend(volume_mounts);
    }
    config.to_string()
}

/// Handle `carrier machine <action>`. `status` is fully live; `init`/`start`/
/// `stop` land once the provisioning artifacts + boot path are wired (Phase 3).
pub fn machine(action: crate::cli::MachineCmd) {
    use crate::cli::MachineCmd;
    match action {
        MachineCmd::Status => {
            println!("vm dir:      {}", vm_dir().display());
            println!(
                "provisioned: {}",
                if is_provisioned() {
                    "yes"
                } else {
                    "no — run `carrier machine init`"
                }
            );
        }
        // Run off the tokio runtime: provision() uses blocking reqwest, which
        // panics inside an async context.
        MachineCmd::Init => match std::thread::spawn(provision).join() {
            Ok(Ok(())) => println!("guest provisioned at {}", vm_dir().display()),
            Ok(Err(e)) => {
                eprintln!("carrier: provisioning failed: {e}");
                std::process::exit(1);
            }
            Err(_) => {
                eprintln!("carrier: provisioning thread panicked");
                std::process::exit(1);
            }
        },
        // Boots the guest and checks the agent answers. There is no container
        // here: bundles belong to individual `carrier run`s.
        MachineCmd::Start => {
            let bundle = new_run_bundle().unwrap_or_else(|e| fatal(&e));
            let reply = boot_and_connect(&bundle, &[], 1024, true).and_then(|(_, fd)| {
                use std::io::{Read, Write};
                // ponytail: UnixStream is just a SOCK_STREAM wrapper — fine over a
                // vsock fd; read()/write() don't care about the address family.
                let mut ch = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
                let _ = ch.set_read_timeout(Some(std::time::Duration::from_secs(20)));
                ch.write_all(b"ping\n").map_err(|e| e.to_string())?;
                let mut reply = String::new();
                ch.read_to_string(&mut reply).map_err(|e| e.to_string())?;
                Ok(reply)
            });
            remove_tree(&bundle);
            match reply {
                Ok(reply) if reply.starts_with("carrier-agent ok") => print!("{reply}"),
                Ok(reply) => fatal(&format!("unexpected guest reply: {reply:?}")),
                Err(e) => fatal(&e),
            }
        }
        // ponytail: foreground start forgets the VM handle, so there's nothing to
        // signal yet. Graceful stop arrives with the daemon/proxy (Phase 4).
        MachineCmd::Stop => {
            eprintln!(
                "carrier: stop the foreground `machine start` with Ctrl-C (daemon stop is Phase 4)."
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_paths_are_under_vm_dir() {
        let dir = vm_dir();
        assert!(dir.ends_with("carrier/vm"));
        assert!(kernel_path().starts_with(&dir));
        assert!(initrd_path().starts_with(&dir));
    }

    #[test]
    fn detached_containers_run_the_image_command() {
        let v = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let args = |entry: &[&str], cmd: &[&str], user: &[&str], detach| {
            container_args(v(entry), v(cmd), &v(user), detach)
        };
        assert_eq!(args(&["/e"], &["nginx"], &[], true), ["/e", "nginx"]);
        assert_eq!(args(&["/e"], &["nginx"], &["x"], true), ["/e", "x"]);
        assert_eq!(args(&[], &["/bin/sh"], &[], true), ["sleep", "infinity"]);
        assert_eq!(args(&["/bin/sh"], &[], &[], true), ["sleep", "infinity"]);
        assert_eq!(args(&[], &[], &[], true), ["sleep", "infinity"]);
        assert_eq!(args(&[], &["/bin/sh"], &[], false), ["/bin/sh"]);
    }

    #[test]
    fn publishing_a_port_held_on_loopback_fails() {
        let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = other.local_addr().unwrap().port();
        assert!(bind_ports(&[format!("{port}:80")]).is_err());
    }

    #[test]
    fn log_entries_are_stamped_bounded_and_utf8() {
        let mut input = b"one\n\nbad \xff\n".to_vec();
        input.extend(vec![b'x'; MAX_LOG_LINE as usize + 5]); // no final newline
        let mut log = Vec::new();
        write_log(&input[..], &mut log).unwrap();

        let log = String::from_utf8(log).unwrap();
        let texts: Vec<&str> = log
            .lines()
            .map(|entry| {
                let (time, text) = entry.split_once(' ').unwrap();
                chrono::DateTime::parse_from_rfc3339(time).unwrap();
                text
            })
            .collect();
        assert_eq!(texts[..3], ["one", "", "bad \u{fffd}"]);
        assert_eq!(texts[3].len(), MAX_LOG_LINE as usize);
        assert_eq!(texts[4], "xxxxx");
        assert!(log.ends_with('\n'));
    }

    #[test]
    fn only_lone_shells_on_a_terminal_get_one_unless_forced() {
        let v = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert!(wants_terminal(&v(&["/bin/sh"]), false, true));
        assert!(!wants_terminal(&v(&["/bin/sh"]), false, false));
        assert!(!wants_terminal(&v(&["sh", "-c", "ls"]), false, true));
        assert!(wants_terminal(&v(&["top"]), true, false));
    }

    #[test]
    fn exec_output_ends_with_the_exit_code_or_an_error() {
        use std::io::Write;
        let run = |sent: &[u8]| {
            let (mut guest, host) = UnixStream::pair().unwrap();
            guest.write_all(sent).unwrap();
            drop(guest);
            show_exec_output(host)
        };
        let exit = exec_message(EXEC_EXIT, &7i32.to_be_bytes());
        assert_eq!(run(&[exec_message(EXEC_STDERR, b""), exit].concat()), Ok(7));
        assert!(run(b"").is_err());
        assert!(run(&[EXEC_STDOUT, 0xff, 0, 0, 0]).is_err());
    }

    #[test]
    fn stop_deadlines() {
        use std::time::{Duration, Instant};
        let stop = |seconds| Event::Stop {
            client: UnixStream::pair().unwrap().0,
            timeout: Duration::from_secs(seconds),
        };
        let run = |sent: Vec<Event>| {
            let (tx, rx) = std::sync::mpsc::channel();
            sent.into_iter().for_each(|event| tx.send(event).unwrap());
            let start = Instant::now();
            let (exit, clients) = wait_for_end(&rx);
            assert!(start.elapsed() < Duration::from_secs(30));
            (exit, clients.len())
        };
        // Exiting in time keeps the container's own code.
        assert_eq!(
            run(vec![stop(60), Event::Exited(Some(4))]),
            (Some(Some(4)), 1)
        );
        // A forced stop overtakes a patient one, in either order.
        assert_eq!(run(vec![stop(60), stop(0)]), (None, 2));
        assert_eq!(run(vec![stop(u64::MAX), stop(0)]), (None, 2));
        assert_eq!(run(vec![Event::Exited(None)]), (Some(None), 0));
    }

    #[test]
    fn env_flags_override_image_env() {
        let mut env = vec!["PATH=/bin".to_string(), "A=1".into(), "AB=2".into()];
        merge_env(&mut env, &["A=x=y".into(), "NEW=".into()]);
        assert_eq!(env, ["PATH=/bin", "AB=2", "A=x=y", "NEW="]);
    }

    #[test]
    fn volumes_become_virtiofs_and_hard_linked_file_mounts() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        let data = dir.path().join("data");
        let file = dir.path().join("app.conf");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(&file, b"old").unwrap();

        let volumes = parse_volumes(&[
            format!("{}:/data", data.display()),
            format!("{}:/etc/app.conf:ro", file.display()),
        ])
        .unwrap();
        let mounts = volume_mounts(&bundle, &volumes).unwrap();

        assert_eq!(mounts[0]["type"], "virtiofs");
        assert_eq!(mounts[0]["source"], "carriervol0");
        assert_eq!(mounts[0]["options"], serde_json::json!(["rw"]));
        assert_eq!(mounts[1]["source"], "/bundle/files/1");
        assert_eq!(mounts[1]["options"], serde_json::json!(["bind", "ro"]));

        // Same inode: host edits show up, and removing the bundle keeps the file.
        std::fs::write(&file, b"new").unwrap();
        assert_eq!(std::fs::read(bundle.join("files/1")).unwrap(), b"new");
        remove_tree(&bundle);
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert!(parse_volumes(&["/no/such/path:/x".into()]).is_err());
    }

    #[test]
    fn sweep_removes_only_bundles_of_dead_processes() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        // A reaped child's pid is guaranteed not to be running.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();

        let dead = root.path().join(format!("{dead_pid}-aa"));
        let live = root.path().join(format!("{}-bb", std::process::id()));
        std::fs::create_dir_all(dead.join("rootfs/locked")).unwrap();
        std::fs::write(dead.join("rootfs/locked/file"), b"x").unwrap();
        std::fs::set_permissions(
            dead.join("rootfs/locked"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();
        std::fs::create_dir_all(live.join("rootfs")).unwrap();

        sweep_orphaned_bundles(root.path());

        assert!(!dead.exists());
        assert!(live.join("rootfs").exists());
    }

    // Deterministic: proves the objc2-virtualization FFI path works end to end
    // (alloc, setters, return-value reads) with no files and no entitlement.
    #[test]
    fn vz_config_roundtrip() {
        unsafe {
            let cfg = VZVirtualMachineConfiguration::new();
            cfg.setCPUCount(2);
            cfg.setMemorySize(1024 * 1024 * 1024);
            assert_eq!(cfg.CPUCount(), 2);
            assert_eq!(cfg.memorySize(), 1024 * 1024 * 1024);
        }
    }

    // Exercises the full build path including the disk attachment against a real
    // file. We don't assert a host-dependent outcome — just that the FFI runs.
    #[test]
    fn build_config_runs() {
        let rootfs = tempfile::NamedTempFile::new().unwrap();
        let spec = VmSpec {
            cpus: 2,
            memory_mib: 1024,
            kernel: Path::new("/nonexistent/vmlinux"),
            initrd: None,
            rootfs: rootfs.path(),
            cmdline: "console=hvc0 root=/dev/vda",
        };
        let _ = build_config(&spec);
    }
}
