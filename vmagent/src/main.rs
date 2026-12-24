//! Carrier guest agent — PID 1 inside the bundled Linux VM.
//!
//! Boots as init, mounts what runc needs, then serves a dead-simple line
//! protocol over AF_VSOCK so the macOS host can drive the guest without
//! sshd/keys/network. The host shares an OCI bundle over virtiofs; "supervise"
//! on AGENT_PORT runs it detached, "run" on FORWARD_PORT runs it attached.
//! Anything else on AGENT_PORT returns uname + echo, as a health check.
//!
//! ponytail: raw libc for AF_VSOCK + mounts — a vsock/nix dep for ~30 lines of
//! syscalls isn't worth it.

use std::ffi::CString;
use std::io::{Read, Write};
use std::mem;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const AGENT_PORT: u32 = 1024;
/// Side channel next to the supervisor connection: the host opens one connection
/// here per published TCP connection (`-p`), one for the container's logs, one
/// to learn when it exits, and one per run/exec/stop/signal, so none of them
/// block another.
const FORWARD_PORT: u32 = 1025;

/// Output of the detached container, until the host asks for it. A pipe rather
/// than a file: a container writing to /dev/stdout would truncate a file, and
/// this filesystem is RAM. Once the pipe is full the container just waits.
static LOG_PIPE: Mutex<Option<std::io::PipeReader>> = Mutex::new(None);

/// Pid of the detached container's init. runc exits after starting it, so it is
/// reparented to us and we can wait for it.
static CONTAINER_PID: AtomicI32 = AtomicI32::new(0);

// Bundle dir runc uses — an overlay (writable) over the virtiofs rootfs, or
// "/bundle" if overlay isn't available. Set once at startup.
static BUNDLE: OnceLock<&'static str> = OnceLock::new();
fn bundle_dir() -> &'static str {
    BUNDLE.get().copied().unwrap_or("/bundle")
}

/// Make the container rootfs writable: overlay the read-only virtiofs image with
/// a RAM upper layer (the initramfs root is writable RAM), so package installs
/// (dpkg writes) work. Falls back to the virtiofs bundle if overlay fails.
fn setup_rootfs() -> &'static str {
    unsafe {
        for d in [
            c"/run/ovl", c"/run/ovl/upper", c"/run/ovl/work",
            c"/run/cbundle", c"/run/cbundle/rootfs",
        ] {
            libc::mkdir(d.as_ptr(), 0o755);
        }
        let opts = c"lowerdir=/bundle/rootfs,upperdir=/run/ovl/upper,workdir=/run/ovl/work";
        let rc = libc::mount(
            c"overlay".as_ptr(),
            c"/run/cbundle/rootfs".as_ptr(),
            c"overlay".as_ptr(),
            0,
            opts.as_ptr() as *const _,
        );
        if rc != 0 {
            eprintln!(
                "carrier-agent: overlay rootfs failed ({}); writes won't persist",
                std::io::Error::last_os_error()
            );
            return "/bundle";
        }
    }
    let _ = std::fs::copy("/bundle/config.json", "/run/cbundle/config.json");
    "/run/cbundle"
}

fn main() -> ! {
    // PID 1: mount the filesystems runc needs. Best-effort; runc errors surface
    // to the host if any are missing in this kernel.
    mount(c"proc", "/proc", c"proc");
    mount(c"sysfs", "/sys", c"sysfs");
    mount(c"cgroup2", "/sys/fs/cgroup", c"cgroup2");
    mount(c"devtmpfs", "/dev", c"devtmpfs");
    mount(c"devpts", "/dev/pts", c"devpts"); // openpty needs /dev/pts
    // virtiofs: the host shares the OCI bundle in under tag "carrierbundle".
    mount(c"carrierbundle", "/bundle", c"virtiofs");
    unsafe { libc::mkdir(c"/run".as_ptr(), 0o755) };
    let _ = BUNDLE.set(setup_rootfs());
    setup_network();
    eprintln!("carrier-agent: up, listening on vsock port {AGENT_PORT}");

    let forward_fd = vsock_listen(FORWARD_PORT, 128);
    std::thread::spawn(move || serve_forwards(forward_fd));
    let fd = vsock_listen(AGENT_PORT, 4);

    loop {
        let c = unsafe { libc::accept(fd, ptr::null_mut(), ptr::null_mut()) };
        if c < 0 {
            continue;
        }
        let mut conn = unsafe { UnixStream::from_raw_fd(c) };
        let cmd = read_line(&mut conn);
        match cmd.trim() {
            "supervise" => supervise(conn),
            other => {
                let _ = conn.write_all(handle(other).as_bytes());
            }
        }
        // conn drops -> closes the connection.
    }
}

fn vsock_listen(port: u32, backlog: libc::c_int) -> RawFd {
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "vsock socket() failed");
    let mut addr: libc::sockaddr_vm = unsafe { mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    assert!(rc == 0, "vsock bind() failed");
    assert!(unsafe { libc::listen(fd, backlog) } == 0, "vsock listen() failed");
    fd
}

fn serve_forwards(fd: RawFd) {
    loop {
        let c = unsafe {
            libc::accept4(fd, ptr::null_mut(), ptr::null_mut(), libc::SOCK_CLOEXEC)
        };
        if c < 0 {
            // Likely out of fds; don't spin until a connection closes.
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        let conn = unsafe { UnixStream::from_raw_fd(c) };
        // Builder, not thread::spawn: a panic in PID 1 takes the VM down. On
        // failure the connection is just dropped.
        let _ = std::thread::Builder::new().spawn(move || forward(conn));
    }
}

/// Host sends "logs\n" and receives the container's output until it exits;
/// "wait\n" and receives "waiting\n", then "<exit code>\n" once it exits;
/// "stop\n" and receives a framed response; "signal <n>\n"; "run ...\n" or
/// "exec ...\n" (see session); or "<port>\n", then raw bytes both ways. The container shares this network
/// namespace, so its server is reachable on our loopback.
fn forward(mut conn: UnixStream) {
    let request = read_line(&mut conn);
    if request == "logs" {
        let pipe = LOG_PIPE.lock().ok().and_then(|mut pipe| pipe.take());
        if let Some(pipe) = pipe {
            copy_loop(pipe.as_raw_fd(), conn.as_raw_fd());
        }
        return;
    }
    if request == "wait" {
        // Acknowledge first, so the host can tell waiting from not supported.
        if conn.write_all(b"waiting\n").is_ok() {
            if let Some(code) = wait_container() {
                let _ = conn.write_all(format!("{code}\n").as_bytes());
            }
        }
        return;
    }
    if request == "stop" {
        let _ = write_frame(&mut conn, &supervisor_request(&request));
        return;
    }
    if let Some(signal) = request.strip_prefix("signal ") {
        let _ = Command::new("/bin/runc")
            .args(["--root", "/run/runc", "kill", "carrier-test", signal])
            .status();
        return;
    }
    if request.starts_with("run ") || request.starts_with("exec ") {
        let (code, error) = match session(&conn, &request) {
            Ok(code) => (code, None),
            // Shell convention: 127 not found, 126 found but not runnable.
            Err(e) => {
                let e = e.to_string();
                let missing = e.contains("no such file or directory")
                    || e.contains("executable file not found");
                (if missing { 127 } else { 126 }, Some(format!("carrier: {e}\n")))
            }
        };
        if let Some(error) = error {
            let _ = send(&conn, STDERR, error.as_bytes());
        }
        let _ = send(&conn, EXIT, &code.to_be_bytes());
        let _ = conn.shutdown(std::net::Shutdown::Write);
        return;
    }
    let Ok(port) = request.trim().parse::<u16>() else { return };
    let Ok(tcp) = std::net::TcpStream::connect(("127.0.0.1", port)) else { return };
    let (host, app) = (conn.as_raw_fd(), tcp.as_raw_fd());
    // Pass each side's EOF on as a half-close so the other direction can finish.
    let upload = std::thread::Builder::new().spawn(move || {
        copy_loop(host, app);
        unsafe { libc::shutdown(app, libc::SHUT_WR) };
    });
    let Ok(upload) = upload else { return };
    copy_loop(app, host);
    unsafe { libc::shutdown(host, libc::SHUT_WR) };
    let _ = upload.join(); // conn and tcp must outlive the raw fds it uses
}

/// Keep one host connection open for the lifetime of a detached VM. Each
/// newline-delimited request receives an eight-byte big-endian length followed
/// by the response, allowing command output to contain arbitrary newlines.
fn supervise(mut conn: UnixStream) {
    loop {
        let request = read_line(&mut conn);
        if request.is_empty() {
            break;
        }
        if write_frame(&mut conn, &supervisor_request(request.trim())).is_err() {
            break;
        }
    }
}

fn write_frame(conn: &mut UnixStream, response: &[u8]) -> std::io::Result<()> {
    conn.write_all(&(response.len() as u64).to_be_bytes())?;
    conn.write_all(response)
}

fn start_detached() -> std::io::Result<Vec<u8>> {
    let (mut output, writer) = std::io::pipe()?;
    // The Command, and with it our write ends, is dropped with this statement,
    // so the pipe reaches EOF when the container exits.
    let status = Command::new("/bin/runc")
        .args([
            "--root", "/run/runc", "run", "-d", "--no-pivot", "--pid-file", "/run/container.pid",
            "--bundle", bundle_dir(), "carrier-test",
        ])
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .status()?;
    let mut response = format!("EXIT {}\n", status.code().unwrap_or(-1)).into_bytes();
    if status.success() {
        let pid = std::fs::read_to_string("/run/container.pid")?;
        CONTAINER_PID.store(pid.trim().parse().unwrap_or(0), Ordering::SeqCst);
        if let Ok(mut pipe) = LOG_PIPE.lock() {
            *pipe = Some(output);
        }
    } else {
        output.read_to_end(&mut response)?; // runc's error message
    }
    Ok(response)
}

/// Block until the detached container exits and return its exit code.
fn wait_container() -> Option<i32> {
    wait_pid(CONTAINER_PID.swap(0, Ordering::SeqCst)) // only one waiter can reap it
}

/// Reap `pid` and return its exit code, with death by signal N as 128+N (shell
/// convention). None if it can't be waited for.
fn wait_pid(pid: i32) -> Option<i32> {
    if pid <= 0 {
        return None;
    }
    let mut status = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
    Some(if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        libc::WEXITSTATUS(status)
    })
}

fn supervisor_request(request: &str) -> Vec<u8> {
    if request == "detach" {
        return match start_detached() {
            Ok(response) => response,
            Err(e) => format!("EXIT 127\n{e}\n").into_bytes(),
        };
    }
    if request == "stop" {
        let output = Command::new("/bin/runc")
            .args(["--root", "/run/runc", "kill", "carrier-test", "TERM"])
            .output();
        return command_result(output);
    }
    if request == "state" {
        let output = Command::new("/bin/runc")
            .args(["--root", "/run/runc", "state", "carrier-test"])
            .output();
        return command_result(output);
    }
    b"EXIT 2\nunknown supervisor request\n".to_vec()
}

// session messages: [type u8][length u32 BE][payload].
// Host to guest:
const STDIN: u8 = 0; // empty payload = end of input
const RESIZE: u8 = 1; // cols, rows as u16 BE
// Guest to host:
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
const EXIT: u8 = 3; // i32 BE; always last

/// Write one message. Callers sharing a connection must serialize calls.
fn send(mut conn: &UnixStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut message = Vec::with_capacity(5 + payload.len());
    message.push(kind);
    message.extend((payload.len() as u32).to_be_bytes());
    message.extend(payload);
    conn.write_all(&message)
}

fn receive(mut conn: &UnixStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    conn.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if len > 1 << 20 {
        return Err(std::io::Error::other("oversized message"));
    }
    let mut payload = vec![0; len as usize];
    conn.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

/// Run the container, or a command in it, attached to `conn`, and return its exit
/// code. `request` is "run <tty 0|1> <cols> <rows>", which runs the bundle, or
/// "exec <tty 0|1> <cols> <rows> <hex arg>...".
fn session(conn: &UnixStream, request: &str) -> std::io::Result<i32> {
    let invalid = || std::io::Error::other("invalid session request");
    let mut fields = request.split(' ');
    let exec = fields.next() == Some("exec");
    let tty = fields.next() == Some("1");
    let mut size = || fields.next().and_then(|v| v.parse::<u16>().ok()).ok_or_else(invalid);
    let (cols, rows) = (size()?, size()?);
    let args = fields.map(decode_hex).collect::<Option<Vec<_>>>().ok_or_else(invalid)?;

    let (pid, input, outputs) = start_attached(tty, exec.then_some(&args))?;
    if tty {
        resize(&input, cols, rows);
    }
    let hangup = if tty { libc::SIGHUP } else { libc::SIGTERM };

    // False once reaped, when the pid may be reused and must not be signalled.
    let alive = Arc::new(Mutex::new(true));
    let from_host = conn.try_clone()?;
    let signal_if = alive.clone();
    // Not joined: it ends when the host closes the connection.
    std::thread::Builder::new().spawn(move || {
        feed_input(&from_host, input, tty);
        // The host side is gone (Ctrl-C, closed window): don't leave the command
        // running unattended.
        if let Ok(alive) = signal_if.lock() {
            if *alive {
                unsafe { libc::kill(pid, hangup) };
            }
        }
    })?;

    let exited = Arc::new(AtomicBool::new(false));
    let writer = Arc::new(Mutex::new(conn.try_clone()?));
    let mut pumps = Vec::new();
    for (output, kind) in outputs {
        let (exited, writer) = (exited.clone(), writer.clone());
        pumps.push(
            std::thread::Builder::new()
                .spawn(move || pump_output(output, kind, &exited, &writer))?,
        );
    }

    // Wait without reaping, so `alive` flips before the pid can be reused.
    let mut info: libc::siginfo_t = unsafe { mem::zeroed() };
    while unsafe {
        libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT)
    } != 0
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
    {}
    if let Ok(mut alive) = alive.lock() {
        *alive = false;
    }
    let code = wait_pid(pid).unwrap_or(1);
    exited.store(true, Ordering::SeqCst);
    for pump in pumps {
        let _ = pump.join();
    }
    Ok(code)
}

/// Start `exec` in the container, or the container itself if None. Returns its
/// pid, its input, and its outputs with the message type for each (a terminal is
/// both input and output).
///
/// runc detaches, so the command is reparented to us to be waited for. Attached,
/// runc would also wait for any background process the command leaves behind.
fn start_attached(
    tty: bool,
    exec: Option<&Vec<String>>,
) -> std::io::Result<(i32, File, Vec<(File, u8)>)> {
    static SESSION: AtomicU32 = AtomicU32::new(0);
    let id = SESSION.fetch_add(1, Ordering::SeqCst);
    let (socket, pid_file) = (format!("/run/session-{id}.sock"), format!("/run/session-{id}.pid"));

    let mut runc = Command::new("/bin/runc");
    runc.args(["--root", "/run/runc"]);
    if exec.is_some() {
        runc.arg("exec");
        if tty {
            runc.arg("-t"); // a run takes this from the bundle's config
        }
    } else {
        // --no-pivot: the rootfs sits on the initramfs ramdisk, where pivot_root
        // is unsupported; runc falls back to MS_MOVE + chroot.
        runc.args(["run", "--no-pivot", "--bundle", bundle_dir()]);
    }
    runc.args(["-d", "--pid-file", &pid_file]);
    let listener = if tty {
        runc.args(["--console-socket", &socket]).stdin(Stdio::null());
        Some(UnixListener::bind(&socket)?)
    } else {
        runc.stdin(Stdio::piped());
        None
    };
    let mut child = runc
        .arg("carrier-test")
        .args(exec.into_iter().flatten())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin = child.stdin.take(); // wait() would close it
    let status = child.wait();
    let pid = std::fs::read_to_string(&pid_file);
    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_file(&pid_file);

    let missing = || std::io::Error::other("no pipe to runc");
    let stdout = File::from(OwnedFd::from(child.stdout.take().ok_or_else(missing)?));
    let mut stderr = File::from(OwnedFd::from(child.stderr.take().ok_or_else(missing)?));
    if !status?.success() {
        let mut message = String::new();
        stderr.read_to_string(&mut message)?;
        return Err(std::io::Error::other(message.trim().to_string()));
    }
    let pid = pid?.trim().parse().map_err(std::io::Error::other)?;

    let Some(listener) = listener else {
        let stdin = File::from(OwnedFd::from(stdin.ok_or_else(missing)?));
        return Ok((pid, stdin, vec![(stdout, STDOUT), (stderr, STDERR)]));
    };
    let master = recv_fd(listener.accept()?.0.as_raw_fd());
    if master < 0 {
        return Err(std::io::Error::other("no terminal from runc"));
    }
    let master = unsafe { File::from_raw_fd(master) };
    Ok((pid, master.try_clone()?, vec![(master, STDOUT)]))
}

fn resize(terminal: &File, cols: u16, rows: u16) {
    if cols > 0 && rows > 0 {
        let size = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    }
}

/// Apply the host's messages to the command until the connection closes.
fn feed_input(conn: &UnixStream, input: File, tty: bool) {
    let mut input = Some(input);
    while let Ok((kind, payload)) = receive(conn) {
        match (kind, input.as_mut()) {
            (STDIN, Some(terminal)) if payload.is_empty() && tty => {
                let _ = terminal.write_all(&[4]); // a terminal's end of input is Ctrl-D
            }
            (STDIN, Some(_)) if payload.is_empty() => input = None,
            (STDIN, Some(stdin)) => {
                if stdin.write_all(&payload).is_err() {
                    input = None; // the command stopped reading
                }
            }
            (RESIZE, Some(terminal)) if tty && payload.len() == 4 => resize(
                terminal,
                u16::from_be_bytes([payload[0], payload[1]]),
                u16::from_be_bytes([payload[2], payload[3]]),
            ),
            _ => {}
        }
    }
}

/// Send a command's output to the host until EOF. A background process it left
/// behind can hold the output open for good, so once the command has exited,
/// stop as soon as there is nothing left to read.
fn pump_output(mut output: File, kind: u8, exited: &AtomicBool, conn: &Mutex<UnixStream>) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let done = exited.load(Ordering::SeqCst); // before poll, or output could be missed
        let mut poll = libc::pollfd { fd: output.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        match unsafe { libc::poll(&mut poll, 1, 100) } {
            0 if done => return,
            n if n <= 0 => continue,
            _ => {}
        }
        let n = match output.read(&mut buf) {
            Ok(0) | Err(_) => return, // EIO: every user of the terminal is gone
            Ok(n) => n,
        };
        // If the host is gone keep draining, so the command isn't left blocked.
        if let Ok(conn) = conn.lock() {
            let _ = send(&conn, kind, &buf[..n]);
        }
    }
}

fn command_result(output: std::io::Result<std::process::Output>) -> Vec<u8> {
    match output {
        Ok(output) => {
            let mut result = format!("EXIT {}\n", output.status.code().unwrap_or(-1)).into_bytes();
            result.extend(output.stdout);
            result.extend(output.stderr);
            result
        }
        Err(error) => format!("EXIT 127\n{error}\n").into_bytes(),
    }
}

fn decode_hex(value: &str) -> Option<String> {
    if value.len() % 2 != 0 { return None; }
    let bytes: Option<Vec<u8>> = (0..value.len()).step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok()).collect();
    String::from_utf8(bytes?).ok()
}

fn read_line(conn: &mut UnixStream) -> String {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while let Ok(1) = conn.read(&mut b) {
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    String::from_utf8_lossy(&line).into_owned()
}

/// Receive a single fd over a unix socket via SCM_RIGHTS (the console-socket
/// protocol runc uses to hand back the PTY master).
fn recv_fd(sock: RawFd) -> RawFd {
    let mut dummy = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: dummy.as_mut_ptr() as *mut _,
        iov_len: 1,
    };
    let mut cmsg = [0u8; 32];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut _;
    msg.msg_controllen = cmsg.len() as _;
    let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
    if n <= 0 {
        return -1;
    }
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() {
            return -1;
        }
        *(libc::CMSG_DATA(c) as *const RawFd)
    }
}

/// Copy from one fd to another until EOF/error. Does not close (the caller owns
/// the fds and tears them down after the bridge ends).
fn copy_loop(from: RawFd, to: RawFd) {
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(from, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            break;
        }
        let mut off = 0isize;
        while off < n {
            let w = unsafe {
                libc::write(to, buf.as_ptr().offset(off) as *const _, (n - off) as usize)
            };
            if w <= 0 {
                return;
            }
            off += w;
        }
    }
}

/// Bring up eth0 and DHCP it via busybox udhcpc (NAT from VZ). The container
/// shares this netns, so it gets connectivity; /etc/resolv.conf (written by the
/// udhcpc script, bind-mounted into the container) gives it DNS.
fn setup_network() {
    use std::fs;
    let _ = fs::create_dir_all("/etc");
    let _ = fs::write("/etc/resolv.conf", b""); // ensure it exists for the bind mount
    for link in ["lo", "eth0"] {
        let _ = Command::new("/bin/busybox")
            .args(["ip", "link", "set", link, "up"])
            .status();
    }
    let _ = Command::new("/bin/busybox")
        .args(["udhcpc", "-i", "eth0", "-s", "/udhcpc.sh", "-q", "-n", "-t", "8"])
        .status();
}

fn mount(src: &std::ffi::CStr, target: &str, fstype: &std::ffi::CStr) {
    let t = CString::new(target).unwrap();
    let rc = unsafe {
        libc::mkdir(t.as_ptr(), 0o755);
        libc::mount(src.as_ptr(), t.as_ptr(), fstype.as_ptr(), 0, ptr::null())
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!("carrier-agent: mount {} ({}) failed: {e}", target, fstype.to_string_lossy());
    }
}

fn handle(req: &str) -> String {
    let mut u: libc::utsname = unsafe { mem::zeroed() };
    let uname = if unsafe { libc::uname(&mut u) } == 0 {
        let cstr = |a: &[libc::c_char]| {
            let b: Vec<u8> = a.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
            String::from_utf8_lossy(&b).into_owned()
        };
        format!("{} {} {}", cstr(&u.sysname), cstr(&u.release), cstr(&u.machine))
    } else {
        "uname failed".into()
    };
    format!("carrier-agent ok\nuname: {uname}\nyou said: {req}\n")
}
