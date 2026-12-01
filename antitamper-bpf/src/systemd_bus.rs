//! External audit EBPF-001: what systemd reports the host as
//! (`SystemState`: `running`, `degraded`, `stopping`, …), asked from the
//! agent's own process over systemd's private socket — one D-Bus
//! `org.freedesktop.DBus.Properties.Get` call, the one `systemctl
//! is-system-running` makes.
//!
//! Not a child `systemctl`: a child runs in the agent's cgroup, which the
//! very stop job or `systemctl kill` being judged signals — the lab saw the
//! child SIGKILLed before it answered. The private socket (root only) is
//! also the one that still answers while a shutdown has stopped the system
//! bus. Its server must be PID 1 (`SO_PEERCRED`), or the answer is not
//! systemd's.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// systemd's private socket (what `systemctl` uses as root).
pub const PRIVATE_SOCKET: &str = "/run/systemd/private";

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";

/// D-Bus message types.
const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;

/// Header field codes.
const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SIGNATURE: u8 = 8;

/// A reply larger than this is not systemd answering one property.
const MAX_MESSAGE: usize = 64 * 1024;

/// `SystemState` as systemd reports it, through `socket` (normally
/// [`PRIVATE_SOCKET`]), each read and write bounded by `timeout`.
pub fn system_state(socket: &Path, timeout: Duration) -> io::Result<String> {
    let mut s = connect(socket, timeout)?;
    state_on(&mut s)
}

/// `SystemState` on an open connection.
fn state_on(s: &mut UnixStream) -> io::Result<String> {
    match get_on(s, 1, MANAGER_PATH, MANAGER_INTERFACE, "SystemState")? {
        Value::Str(state) => Ok(state),
        v => Err(other(format!("D-Bus: SystemState is {v:?}, not a string"))),
    }
}

/// A property's value, as the variant carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    U64(u64),
    U32(u32),
    I32(i32),
    Bool(bool),
    /// The re-check of #582 (N3): an array (`as`, `a(sasbttttuii)`), its
    /// elements in order.
    Array(Vec<Value>),
    /// A structure's fields in order.
    Struct(Vec<Value>),
}

impl Value {
    /// A string's text.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// An array of strings' texts (`None` for anything else).
    pub fn strings(&self) -> Option<Vec<String>> {
        match self {
            Value::Array(v) => v.iter().map(|e| e.as_str().map(str::to_string)).collect(),
            _ => None,
        }
    }
}

/// How deep a value nests (`a(sas…)` is 3): far above systemd's.
const MAX_DEPTH: usize = 8;

/// The first complete type of signature `sig` and what follows it.
fn single_type(sig: &str) -> io::Result<(&str, &str)> {
    let b = sig.as_bytes();
    let mut i = 0usize;
    // an array's element type follows its `a`s
    while b.get(i) == Some(&b'a') {
        i += 1;
    }
    match b.get(i) {
        Some(b'(') | Some(b'{') => {
            let mut depth = 0usize;
            while let Some(c) = b.get(i) {
                match c {
                    b'(' | b'{' => depth += 1,
                    b')' | b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok((&sig[..=i], &sig[i + 1..]));
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            Err(other(format!("D-Bus: unbalanced signature {sig:?}")))
        }
        Some(_) => Ok((&sig[..=i], &sig[i + 1..])),
        None => Err(other(format!("D-Bus: incomplete signature {sig:?}"))),
    }
}

/// The alignment of a value of (complete) type `t`.
fn alignment(t: &str) -> usize {
    match t.as_bytes().first() {
        Some(b'y' | b'g' | b'v') => 1,
        Some(b'n' | b'q') => 2,
        Some(b't' | b'x' | b'd' | b'(' | b'{') => 8,
        _ => 4,
    }
}

/// `Properties.Get(interface, property)` of the object at `path`, on an
/// open connection; the signals before the reply are skipped.
fn get_on(
    s: &mut UnixStream,
    serial: u32,
    path: &str,
    interface: &str,
    property: &str,
) -> io::Result<Value> {
    s.write_all(&get_property_call(serial, path, interface, property))?;
    loop {
        let msg = read_message(s)?;
        if let Some(v) = parse_reply(&msg, serial)? {
            return Ok(v);
        }
    }
}

/// Lot 273d: a property of the manager (`Virtualization`, `Version`, …).
pub fn manager_property(socket: &Path, timeout: Duration, property: &str) -> io::Result<Value> {
    let mut s = connect(socket, timeout)?;
    get_on(&mut s, 1, MANAGER_PATH, MANAGER_INTERFACE, property)
}

/// The re-check of #582 (N3): properties `props` (`(interface, name)`) of
/// unit `unit` as systemd holds it in memory, asked on one connection, in
/// their order.
pub fn unit_properties(
    socket: &Path,
    timeout: Duration,
    unit: &str,
    props: &[(&str, &str)],
) -> io::Result<Vec<Value>> {
    let mut s = connect(socket, timeout)?;
    let path = unit_path(unit);
    props
        .iter()
        .zip(1u32..)
        .map(|((iface, name), serial)| {
            get_on(&mut s, serial, &path, iface, name)
                .map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
        })
        .collect()
}

/// Lot 273d: a property of unit `unit` as systemd holds it in memory —
/// its copy, which a refused `set-property` changed — through `interface`
/// (`org.freedesktop.systemd1.Service`, `.Slice` for the resource
/// properties). Read without authorization.
pub fn unit_property(
    socket: &Path,
    timeout: Duration,
    unit: &str,
    interface: &str,
    property: &str,
) -> io::Result<Value> {
    let mut s = connect(socket, timeout)?;
    get_on(&mut s, 1, &unit_path(unit), interface, property)
}

/// The object path of unit `unit` (`bus_label_escape`: every byte but an
/// ASCII letter or digit, and a leading digit, as `_` and two hex digits).
pub fn unit_path(unit: &str) -> String {
    let mut out = String::from("/org/freedesktop/systemd1/unit/");
    for (i, b) in unit.bytes().enumerate() {
        if b.is_ascii_alphabetic() || (b.is_ascii_digit() && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    out
}

/// Lot 273d (the review of #492): a `daemon-reload` asked by SIGHUP and
/// confirmed — the manager's `Reloading(false)` signal on a connection
/// opened before the signal (a private connection is subscribed to the
/// manager's signals without asking). `timeout` bounds the wait: no
/// confirmation in time is an error (systemd refuses a reload with less
/// than 16 MB free on `/run`, and from 253 past its `ReloadLimit*`). A
/// connection the reload closed is reopened, and a manager that answers
/// on it after the reload is taken as reloaded.
pub fn reload_verified(socket: &Path, timeout: Duration) -> io::Result<&'static str> {
    let mut s = connect(socket, timeout)?;
    let state = state_on(&mut s)?;
    if state == "stopping" {
        return Err(other(
            "systemd reports the host as stopping: no reload".to_string(),
        ));
    }
    // SAFETY: kill(2) has no memory preconditions.
    if unsafe { libc::kill(1, libc::SIGHUP) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut began = false;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(other(format!(
                "no Reloading(false) from systemd within {}s{}: the reload was refused or is \
                 still running (/run nearly full, ReloadLimit*)",
                timeout.as_secs(),
                if began {
                    " after its Reloading(true)"
                } else {
                    ""
                }
            )));
        }
        s.set_read_timeout(Some(left))?;
        let msg = match read_message(&mut s) {
            Ok(m) => m,
            Err(e)
                if e.kind() == io::ErrorKind::UnexpectedEof
                    || e.kind() == io::ErrorKind::ConnectionReset =>
            {
                // the reload closed the connection: ask again once it is back
                std::thread::sleep(Duration::from_millis(500));
                let mut again = connect(socket, timeout)?;
                state_on(&mut again)?;
                return Ok(
                    "reloaded (the connection closed with the reload; systemd answers after it)",
                );
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        match reloading_signal(&msg)? {
            Some(true) => began = true,
            Some(false) => return Ok("reloaded (Reloading(false) received)"),
            None => {}
        }
    }
}

/// The body of a manager `Reloading` signal (`b`), `None` for any other
/// message.
fn reloading_signal(msg: &[u8]) -> io::Result<Option<bool>> {
    if msg.get(1) != Some(&SIGNAL) {
        return Ok(None);
    }
    let le = msg[0] == b'l';
    let fields_len = u32_at(msg, 12, le) as usize;
    let mut c = Cursor {
        buf: msg,
        pos: 16,
        le,
    };
    let fields_end = 16 + fields_len;
    let (mut member, mut interface, mut signature) = (String::new(), String::new(), String::new());
    while c.pos < fields_end {
        c.align(8);
        if c.pos >= fields_end {
            break;
        }
        let code = c.byte()?;
        let sig = c.signature()?;
        match sig.as_str() {
            "u" => {
                c.u32()?;
            }
            "s" | "o" => {
                let v = c.string()?;
                if code == FIELD_MEMBER {
                    member = v;
                } else if code == FIELD_INTERFACE {
                    interface = v;
                }
            }
            "g" => {
                let v = c.signature()?;
                if code == FIELD_SIGNATURE {
                    signature = v;
                }
            }
            other_sig => {
                return Err(other(format!(
                    "D-Bus: unexpected header field type {other_sig:?}"
                )));
            }
        }
    }
    if member != "Reloading" || interface != MANAGER_INTERFACE || signature != "b" {
        return Ok(None);
    }
    c.pos = fields_end.div_ceil(8) * 8;
    Ok(Some(c.u32()? != 0))
}

/// Lot 273c (the review of #490): a `daemon-reload` — systemd reloads on
/// a SIGHUP (systemd(1)) — once `socket`, systemd's private socket, is
/// found served by PID 1: PID 1 is systemd, no other init is signalled. A
/// refused `set-property` still sets systemd's own copy of the property;
/// the reload takes that copy back to the unit's files before a start
/// applies it. The reload is systemd's own, after the signal: not waited
/// for (it takes a quarter of a second).
///
/// Not `Manager.Reload()` on the socket: systemd lets a caller reload at
/// once only with `CAP_SYS_ADMIN`, which the agent's unit does not grant,
/// and asks polkit for any other. The lab (lot 273c, round 4: Ubuntu 24.04,
/// systemd 255) saw every such call wait its whole 30 s timeout, and
/// systemd reload only once the agent had closed the connection ("Failed
/// to send queued message ... Transport endpoint is not connected"). Root
/// signals PID 1 without a capability (same uid).
pub fn reload(socket: &Path) -> io::Result<()> {
    reload_verified(socket, Duration::from_secs(30)).map(|_| ())
}

/// Lot 2.5 (A9): the connect itself, bounded — every round and every
/// reload asked systemd by path, unbounded: a listener whose backlog is
/// full, or a path component that does not answer (a mount over `/run`'s
/// directories), held the caller's thread for good, with no alarm. The
/// connect is made non-blocking (a full backlog is `EAGAIN` at once, never
/// a wait), on the kernel views' bounded helper
/// ([`crate::kernel_roots::bounded`]: waited for at most its deadline, a
/// few unanswered at once, the next refused at once until one returns).
fn connect_within(socket: &Path) -> io::Result<UnixStream> {
    let path = socket.to_path_buf();
    crate::kernel_roots::bounded(socket, move || connect_nonblocking(&path))
}

/// A stream connection to the Unix socket at `path`, made without waiting
/// on the listener (`SOCK_NONBLOCK`: a full backlog is `EAGAIN`), then
/// blocking again for the caller's bounded reads and writes.
fn connect_nonblocking(path: &Path) -> io::Result<UnixStream> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `sockaddr_un` is plain data; all zeros is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is no Unix socket path", path.display()),
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, b) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *b as libc::c_char;
    }
    // SAFETY: a plain socket(2) call.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and is owned by nothing else.
    let s = unsafe { UnixStream::from_raw_fd(fd) };
    let len = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    // SAFETY: `addr` is a valid `sockaddr_un` of `len` bytes.
    let r = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            len,
        )
    };
    if r != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EAGAIN) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "{}: its listener's backlog is full (not answering)",
                    path.display()
                ),
            ));
        }
        return Err(e);
    }
    s.set_nonblocking(false)?;
    Ok(s)
}

/// A connection to systemd's private socket served by PID 1, authenticated
/// (SASL EXTERNAL) and with fd passing agreed. Lot 2.5 (A9): the connect is
/// bounded as the reads and writes are (`timeout`) ([`connect_within`]).
fn connect(socket: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let mut s = connect_within(socket)?;
    // Only systemd itself answers: a socket mounted over the private one
    // by root would otherwise make the agent believe the host is stopping
    // (and stand its active response down).
    let peer = peer_pid(&s)?;
    if peer != 1 {
        return Err(other(format!(
            "{} is served by pid {peer}, not systemd",
            socket.display()
        )));
    }
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    // SASL EXTERNAL: the server checks the uid against the socket's peer
    // credentials.
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    s.write_all(b"\0")?;
    s.write_all(format!("AUTH EXTERNAL {hex}\r\n").as_bytes())?;
    let line = read_line(&mut s)?;
    if !line.starts_with("OK ") {
        return Err(other(format!("D-Bus authentication refused: {line}")));
    }
    // systemd answers nothing on a connection that did not negotiate fd
    // passing, as `systemctl` does (lab: no reply without it).
    s.write_all(b"NEGOTIATE_UNIX_FD\r\n")?;
    let line = read_line(&mut s)?;
    if line != "AGREE_UNIX_FD" {
        return Err(other(format!("D-Bus: fd passing not agreed: {line}")));
    }
    s.write_all(b"BEGIN\r\n")?;
    Ok(s)
}

/// The pid of the process that created the listening end (`SO_PEERCRED`).
fn peer_pid(s: &UnixStream) -> io::Result<i32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid out-pointers sized for SO_PEERCRED.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.pid)
}

fn other(msg: String) -> io::Error {
    io::Error::other(msg)
}

fn read_line(s: &mut impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if line.len() > 512 {
            return Err(other("D-Bus authentication line too long".into()));
        }
        s.read_exact(&mut b)?;
        line.push(b[0]);
    }
    line.truncate(line.len() - 2);
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn pad(buf: &mut Vec<u8>, align: usize) {
    while !buf.len().is_multiple_of(align) {
        buf.push(0);
    }
}

/// A string (`s`) or object path (`o`): aligned to 4, u32 length, bytes,
/// NUL. `buf` must start at an 8-aligned offset of the message.
fn put_string(buf: &mut Vec<u8>, v: &str) {
    pad(buf, 4);
    buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
    buf.extend_from_slice(v.as_bytes());
    buf.push(0);
}

/// A signature (`g`): u8 length, bytes, NUL — no alignment.
fn put_signature(buf: &mut Vec<u8>, v: &str) {
    buf.push(v.len() as u8);
    buf.extend_from_slice(v.as_bytes());
    buf.push(0);
}

/// One header field: a struct (aligned to 8) of the code and a variant.
fn put_field(fields: &mut Vec<u8>, code: u8, sig: char, value: &str) {
    pad(fields, 8);
    fields.push(code);
    put_signature(fields, &sig.to_string());
    match sig {
        'g' => put_signature(fields, value),
        _ => put_string(fields, value),
    }
}

/// `Properties.Get(interface, property)` on systemd's manager object, in
/// little-endian D-Bus wire format. The header fields array starts at
/// offset 16, which is 8-aligned, so alignment inside `fields` and `body`
/// can be counted from their own start.
fn get_property_call(serial: u32, path: &str, interface: &str, property: &str) -> Vec<u8> {
    let mut fields = Vec::new();
    put_field(&mut fields, FIELD_PATH, 'o', path);
    put_field(&mut fields, FIELD_INTERFACE, 's', PROPERTIES_INTERFACE);
    put_field(&mut fields, FIELD_MEMBER, 's', "Get");
    put_field(
        &mut fields,
        FIELD_DESTINATION,
        's',
        "org.freedesktop.systemd1",
    );
    put_field(&mut fields, FIELD_SIGNATURE, 'g', "ss");
    let mut body = Vec::new();
    put_string(&mut body, interface);
    put_string(&mut body, property);

    let mut msg = vec![b'l', METHOD_CALL, 0, 1];
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    pad(&mut msg, 8);
    msg.extend_from_slice(&body);
    msg
}

/// One whole message from the stream.
fn read_message(s: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut msg = vec![0u8; 16];
    s.read_exact(&mut msg)?;
    let le = match msg[0] {
        b'l' => true,
        b'B' => false,
        other_byte => return Err(other(format!("D-Bus: bad endianness byte {other_byte:#x}"))),
    };
    let body_len = u32_at(&msg, 4, le) as usize;
    let fields_len = u32_at(&msg, 12, le) as usize;
    let header_end = (16 + fields_len).div_ceil(8) * 8;
    let total = header_end + body_len;
    if total > MAX_MESSAGE {
        return Err(other(format!("D-Bus: {total}-byte message refused")));
    }
    msg.resize(total, 0);
    s.read_exact(&mut msg[16..])?;
    Ok(msg)
}

fn u32_at(buf: &[u8], at: usize, le: bool) -> u32 {
    let b: [u8; 4] = buf[at..at + 4].try_into().expect("4 bytes");
    if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

/// A bounds-checked reader over one message; `pos` is the absolute offset
/// (alignment is absolute in D-Bus).
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    le: bool,
}

impl Cursor<'_> {
    fn align(&mut self, n: usize) {
        self.pos = self.pos.div_ceil(n) * n;
    }
    fn byte(&mut self) -> io::Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| other("D-Bus: truncated".into()))?;
        self.pos += 1;
        Ok(b)
    }
    fn u32(&mut self) -> io::Result<u32> {
        self.align(4);
        if self.pos + 4 > self.buf.len() {
            return Err(other("D-Bus: truncated".into()));
        }
        let v = u32_at(self.buf, self.pos, self.le);
        self.pos += 4;
        Ok(v)
    }
    fn u64(&mut self) -> io::Result<u64> {
        self.align(8);
        let b = self.bytes(8)?;
        let a: [u8; 8] = b.try_into().expect("8 bytes");
        Ok(if self.le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        })
    }
    fn bytes(&mut self, n: usize) -> io::Result<&[u8]> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.buf.len());
        let end = end.ok_or_else(|| other("D-Bus: truncated".into()))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn signature(&mut self) -> io::Result<String> {
        let n = self.byte()? as usize;
        let s = String::from_utf8_lossy(self.bytes(n)?).into_owned();
        self.byte()?; // NUL
        Ok(s)
    }
    fn string(&mut self) -> io::Result<String> {
        let n = self.u32()? as usize;
        let s = String::from_utf8_lossy(self.bytes(n)?).into_owned();
        self.byte()?; // NUL
        Ok(s)
    }

    /// The re-check of #582 (N3): one value of complete type `t` — the
    /// basic types systemd's properties use, arrays, structures and dict
    /// entries (as structures), and variants.
    fn value(&mut self, t: &str, depth: usize) -> io::Result<Value> {
        if depth > MAX_DEPTH {
            return Err(other("D-Bus: a value nested too deep".into()));
        }
        let b = t.as_bytes();
        Ok(match b.first().copied() {
            Some(b's' | b'o') => Value::Str(self.string()?),
            Some(b'g') => Value::Str(self.signature()?),
            Some(b'b') => Value::Bool(self.u32()? != 0),
            Some(b'u') => Value::U32(self.u32()?),
            Some(b'i') => Value::I32(self.u32()? as i32),
            Some(b'y') => Value::U32(u32::from(self.byte()?)),
            Some(b'n' | b'q') => {
                self.align(2);
                let v = self.bytes(2)?;
                let a: [u8; 2] = v.try_into().expect("2 bytes");
                Value::U32(u32::from(if self.le {
                    u16::from_le_bytes(a)
                } else {
                    u16::from_be_bytes(a)
                }))
            }
            Some(b't' | b'x' | b'd') => Value::U64(self.u64()?),
            Some(b'v') => {
                let inner = self.signature()?;
                let (one, rest) = single_type(&inner)?;
                if !rest.is_empty() {
                    return Err(other(format!("D-Bus: a variant of {inner:?}")));
                }
                self.value(one, depth + 1)?
            }
            Some(b'a') => {
                let elem = &t[1..];
                let n = self.u32()? as usize;
                self.align(alignment(elem));
                let end = self
                    .pos
                    .checked_add(n)
                    .filter(|e| *e <= self.buf.len())
                    .ok_or_else(|| other("D-Bus: truncated".into()))?;
                let mut out = Vec::new();
                while self.pos < end {
                    out.push(self.value(elem, depth + 1)?);
                }
                if self.pos != end {
                    return Err(other(
                        "D-Bus: an array's length is not its elements'".into(),
                    ));
                }
                Value::Array(out)
            }
            Some(b'(' | b'{') => {
                self.align(8);
                let mut fields = Vec::new();
                let mut rest = &t[1..t.len() - 1];
                while !rest.is_empty() {
                    let (one, r) = single_type(rest)?;
                    fields.push(self.value(one, depth + 1)?);
                    rest = r;
                }
                Value::Struct(fields)
            }
            _ => {
                return Err(other(format!(
                    "D-Bus: a property of type {t:?} is not read here"
                )));
            }
        })
    }
}

/// The string a `METHOD_RETURN` to `serial` carries in its variant body;
/// `None` for any other message (a signal, a reply to something else); an
/// error for an `ERROR` reply to `serial`.
fn parse_reply(msg: &[u8], serial: u32) -> io::Result<Option<Value>> {
    let le = msg[0] == b'l';
    let kind = msg[1];
    let fields_len = u32_at(msg, 12, le) as usize;
    let mut c = Cursor {
        buf: msg,
        pos: 16,
        le,
    };
    let fields_end = 16 + fields_len;
    let mut reply_serial = None;
    let mut signature = String::new();
    while c.pos < fields_end {
        c.align(8);
        if c.pos >= fields_end {
            break;
        }
        let code = c.byte()?;
        let sig = c.signature()?;
        match sig.as_str() {
            "u" => {
                let v = c.u32()?;
                if code == FIELD_REPLY_SERIAL {
                    reply_serial = Some(v);
                }
            }
            "s" | "o" => {
                c.string()?;
            }
            "g" => {
                let v = c.signature()?;
                if code == FIELD_SIGNATURE {
                    signature = v;
                }
            }
            other_sig => {
                return Err(other(format!(
                    "D-Bus: unexpected header field type {other_sig:?}"
                )));
            }
        }
    }
    if reply_serial != Some(serial) {
        return Ok(None);
    }
    c.pos = fields_end.div_ceil(8) * 8;
    match kind {
        METHOD_RETURN if signature == "v" => Ok(Some(c.value("v", 0)?)),
        METHOD_RETURN => Err(other(format!("D-Bus: reply signature {signature:?}"))),
        ERROR => Err(other("D-Bus: systemd answered with an error".into())),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener at `path` with a backlog of 0 that never accepts, its one
    /// pending slot already taken: the next connect finds it full.
    fn full_listener(path: &Path) -> (std::os::fd::OwnedFd, UnixStream) {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        let fd: std::os::fd::OwnedFd = listener.into();
        // SAFETY: listen(2) again on the listener's own descriptor: its
        // backlog becomes 0.
        assert_eq!(
            unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(&fd), 0) },
            0
        );
        let first = UnixStream::connect(path).unwrap();
        (fd, first)
    }

    /// Lot 2.5 (A9): a listener at systemd's socket path that never
    /// answers no longer holds the caller: the connect is bounded (a full
    /// backlog is refused at once), and the error says why — main's
    /// `UnixStream::connect` waited for good.
    #[test]
    fn a_listener_that_never_accepts_does_not_hold_the_caller() {
        let dir = std::env::temp_dir().join(format!("nn-sdbus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("private");
        let (_listener, _first) = full_listener(&path);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(connect(&p, Duration::from_millis(500)).map(|_| ()));
        });
        let r = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the connect returned within its bound");
        let e = r.expect_err("a listener that never answers is no connection");
        assert!(
            e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut,
            "{e}"
        );
        assert!(e.to_string().contains("private"), "{e}");
        // the connect itself never waits on the listener: a full backlog is
        // refused at once (a blocking connect would wait for good)
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(connect_nonblocking(&p).map(|_| ()));
        });
        let e = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("refused at once, never waited")
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        assert!(e.to_string().contains("backlog is full"), "{e}");
        // a path that is no socket path at all
        let e = connect_nonblocking(Path::new("")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let long = Path::new("/").join("x".repeat(200));
        assert_eq!(
            connect_nonblocking(&long).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lot 2.5 (A9): a listener that answers but is not PID 1 is still no
    /// systemd; a connect that is made leaves the socket blocking again, for
    /// the bounded reads and writes.
    #[test]
    fn a_connection_is_blocking_again_and_only_pid_1_is_systemd() {
        let dir = std::env::temp_dir().join(format!("nn-sdbus1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("private");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let s = connect_within(&path).expect("connected");
        assert!(
            !s.nonblocking_probe(),
            "blocking again for the bounded reads"
        );
        let e = connect(&path, Duration::from_secs(2)).unwrap_err();
        assert!(e.to_string().contains("not systemd"), "{e}");
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    trait NonblockingProbe {
        fn nonblocking_probe(&self) -> bool;
    }
    impl NonblockingProbe for UnixStream {
        fn nonblocking_probe(&self) -> bool {
            // SAFETY: F_GETFL on an open descriptor.
            let fl = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(self), libc::F_GETFL) };
            fl >= 0 && fl & libc::O_NONBLOCK != 0
        }
    }

    /// Lot 273c: no SIGHUP unless PID 1 serves the socket — another init,
    /// or a socket mounted over systemd's, is not signalled.
    #[test]
    fn a_reload_signals_only_the_init_that_serves_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let e = reload(&path).unwrap_err();
        assert!(e.to_string().contains("not systemd"), "{e}");
        assert!(reload(&dir.path().join("none")).is_err());
    }

    /// Lot 273d: the object path of a unit, escaped as systemd escapes it.
    #[test]
    fn a_units_path_is_its_escaped_name() {
        assert_eq!(
            unit_path("northnarrow-agent.service"),
            "/org/freedesktop/systemd1/unit/northnarrow_2dagent_2eservice"
        );
        assert_eq!(
            unit_path("system.slice"),
            "/org/freedesktop/systemd1/unit/system_2eslice"
        );
        assert_eq!(unit_path("1x"), "/org/freedesktop/systemd1/unit/_31x");
    }

    /// A message with the header fields `fields` (code, signature, value)
    /// and the body `body`.
    fn message(kind: u8, fields: &[(u8, char, &str)], body: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        for (code, sig, v) in fields {
            put_field(&mut f, *code, *sig, v);
        }
        let mut msg = vec![b'l', kind, 1, 1];
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&3u32.to_le_bytes());
        msg.extend_from_slice(&(f.len() as u32).to_le_bytes());
        msg.extend_from_slice(&f);
        pad(&mut msg, 8);
        msg.extend_from_slice(body);
        msg
    }

    /// Lot 273d: the manager's Reloading signal, true then false; any other
    /// signal is not it.
    #[test]
    fn the_reloading_signal_is_read() {
        let sig = |member: &str, v: u32| {
            message(
                SIGNAL,
                &[
                    (FIELD_PATH, 'o', MANAGER_PATH),
                    (FIELD_INTERFACE, 's', MANAGER_INTERFACE),
                    (FIELD_MEMBER, 's', member),
                    (FIELD_SIGNATURE, 'g', "b"),
                ],
                &v.to_le_bytes(),
            )
        };
        assert_eq!(reloading_signal(&sig("Reloading", 1)).unwrap(), Some(true));
        assert_eq!(reloading_signal(&sig("Reloading", 0)).unwrap(), Some(false));
        assert_eq!(reloading_signal(&sig("UnitNew", 0)).unwrap(), None);
        assert_eq!(
            reloading_signal(&reply(1, METHOD_RETURN, "x")).unwrap(),
            None
        );
    }

    /// Lot 273d: a `t` property (MemoryMax) is read as a number.
    #[test]
    fn a_u64_property_is_read() {
        let mut fields = Vec::new();
        pad(&mut fields, 8);
        fields.push(FIELD_REPLY_SERIAL);
        put_signature(&mut fields, "u");
        pad(&mut fields, 4);
        fields.extend_from_slice(&5u32.to_le_bytes());
        put_field(&mut fields, FIELD_SIGNATURE, 'g', "v");
        let mut body = Vec::new();
        put_signature(&mut body, "t");
        pad(&mut body, 8);
        body.extend_from_slice(&536870912u64.to_le_bytes());
        let mut msg = vec![b'l', METHOD_RETURN, 1, 1];
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&7u32.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&body);
        assert_eq!(parse_reply(&msg, 5).unwrap(), Some(Value::U64(536870912)));
    }

    /// A reply as systemd builds it: `METHOD_RETURN`, REPLY_SERIAL and
    /// SIGNATURE `v`, body a variant holding `value`.
    fn reply(serial: u32, kind: u8, value: &str) -> Vec<u8> {
        let mut fields = Vec::new();
        pad(&mut fields, 8);
        fields.push(FIELD_REPLY_SERIAL);
        put_signature(&mut fields, "u");
        pad(&mut fields, 4);
        fields.extend_from_slice(&serial.to_le_bytes());
        put_field(&mut fields, FIELD_SIGNATURE, 'g', "v");
        let mut body = Vec::new();
        put_signature(&mut body, "s");
        put_string(&mut body, value);
        let mut msg = vec![b'l', kind, 1, 1];
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&7u32.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&body);
        msg
    }

    /// An array of strings (`as`), aligned to 4 then its elements'.
    fn put_strings(buf: &mut Vec<u8>, v: &[&str]) {
        pad(buf, 4);
        let at = buf.len();
        buf.extend_from_slice(&[0; 4]);
        let start = buf.len();
        for s in v {
            put_string(buf, s);
        }
        let n = (buf.len() - start) as u32;
        buf[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }

    /// A reply to `serial` whose variant body is `body` (signature included).
    fn reply_body(serial: u32, body: &[u8]) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.push(FIELD_REPLY_SERIAL);
        put_signature(&mut fields, "u");
        pad(&mut fields, 4);
        fields.extend_from_slice(&serial.to_le_bytes());
        put_field(&mut fields, FIELD_SIGNATURE, 'g', "v");
        let mut msg = vec![b'l', METHOD_RETURN, 1, 1];
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&7u32.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(body);
        msg
    }

    /// The re-check of #582 (N3): the properties of systemd's copy a respawn
    /// judges are arrays — `DropInPaths` and `Environment` (`as`), each
    /// `ExecStart*` (`a(sasbttttuii)`) — read as arrays of their elements,
    /// an empty one included; a length that is not its elements' is
    /// refused.
    #[test]
    fn arrays_and_structures_are_read() {
        let mut body = Vec::new();
        put_signature(&mut body, "as");
        put_strings(
            &mut body,
            &["/etc/systemd/system/a.d/x.conf", "/run/y.conf"],
        );
        assert_eq!(
            parse_reply(&reply_body(4, &body), 4).unwrap(),
            Some(Value::Array(vec![
                Value::Str("/etc/systemd/system/a.d/x.conf".into()),
                Value::Str("/run/y.conf".into())
            ]))
        );
        let mut body = Vec::new();
        put_signature(&mut body, "as");
        put_strings(&mut body, &[]);
        assert_eq!(
            parse_reply(&reply_body(4, &body), 4).unwrap(),
            Some(Value::Array(vec![]))
        );
        // one ExecStart: path, argv, ignore, 4 times, pid, code, status
        let mut body = Vec::new();
        put_signature(&mut body, "a(sasbttttuii)");
        pad(&mut body, 4);
        let at = body.len();
        body.extend_from_slice(&[0; 4]);
        pad(&mut body, 8);
        let start = body.len();
        pad(&mut body, 8);
        put_string(&mut body, "/usr/bin/northnarrow-agent");
        put_strings(
            &mut body,
            &["/usr/bin/northnarrow-agent", "--config", "/etc/x"],
        );
        pad(&mut body, 4);
        body.extend_from_slice(&0u32.to_le_bytes());
        pad(&mut body, 8);
        for t in [1u64, 2, 3, 4] {
            body.extend_from_slice(&t.to_le_bytes());
        }
        body.extend_from_slice(&77u32.to_le_bytes());
        body.extend_from_slice(&1i32.to_le_bytes());
        body.extend_from_slice(&0i32.to_le_bytes());
        let n = (body.len() - start) as u32;
        body[at..at + 4].copy_from_slice(&n.to_le_bytes());
        let v = parse_reply(&reply_body(4, &body), 4).unwrap().unwrap();
        let Value::Array(cmds) = v else {
            panic!("{v:?}")
        };
        let Value::Struct(f) = &cmds[0] else {
            panic!("{cmds:?}")
        };
        assert_eq!(f.len(), 10);
        assert_eq!(f[0].as_str(), Some("/usr/bin/northnarrow-agent"));
        assert_eq!(
            f[1].strings().unwrap(),
            ["/usr/bin/northnarrow-agent", "--config", "/etc/x"]
        );
        assert_eq!(f[2], Value::Bool(false));
        assert_eq!(f[7], Value::U32(77));
        // a length past its elements
        let mut body = Vec::new();
        put_signature(&mut body, "as");
        put_strings(&mut body, &["a"]);
        body[4] += 1;
        assert!(parse_reply(&reply_body(4, &body), 4).is_err());
        // a length short of its elements
        let mut body = Vec::new();
        put_signature(&mut body, "as");
        put_strings(&mut body, &["abc", "de"]);
        body[4] -= 1;
        assert!(parse_reply(&reply_body(4, &body), 4).is_err());
        assert_eq!(single_type("a(sasb)x").unwrap(), ("a(sasb)", "x"));
        assert_eq!(single_type("aas").unwrap(), ("aas", ""));
    }

    #[test]
    fn the_call_is_a_well_formed_properties_get() {
        let msg = get_property_call(1, MANAGER_PATH, MANAGER_INTERFACE, "SystemState");
        assert_eq!(&msg[..4], &[b'l', METHOD_CALL, 0, 1]);
        let fields_len = u32_at(&msg, 12, true) as usize;
        let body_start = (16 + fields_len).div_ceil(8) * 8;
        assert_eq!(msg.len() - body_start, u32_at(&msg, 4, true) as usize);
        let mut c = Cursor {
            buf: &msg,
            pos: 16,
            le: true,
        };
        let mut seen = Vec::new();
        while c.pos < 16 + fields_len {
            c.align(8);
            let code = c.byte().unwrap();
            let sig = c.signature().unwrap();
            let value = if sig == "g" {
                c.signature().unwrap()
            } else {
                c.string().unwrap()
            };
            seen.push((code, value));
        }
        assert_eq!(
            seen,
            vec![
                (FIELD_PATH, MANAGER_PATH.to_string()),
                (FIELD_INTERFACE, PROPERTIES_INTERFACE.to_string()),
                (FIELD_MEMBER, "Get".to_string()),
                (FIELD_DESTINATION, "org.freedesktop.systemd1".to_string()),
                (FIELD_SIGNATURE, "ss".to_string()),
            ]
        );
        c.pos = body_start;
        assert_eq!(c.string().unwrap(), MANAGER_INTERFACE);
        assert_eq!(c.string().unwrap(), "SystemState");
        assert_eq!(c.pos, msg.len());
    }

    #[test]
    fn the_reply_to_our_call_yields_the_state() {
        let msg = reply(1, METHOD_RETURN, "stopping");
        let mut stream = &msg[..];
        let read = read_message(&mut stream).unwrap();
        assert_eq!(read, msg);
        assert_eq!(
            parse_reply(&read, 1).unwrap(),
            Some(Value::Str("stopping".into()))
        );
    }

    #[test]
    fn other_messages_are_skipped_and_errors_reported() {
        assert_eq!(
            parse_reply(&reply(9, METHOD_RETURN, "running"), 1).unwrap(),
            None
        );
        assert!(parse_reply(&reply(1, ERROR, "x"), 1).is_err());
    }

    #[test]
    fn a_truncated_or_oversized_message_is_refused() {
        let msg = reply(1, METHOD_RETURN, "running");
        let mut short = &msg[..msg.len() - 3];
        assert!(read_message(&mut short).is_err());
        let mut huge = msg.clone();
        huge[4..8].copy_from_slice(&(1u32 << 30).to_le_bytes());
        let mut stream = &huge[..];
        assert!(read_message(&mut stream).is_err());
    }
}
