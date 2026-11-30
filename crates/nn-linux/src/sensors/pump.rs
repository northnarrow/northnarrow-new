//! The ring pumps on threads of their own (Wave 4 restructure, R12b, lab
//! PR 269; plan §3.4).
//!
//! Until R12b every pump was a task of the agent's async runtime: woken by
//! the runtime's reactor, run when a worker had time, sending one event at
//! a time — each send a round of the bus's locks and semaphores. On a guest
//! whose CPUs a flood saturates (EXP-13c, EXP-13e) a ring fell behind while
//! no send of the bus had waited for room: in EXP-13e, a root loop of new
//! processes' refused `chmod`s, the tip of R12a lost more `fs_protect`
//! records than `main` in three runs each (`EVENT_BUS.md` §7).
//!
//! A pump here is an OS thread that blocks in `poll(2)` on its ring's
//! descriptor — the kernel wakes it, no runtime in between — reads what the
//! ring holds and sends it in batches ([`BusSender::send_batch_blocking`]):
//! at most [`BATCH_MAX`] events per round of the bus's lock, sent as soon
//! as the ring is read empty or the batch is full — never held back to fill
//! one. A wait for room, the rare case, runs on the runtime's timers while
//! the thread blocks, as the task waited before.
//!
//! What stays as it was: a pump never ends while the agent runs, so one that
//! ended — returned, failed, panicked — is a blind spot the event loop finds
//! (external audit SNS-001: [`Pump::is_finished`]) and the agent stops; a
//! closed bus ends it (the agent is stopping); a record shorter than its
//! type is counted and WARNed ([`RejectThrottle`]).

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::error;

use crate::sensors::bus::{BATCH_MAX, BusSender, SendError};
use crate::sensors::reject::RejectThrottle;

/// How long a pump's `poll(2)` waits before it looks at its stop flag: the
/// most a stopped pump (the multiplexer dropped, a lab build's abort) runs
/// on.
pub const POLL_MS: i32 = 250;

/// The most records a pump reads in one pass before it sends what it has:
/// a ring a producer keeps filling does not hold a pass forever.
pub const PASS_MAX: usize = 4 * BATCH_MAX;

/// A pump on a thread of its own: its handle and its stop flag.
pub struct PumpThread {
    handle: std::thread::JoinHandle<()>,
    stop: Arc<AtomicBool>,
}

impl PumpThread {
    /// Start `body` on a thread named after `label` (`nn-` and the label,
    /// cut to the kernel's 15 bytes). `body` gets the stop flag, which it
    /// reads at least every [`POLL_MS`]; an error it returns is logged, a
    /// panic ends the thread — either way the thread is finished, which
    /// [`Pump::is_finished`] reports.
    pub fn spawn(
        label: &'static str,
        body: impl FnOnce(&AtomicBool) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let name: String = format!("nn-{label}").chars().take(15).collect();
        let handle = std::thread::Builder::new().name(name).spawn(move || {
            // R14c: a pump starts while the loader's set is the start's
            // (`caps::lower`): the core's set back
            crate::caps::restore_core();
            if let Err(e) = body(&flag) {
                error!(label, error = %e, "ringbuf pump failed");
            }
        })?;
        Ok(Self { handle, stop })
    }

    /// Lot 353 (re-check 1 of #563, N1): `tick` every `every` (the first
    /// `every` after the start) on a thread of its own named after `label`,
    /// as [`Self::spawn`] — off the runtime's workers: a tick a mount holds
    /// (a FUSE that does not answer on a path it walks) holds this thread
    /// alone, never a worker the status and the admin socket answer on.
    /// The stop flag is read at least every [`POLL_MS`] between ticks.
    pub fn every(
        label: &'static str,
        every: Duration,
        mut tick: impl FnMut() + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn(label, move |stop| {
            let poll = Duration::from_millis(POLL_MS as u64);
            let mut due = std::time::Instant::now() + every;
            while !stop.load(Ordering::Acquire) {
                let now = std::time::Instant::now();
                if now >= due {
                    tick();
                    due = std::time::Instant::now() + every;
                    continue;
                }
                std::thread::sleep((due - now).min(poll));
            }
            Ok(())
        })
    }

    /// Ask the pump to end (it does within [`POLL_MS`]).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// The thread has ended.
    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }
}

/// Review of #474: a drain (the FIM's, the network's) on a thread of its
/// own, as the pumps are: its loop — async, it awaits the bus, the DNS and
/// connect barriers, its periodic steps — runs on a runtime of its own (one
/// thread, its own reactor and timers), so the kernel's wake-up for its
/// rings reaches that thread directly instead of a worker of the agent's
/// runtime. `make` builds the loop on that thread (its rings registered
/// with that reactor). The stop flag ends it, checked every [`POLL_MS`].
pub fn spawn_drain_thread<F, Fut>(label: &'static str, make: F) -> io::Result<PumpThread>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    PumpThread::spawn(label, move |stop| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let watch = async {
                let mut tick = tokio::time::interval(Duration::from_millis(POLL_MS as u64));
                loop {
                    tick.tick().await;
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                }
            };
            tokio::select! {
                () = make() => {}
                () = watch => {}
            }
        });
        Ok(())
    })
}

/// A telemetry task the multiplexer keeps (external audit SNS-001): a pump
/// on a thread of its own (R12b; lot 353: the open sensor's rule
/// refresher too, [`PumpThread::every`]), or a task of the runtime (the
/// FIM and network drains, the loss recorder).
pub enum Pump {
    Task(JoinHandle<()>),
    Thread(PumpThread),
}

impl Pump {
    /// It has ended: a blind spot.
    pub fn is_finished(&self) -> bool {
        match self {
            Pump::Task(h) => h.is_finished(),
            Pump::Thread(t) => t.is_finished(),
        }
    }

    /// End it: a task is aborted, a thread asked to stop.
    pub fn stop(&self) {
        match self {
            Pump::Task(h) => h.abort(),
            Pump::Thread(t) => t.stop(),
        }
    }
}

/// A ring a pump reads: its records, one at a time, and a wait for more.
pub trait RingSource {
    /// Hand the next record's bytes to `f`; `false` when the ring is empty.
    fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool;

    /// Block until the ring has a record or `timeout_ms` passed.
    fn wait(&mut self, timeout_ms: i32) -> io::Result<()>;
}

impl<T: std::borrow::Borrow<aya::maps::MapData>> RingSource for aya::maps::RingBuf<T> {
    fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
        match self.next() {
            Some(item) => {
                f(&item);
                true
            }
            None => false,
        }
    }

    fn wait(&mut self, timeout_ms: i32) -> io::Result<()> {
        wait_readable(self.as_raw_fd(), timeout_ms)
    }
}

/// `poll(2)` for `fd` readable, at most `timeout_ms`; an interrupted wait
/// is a wait that ended.
pub fn wait_readable(fd: RawFd, timeout_ms: i32) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the duration of the call; `fd` is the
    // ring's, open for as long as its owner (the caller) lives.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

/// One pass's events: the records read, each made into its events by
/// `decode` (`None`: a record too short for its type, counted).
pub type Decode<'a> = dyn FnMut(&[u8], &mut Vec<nn_model::Event>) -> bool + 'a;

/// The pump's loop: read the ring, at most [`PASS_MAX`] records a pass,
/// sending each [`BATCH_MAX`] events and what is left when the ring is
/// read empty; then wait for the next record. `decode` turns a record's
/// bytes into its events (pushed in the bus's order) and says whether it
/// could; `label` and `record_size` name the ring for the rejected
/// records' count. Returns when the stop flag is set (`Ok`) or the bus is
/// closed (`Ok`: the agent stops), or the wait fails (`Err`).
pub fn run_ring(
    label: &'static str,
    record_size: usize,
    ring: &mut dyn RingSource,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
    stop: &AtomicBool,
    decode: &mut Decode<'_>,
) -> io::Result<()> {
    let mut reject = RejectThrottle::new();
    let mut batch: Vec<nn_model::Event> = Vec::with_capacity(BATCH_MAX + 4);
    #[cfg(feature = "debug-trigger")]
    let mut drop_trigger = DropTrigger::default();
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut read = 0usize;
        let mut rejected = false;
        while read < PASS_MAX {
            let mut bad: Option<usize> = None;
            let got = ring.next_record(&mut |bytes| {
                if !decode(bytes, &mut batch) {
                    bad = Some(bytes.len());
                }
            });
            if !got {
                break;
            }
            read += 1;
            #[cfg(feature = "debug-trigger")]
            if drop_trigger.on(label) {
                batch.clear();
            }
            if let Some(len) = bad {
                reject.record(label, record_size, len);
                rejected = true;
            }
            if batch.len() >= BATCH_MAX && send(tx, rt, &mut batch).is_err() {
                return Ok(());
            }
        }
        if !batch.is_empty() && send(tx, rt, &mut batch).is_err() {
            return Ok(());
        }
        if read < PASS_MAX {
            // read empty: wait for the next record
            if !rejected {
                reject.flush_idle(label, record_size);
            }
            ring.wait(POLL_MS)?;
        }
    }
}

/// Lot 280c: the `debug-trigger` builds' blinding of one source for the
/// lab — while this file names a ring pump's label (whitespace between
/// several), that pump reads its ring and drops every event it decodes, as
/// a ring no longer delivered: the sensor self-test must miss it (a signed
/// degradation), then raise the alert at the second round. The pumps that
/// read their ring through [`run_ring`]: `process_spawn`, `file_open`,
/// `exec_check`, `fs_protect`, `module_load`, `io_uring`, `bpf_syscall`
/// and the exploit guard's (the connect, DNS and file-open sensors and the
/// drains read theirs in loops of their own).
pub const DEBUG_RING_DROP: &str = "/run/northnarrow/debug-ring-drop";

/// Whether the trigger file's text `names` names `label`.
pub fn drops(label: &str, names: &str) -> bool {
    names.split_whitespace().any(|n| n == label)
}

/// The trigger file, read at most every 500 ms by a pump.
#[cfg(feature = "debug-trigger")]
#[derive(Default)]
struct DropTrigger {
    read_at: Option<std::time::Instant>,
    on: bool,
}

#[cfg(feature = "debug-trigger")]
impl DropTrigger {
    fn on(&mut self, label: &str) -> bool {
        let now = std::time::Instant::now();
        if self
            .read_at
            .is_none_or(|t| now.duration_since(t) >= std::time::Duration::from_millis(500))
        {
            self.read_at = Some(now);
            let was = self.on;
            self.on = antitamper_bpf::kernel_roots::read_to_string(DEBUG_RING_DROP)
                .is_ok_and(|t| drops(label, &t));
            if self.on != was {
                tracing::warn!(
                    pump = label,
                    dropping = self.on,
                    "debug-trigger: this pump drops the events it decodes (lab test of the sensor \
                     self-test, lot 280c)"
                );
            }
        }
        self.on
    }
}

/// Send the batch and empty it.
fn send(
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
    batch: &mut Vec<nn_model::Event>,
) -> Result<(), SendError> {
    tx.send_batch_blocking(rt, std::mem::take(batch))
}

/// The time a stopped pump may still run: tests wait this long.
pub const STOP_WITHIN: Duration = Duration::from_millis(POLL_MS as u64 * 2);

/// Lot M13: the stop's wait for the pump threads of `pumps` to end (each
/// told to stop), at most `wait`; the labels of those still running then.
/// The stop gives it what its drain bound leaves (a 6.8 guest's signed
/// shutdown: the earlier stages had taken the drain's second, this wait
/// its full [`STOP_WITHIN`] after it, and the stop ended past its deadline,
/// exit 75 without its own signed rows).
pub fn wait_for_threads(pumps: &[(&'static str, Pump)], wait: Duration) -> Vec<&'static str> {
    let until = std::time::Instant::now() + wait;
    loop {
        let running: Vec<&'static str> = pumps
            .iter()
            .filter(|(_, p)| matches!(p, Pump::Thread(t) if !t.is_finished()))
            .map(|(label, _)| *label)
            .collect();
        let left = until.saturating_duration_since(std::time::Instant::now());
        if running.is_empty() || left.is_zero() {
            return running;
        }
        std::thread::sleep(left.min(Duration::from_millis(10)));
    }
}

#[cfg(test)]
mod tests {
    /// Lot M13: the stop's wait for its pumps ends at its bound, naming
    /// the one still running — not at a fixed [`STOP_WITHIN`] past it.
    #[test]
    fn the_wait_for_the_pumps_ends_at_its_bound_and_names_the_rest() {
        use super::*;
        let quick = PumpThread::spawn("quick", |stop| {
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        })
        .unwrap();
        // a pump in the middle of a long pass: it reads its flag late
        let late = PumpThread::spawn("late", |_| {
            std::thread::sleep(Duration::from_secs(2));
            Ok(())
        })
        .unwrap();
        let pumps = vec![("quick", Pump::Thread(quick)), ("late", Pump::Thread(late))];
        for (_, p) in &pumps {
            p.stop();
        }
        let started = std::time::Instant::now();
        let running = wait_for_threads(&pumps, Duration::from_millis(60));
        let took = started.elapsed();
        assert_eq!(running, ["late"]);
        assert!(
            took >= Duration::from_millis(60) && took < Duration::from_millis(250),
            "{took:?}"
        );
        // nothing left of the bound: no wait at all
        let started = std::time::Instant::now();
        assert_eq!(wait_for_threads(&pumps, Duration::ZERO), ["late"]);
        assert!(started.elapsed() < Duration::from_millis(50));
    }

    /// Lot M13: the bus's stop waits for its pumps with the bound its
    /// caller gives (the stop's drain bound), never a fixed one of its own.
    #[test]
    fn the_bus_stop_waits_with_its_caller_s_bound() {
        let code = include_str!("multiplexer.rs");
        let start = code
            .find("pub fn stop_bus(&mut self, wait:")
            .expect("stop_bus");
        let body = &code[start..start + code[start..].find("\n    }\n").unwrap()];
        assert_eq!(
            body.matches("wait_for_threads(&self.pumps, wait)").count(),
            1,
            "{body}"
        );
        assert!(!body.contains("STOP_WITHIN;") && !body.contains("STOP_WITHIN)"));
    }

    use super::*;

    use crate::sensors::bus::channel;

    /// Lot 353 (re-check 1 of #563, N1): a periodic tick on a thread of its
    /// own — not before its first period, again at each, and the thread ends
    /// within two polls of its stop.
    #[test]
    fn every_ticks_on_its_own_thread_and_stops() {
        use std::sync::atomic::AtomicUsize;
        let ticks = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&ticks);
        let me = std::thread::current().id();
        let other = Arc::new(AtomicBool::new(true));
        let o = Arc::clone(&other);
        let started = std::time::Instant::now();
        let t = PumpThread::every("tick_test", Duration::from_millis(100), move || {
            if std::thread::current().id() == me {
                o.store(false, Ordering::SeqCst);
            }
            n.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(ticks.load(Ordering::SeqCst), 0, "not before its period");
        while ticks.load(Ordering::SeqCst) < 3 {
            assert!(started.elapsed() < Duration::from_secs(5), "it ticks");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "once a period"
        );
        assert!(other.load(Ordering::SeqCst), "on a thread of its own");
        let stopped = std::time::Instant::now();
        t.stop();
        while !t.is_finished() {
            assert!(stopped.elapsed() < STOP_WITHIN, "it stops");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    use nn_model::Event;
    use std::collections::VecDeque;

    /// A ring of records in memory; `wait` returns at once (counting) and,
    /// after `stop_after` waits, sets the stop flag it is given.
    struct FakeRing {
        records: VecDeque<Vec<u8>>,
        waits: usize,
        stop_after: usize,
        stop: Arc<AtomicBool>,
        /// Records to add at each wait (a producer behind the pump).
        later: VecDeque<Vec<Vec<u8>>>,
        /// The bus whose P0 count is noted at each read.
        seen: Option<crate::sensors::bus::BusStats>,
        queued_at_read: Vec<u64>,
    }

    impl FakeRing {
        fn new(records: VecDeque<Vec<u8>>, stop_after: usize, stop: &Arc<AtomicBool>) -> Self {
            Self {
                records,
                waits: 0,
                stop_after,
                stop: Arc::clone(stop),
                later: VecDeque::new(),
                seen: None,
                queued_at_read: Vec::new(),
            }
        }
    }

    impl RingSource for FakeRing {
        fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
            if let Some(stats) = &self.seen {
                self.queued_at_read.push(stats.snapshot()[0].stats.enqueued);
            }
            match self.records.pop_front() {
                Some(r) => {
                    f(&r);
                    true
                }
                None => false,
            }
        }
        fn wait(&mut self, _timeout_ms: i32) -> io::Result<()> {
            self.waits += 1;
            if let Some(more) = self.later.pop_front() {
                self.records.extend(more);
            }
            if self.waits >= self.stop_after {
                self.stop.store(true, Ordering::Release);
            }
            Ok(())
        }
    }

    fn denial(pid: u32, ts: u64) -> Event {
        Event::FsProtectDenial {
            pid,
            uid: pid,
            comm: "chmod".into(),
            target_dev: 1,
            target_ino: u64::from(pid),
            operation: nn_model::FsProtectOperation::Setattr,
            timestamp_ns: ts,
        }
    }

    /// A record: 4 bytes of pid, or 1 byte for a short one.
    fn rec(pid: u32) -> Vec<u8> {
        pid.to_le_bytes().to_vec()
    }

    fn decode_pid(bytes: &[u8], out: &mut Vec<Event>) -> bool {
        let Ok(b) = <[u8; 4]>::try_from(bytes) else {
            return false;
        };
        out.push(denial(u32::from_le_bytes(b), 1));
        true
    }

    /// R12b: the pump reads the ring in passes, sends in batches of at most
    /// [`BATCH_MAX`], every record once and in its order, a short record
    /// counted and skipped; it waits once the ring is read empty, reads what
    /// came meanwhile, and ends on its stop flag.
    #[test]
    fn the_pump_sends_the_ring_in_order_in_bounded_batches() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (tx, mut rx) = channel();
        let tx = tx.for_source("test");
        let stop = Arc::new(AtomicBool::new(false));
        let n = (BATCH_MAX * 2 + 7) as u32;
        let mut records: VecDeque<Vec<u8>> = (0..n).map(rec).collect();
        records.insert(5, vec![0u8]);
        let mut ring = FakeRing::new(records, 2, &stop);
        ring.later = VecDeque::from([vec![rec(n), rec(n + 1)]]);
        ring.seen = Some(rx.stats());
        let mut decode = decode_pid;
        run_ring("test", 4, &mut ring, &tx, rt.handle(), &stop, &mut decode).unwrap();
        assert_eq!(
            ring.waits, 2,
            "a wait after each pass that read the ring empty"
        );
        // the batches are bounded: the first is sent once full — not before
        // (the short record at 5 adds no event) — before the next read
        let q = &ring.queued_at_read;
        assert_eq!(q[BATCH_MAX], 0, "a batch is not sent before it is full");
        assert_eq!(
            q[BATCH_MAX + 1],
            BATCH_MAX as u64,
            "a full batch is sent at once"
        );
        let pids: Vec<u32> = std::iter::from_fn(|| rx.try_recv())
            .map(|r| match r.envelope.event {
                Event::FsProtectDenial { pid, .. } => pid,
                e => panic!("{e:?}"),
            })
            .collect();
        assert_eq!(
            pids,
            (0..n + 2).collect::<Vec<_>>(),
            "every record once, in order"
        );
        let rejected: u64 = crate::sensors::reject::snapshot()
            .into_iter()
            .filter(|(l, _)| l == "test")
            .map(|(_, n)| n)
            .sum();
        assert_eq!(rejected, 1, "the short one counted");
    }

    /// A pass reads at most [`PASS_MAX`] records, then sends and reads on
    /// without a wait (a producer that keeps the ring full does not hold
    /// the sends back).
    #[test]
    fn a_full_ring_is_read_in_passes_without_a_wait() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut specs = nn_core::bus::SPECS;
        specs[0].capacity = 8 * PASS_MAX;
        let (tx, mut rx) = crate::sensors::bus::channel_with(specs);
        let stop = Arc::new(AtomicBool::new(false));
        let n = (PASS_MAX * 2 + 3) as u32;
        let mut ring = FakeRing::new((0..n).map(rec).collect(), 1, &stop);
        let mut decode = decode_pid;
        run_ring("full", 4, &mut ring, &tx, rt.handle(), &stop, &mut decode).unwrap();
        assert_eq!(ring.waits, 1, "only once read empty");
        assert_eq!(std::iter::from_fn(|| rx.try_recv()).count(), n as usize);
    }

    /// A ring that never runs empty does not hold a pass forever: the
    /// pump sees its stop flag at the end of each pass of [`PASS_MAX`].
    #[test]
    fn a_ring_that_never_empties_still_sees_the_stop() {
        struct Endless(u32);
        impl RingSource for Endless {
            fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
                self.0 = self.0.wrapping_add(1);
                f(&self.0.to_le_bytes());
                true
            }
            fn wait(&mut self, _: i32) -> io::Result<()> {
                panic!("an endless ring is never read empty")
            }
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (tx, rx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let t = {
            let stop = Arc::clone(&stop);
            let handle = rt.handle().clone();
            std::thread::spawn(move || {
                let mut ring = Endless(0);
                // one network event per record: P3 drops what it cannot hold
                let mut decode = |b: &[u8], out: &mut Vec<Event>| {
                    let pid = u32::from_le_bytes(b.try_into().unwrap());
                    out.push(Event::NetListener(nn_model::telemetry::NetListenerEvent {
                        timestamp_ns: 0,
                        family: 2,
                        bind_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                        bind_port: 1,
                        proto: 6,
                        pid,
                        uid: 0,
                        comm: String::new(),
                        exe: None,
                    }));
                    true
                };
                run_ring("endless", 4, &mut ring, &tx, &handle, &stop, &mut decode)
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        stop.store(true, Ordering::Release);
        let started = std::time::Instant::now();
        while !t.is_finished() {
            assert!(
                started.elapsed() < STOP_WITHIN,
                "the pass ends, the stop is seen"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        t.join().unwrap().unwrap();
        assert!(rx.stats().snapshot()[3].stats.enqueued > 0);
    }

    /// A closed bus ends the pump (the agent stops), its stop flag too, and
    /// the thread is then finished — what SNS-001's check sees.
    #[test]
    fn a_closed_bus_or_the_stop_ends_the_pump() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (tx, rx) = channel();
        drop(rx);
        let stop = Arc::new(AtomicBool::new(false));
        let mut ring = FakeRing::new((0..3).map(rec).collect(), usize::MAX, &stop);
        let mut decode = decode_pid;
        run_ring("closed", 4, &mut ring, &tx, rt.handle(), &stop, &mut decode).unwrap();
        assert_eq!(ring.waits, 0, "ended at the first send");

        let t = PumpThread::spawn("stopper", |stop| {
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        })
        .unwrap();
        let p = Pump::Thread(t);
        assert!(!p.is_finished());
        p.stop();
        let started = std::time::Instant::now();
        while !p.is_finished() {
            assert!(started.elapsed() < STOP_WITHIN, "it stops");
            std::thread::sleep(Duration::from_millis(5));
        }
        let failed = Pump::Thread(
            PumpThread::spawn("failer", |_| Err(io::Error::other("ring gone"))).unwrap(),
        );
        let started = std::time::Instant::now();
        while !failed.is_finished() {
            assert!(started.elapsed() < STOP_WITHIN, "a failed pump is finished");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `poll(2)` on a descriptor with nothing to read returns after its
    /// timeout; with data, at once.
    #[test]
    fn the_wait_is_poll_with_its_timeout() {
        let mut fds = [0i32; 2];
        // SAFETY: a pipe into a valid two-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let started = std::time::Instant::now();
        wait_readable(fds[0], 30).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(25));
        // SAFETY: one byte from a valid buffer into the pipe's write end.
        assert_eq!(unsafe { libc::write(fds[1], [1u8].as_ptr().cast(), 1) }, 1);
        let started = std::time::Instant::now();
        wait_readable(fds[0], 5_000).unwrap();
        assert!(started.elapsed() < Duration::from_millis(1_000));
        // SAFETY: closing the two descriptors this test opened.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    /// Review of #474: a drain runs on a thread of its own (named after it)
    /// with a runtime of its own — its timers and awaits work there, not on
    /// the caller's runtime —; it ends at the stop flag, and a loop that
    /// returns leaves a finished thread (SNS-001's blind spot).
    #[test]
    fn a_drain_runs_on_a_thread_and_runtime_of_its_own() {
        let (tx, rx) = std::sync::mpsc::channel();
        let drain = spawn_drain_thread("test_drain", move || async move {
            let name = std::thread::current().name().map(str::to_string);
            let own = tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::CurrentThread;
            tokio::time::sleep(Duration::from_millis(5)).await;
            tx.send((name, own)).unwrap();
            std::future::pending::<()>().await;
        })
        .unwrap();
        let (name, own) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(name.as_deref(), Some("nn-test_drain"));
        assert!(own, "a runtime of its own");
        assert!(!drain.is_finished(), "a drain never ends on its own");
        drain.stop();
        let started = std::time::Instant::now();
        while !drain.is_finished() {
            assert!(started.elapsed() < STOP_WITHIN, "stopped within its wait");
            std::thread::sleep(Duration::from_millis(5));
        }
        let ended = spawn_drain_thread("test_drain2", || async {}).unwrap();
        let started = std::time::Instant::now();
        while !ended.is_finished() {
            assert!(
                started.elapsed() < STOP_WITHIN,
                "a returned drain is finished"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Lot 280c: the debug-trigger's ring drop names a pump's label
    /// exactly (whitespace between several): `tcp_connect` blinds that pump
    /// only, not `tcp_connect_x` or the empty file.
    #[test]
    fn the_ring_drop_trigger_names_a_pump_exactly() {
        assert!(drops("tcp_connect", "tcp_connect\n"));
        assert!(drops("dns", "exec  dns"));
        assert!(!drops("tcp_connect", "tcp_connect_x"));
        assert!(!drops("tcp", "tcp_connect"));
        assert!(!drops("tcp_connect", ""));
    }
}
