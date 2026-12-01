//! Lot 2.5 (A2, R9-1's binding gate; the stand-down of an upgrade): the
//! watchdog's arm of the agent's vacated role, and the window per process
//! tree as the kernel holds it.
//!
//! ## The arm
//!
//! The agent's role, vacated by its holder's exit, is taken only by the
//! restart of the agent's own unit (lot 374), and — once the watchdog
//! declares that it arms the role — only while the live watchdog's arm is
//! fresh (the eBPF side is lot 2.2's: the pinned `WATCHDOG_ARM`,
//! `common::exec_marks::agent_slot_open`). The watchdog:
//!
//! - declares the arm ([`declare`]) once it supervises its first agent;
//! - arms the role ([`arm`], never further than
//!   [`common::exec_marks::ARM_MAX_NS`] ahead, the most the hook honours)
//!   right before each start of the agent it makes, after the respawn
//!   gate's judgement; and keeps it armed ([`ARM_REFRESH`]) while it holds
//!   (an operator's start ends a hold: never refused) and while an
//!   upgrade's stand-down waits for the start the window makes;
//! - disarms it ([`disarm`]) once the new agent is found, or its start
//!   failed;
//! - withdraws the declaration ([`withdraw`]) at its own exit, so that
//!   with no watchdog the successor's own test decides, as before.
//!
//! A start nobody armed — made between the agent's death and the
//! watchdog's judgement of the host, outside a hold and a stand-down —
//! takes no role: the agent it starts gets no handle on its pins and
//! exits, and the watchdog's own start follows. A watchdog without BPF-LSM,
//! or one that cannot write the pin, arms nothing: the declaration is never
//! written, and nothing changes (a signed degradation names it).
//!
//! ## The window per process tree
//!
//! [`tree_window`] reads the kernel's grant for the window per process
//! tree (`FS_GRANT_V2`, this boot's session): its generation, and whether
//! the kernel holds it open now — its deadline, and the agent-absent grace
//! of its heartbeat. An upgrade's stand-down follows it ([`watch`]).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use aya::maps::{Array, Map, MapData};
use common::exec_marks::{
    ARM_MAX_NS, ARM_SLOT_DEADLINE, ARM_SLOT_SUPPORTED, WATCHDOG_ARM_MAP_NAME,
};
use common::wire::{FS_GRANT_V2_MAP_NAME, FsGrantV2};

/// How often a hold and a stand-down renew the arm (well inside
/// [`ARM_MAX_NS`], so the arm never lapses between two renewals).
pub const ARM_REFRESH: Duration = Duration::from_secs(10);

const _: () = assert!((ARM_REFRESH.as_secs() as u128) * 3 * 1_000_000_000 <= ARM_MAX_NS as u128);

/// `CLOCK_BOOTTIME` now (ns): the hook's clock (`bpf_ktime_get_boot_ns`).
pub fn boot_ns() -> u64 {
    antitamper_bpf::start_check::boot_ns_now()
}

/// The arm's deadline for an arm made at `now_boot_ns`: the most the hook
/// honours ([`ARM_MAX_NS`]).
pub const fn arm_deadline(now_boot_ns: u64) -> u64 {
    now_boot_ns.saturating_add(ARM_MAX_NS)
}

fn arm_map(bpffs_root: &Path) -> Result<Array<MapData, u64>> {
    let pin = bpffs_root.join(WATCHDOG_ARM_MAP_NAME);
    let data = MapData::from_pin(&pin).with_context(|| {
        format!(
            "opening pinned {WATCHDOG_ARM_MAP_NAME} at {}",
            pin.display()
        )
    })?;
    Array::try_from(Map::Array(data))
        .with_context(|| format!("{WATCHDOG_ARM_MAP_NAME} is not an Array<u64>"))
}

fn set(bpffs_root: &Path, slot: u32, value: u64) -> Result<()> {
    arm_map(bpffs_root)?
        .set(slot, &value, 0)
        .with_context(|| format!("setting {WATCHDOG_ARM_MAP_NAME}[{slot}] = {value}"))
}

/// Whether this watchdog declared the arm ([`declare`]): only then does it
/// arm, disarm or withdraw.
static DECLARED: AtomicBool = AtomicBool::new(false);

/// This watchdog declared the arm.
pub fn declared() -> bool {
    DECLARED.load(Ordering::Acquire)
}

/// The bpffs root this watchdog declared the arm under (for a withdrawal
/// at a panic).
static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Declare that this watchdog arms the agent's vacated role (no arm yet).
/// The review of #669 (P3-5): a panic withdraws it too
/// ([`withdraw_at_panic`]; `panic = "abort"` runs no destructor), as the
/// failures `run` returns do (the binary's `main`).
pub fn declare(bpffs_root: &Path) -> Result<()> {
    set(bpffs_root, ARM_SLOT_DEADLINE, 0)?;
    set(bpffs_root, ARM_SLOT_SUPPORTED, 1)?;
    let _ = ROOT.set(bpffs_root.to_path_buf());
    DECLARED.store(true, Ordering::Release);
    withdraw_at_panic();
    Ok(())
}

/// The review of #669 (P3-5): a panic of this watchdog (`panic = "abort"`:
/// no teardown runs) withdraws the arm first, so that no arm of a dead
/// watchdog outlives it into its successor's start (installed once, before
/// the hook in force).
pub fn withdraw_at_panic() {
    static HOOKED: std::sync::Once = std::sync::Once::new();
    HOOKED.call_once(|| {
        let earlier = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(root) = ROOT.get() {
                let _ = withdraw(root);
            }
            earlier(info);
        }));
    });
}

/// The slot the hook reads: the pinned `WATCHDOG_ARM` ([`Pinned`]), or a
/// test's stand-in.
pub trait Slot {
    /// Arm for [`ARM_MAX_NS`] from now; the deadline written.
    fn arm(&self) -> Result<u64>;
    /// No arm.
    fn disarm(&self) -> Result<()>;
}

/// The pinned `WATCHDOG_ARM` under a bpffs root.
pub struct Pinned(PathBuf);

impl Slot for Pinned {
    fn arm(&self) -> Result<u64> {
        arm(&self.0)
    }
    fn disarm(&self) -> Result<()> {
        disarm(&self.0)
    }
}

/// What a failed renewal is signed as (once a life: `pin_handle_failed`),
/// apart from the first arm's `arm_agent_role`.
pub const RENEW_FAILED: &str = "arm_agent_role_renewal";

/// The role armed for a start the watchdog makes or waits for, disarmed
/// when dropped — the start found, failed, or abandoned for a stop signal.
#[must_use = "the arm lasts while the guard lives"]
pub struct Armed<S: Slot = Pinned> {
    slot: S,
    holds: PathBuf,
    agent_pid: u32,
}

impl<S: Slot> Armed<S> {
    /// The arm `slot` already holds, for the start after the agent
    /// `agent_pid` (its renewals' failures signed beside the hold records
    /// at `holds`).
    pub fn new(slot: S, holds: &Path, agent_pid: u32) -> Self {
        Self {
            slot,
            holds: holds.to_path_buf(),
            agent_pid,
        }
    }

    /// Arm again (a hold's, a stand-down's or a respawn's renewal). The
    /// review of #669 (P3-7): a failure is signed (`pin_handle_failed`
    /// naming [`RENEW_FAILED`], once a life), never the journal's alone — a
    /// hold that lost its arm refuses the start that would end it.
    pub fn renew(&self) -> Result<u64> {
        self.slot.arm().inspect_err(|e| {
            crate::pin_handle_failed(&self.holds, self.agent_pid, RENEW_FAILED, e);
        })
    }

    /// The slot it arms.
    pub fn slot(&self) -> &S {
        &self.slot
    }
}

impl<S: Slot> Drop for Armed<S> {
    fn drop(&mut self) {
        match self.slot.disarm() {
            Ok(()) => tracing::info!(target: "watchdog.arm", "the agent's role disarmed"),
            Err(e) => {
                tracing::warn!(target: "watchdog.arm", error = %e, "the agent's role not disarmed (the arm lapses on its own within 30 s)");
            }
        }
    }
}

/// Lot 2.5 (A2, R9-1): renew `armed` every [`ARM_REFRESH`], never returning
/// (nothing to renew: pending) — raced against what the arm is for (a
/// hold's end, the wait for a respawned agent).
pub async fn keep_armed<S: Slot>(armed: Option<&Armed<S>>) -> std::convert::Infallible {
    let Some(armed) = armed else {
        std::future::pending::<()>().await;
        unreachable!("a pending future never completes");
    };
    let mut tick = tokio::time::interval(ARM_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tick.tick().await;
        if let Err(e) = armed.renew() {
            tracing::warn!(target: "watchdog.arm", error = %e, "the agent's role not armed again");
        }
    }
}

/// Arm the agent's vacated role now, when this watchdog declared the arm;
/// a failure is the signed degradation `arm_agent_role` (beside the hold
/// records at `hold_path`, for the agent `agent_pid`'s successor to sign)
/// and leaves the role unarmed — the start it was for may then be refused
/// its pins, and its failure is the respawn's (a hold).
pub fn arm_for_start(bpffs_root: &Path, hold_path: &Path, agent_pid: u32) -> Option<Armed> {
    if !declared() {
        return None;
    }
    match arm(bpffs_root) {
        Ok(deadline) => {
            tracing::info!(target: "watchdog.arm", deadline, agent_pid, "the agent's vacated role armed for the start the watchdog makes or waits for");
            Some(Armed::new(
                Pinned(bpffs_root.to_path_buf()),
                hold_path,
                agent_pid,
            ))
        }
        Err(e) => {
            tracing::warn!(target: "watchdog.arm", error = %e, "the agent's role could not be armed");
            crate::pin_handle_failed(hold_path, agent_pid, "arm_agent_role", &e);
            None
        }
    }
}

/// Arm the agent's vacated role for [`ARM_MAX_NS`] from now; the deadline
/// written (`CLOCK_BOOTTIME` ns).
pub fn arm(bpffs_root: &Path) -> Result<u64> {
    let deadline = arm_deadline(boot_ns());
    set(bpffs_root, ARM_SLOT_DEADLINE, deadline)?;
    Ok(deadline)
}

/// No arm: the agent's vacated role is taken by nobody while this watchdog
/// lives.
pub fn disarm(bpffs_root: &Path) -> Result<()> {
    set(bpffs_root, ARM_SLOT_DEADLINE, 0)
}

/// The watchdog leaves: no arm, no declaration (the successor's own test
/// decides, as before the arm). Nothing when it never declared.
pub fn withdraw(bpffs_root: &Path) -> Result<()> {
    if !DECLARED.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    set(bpffs_root, ARM_SLOT_DEADLINE, 0)?;
    set(bpffs_root, ARM_SLOT_SUPPORTED, 0)
}

/// The pinned arm as the hook reads it: (declared, deadline).
pub fn read(bpffs_root: &Path) -> Result<(u64, u64)> {
    let map = arm_map(bpffs_root)?;
    let supported = map
        .get(&ARM_SLOT_SUPPORTED, 0)
        .with_context(|| format!("reading {WATCHDOG_ARM_MAP_NAME}[{ARM_SLOT_SUPPORTED}]"))?;
    let deadline = map
        .get(&ARM_SLOT_DEADLINE, 0)
        .with_context(|| format!("reading {WATCHDOG_ARM_MAP_NAME}[{ARM_SLOT_DEADLINE}]"))?;
    Ok((supported, deadline))
}

/// The kernel's grant for the window per process tree, as an upgrade's
/// stand-down follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeWindow {
    /// The grant's number this boot (0: none granted).
    pub generation: u64,
    /// The kernel holds it open now (this boot's session, before its
    /// deadline, its agent's heartbeat within the agent-absent grace).
    pub open: bool,
}

/// `FsGrantV2` as aya reads it.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodGrantV2(FsGrantV2);
// SAFETY: `FsGrantV2` is `#[repr(C)]`, `Copy`, plain integers with no
// padding (it is `bytemuck::Pod`): every bit pattern is valid.
unsafe impl aya::Pod for PodGrantV2 {}

/// The window per process tree as the kernel holds it now (`FS_GRANT_V2[0]`
/// against this boot's `AGENT_SESSION[0]`), read from the pins under
/// `bpffs_root`. A read handle: the caller must be a protected pid while
/// the guard enforces.
pub fn tree_window(bpffs_root: &Path) -> Result<TreeWindow> {
    let open = |name: &str| -> Result<MapData> {
        let pin = bpffs_root.join(name);
        MapData::from_pin(&pin)
            .with_context(|| format!("opening pinned {name} at {}", pin.display()))
    };
    let session: Array<MapData, u32> =
        Array::try_from(Map::Array(open(antitamper_bpf::AGENT_SESSION_MAP_NAME)?))
            .context("AGENT_SESSION is not an Array<u32>")?;
    let session = session.get(&0, 0).context("reading AGENT_SESSION[0]")?;
    let grant: Array<MapData, PodGrantV2> =
        Array::try_from(Map::Array(open(FS_GRANT_V2_MAP_NAME)?))
            .with_context(|| format!("{FS_GRANT_V2_MAP_NAME} is not an Array<FsGrantV2>"))?;
    let grant = grant
        .get(&0, 0)
        .with_context(|| format!("reading {FS_GRANT_V2_MAP_NAME}[0]"))?
        .0;
    Ok(tree_window_of(&grant, session, boot_ns()))
}

/// [`tree_window`]'s rule on values read: a grant of another boot's session
/// is none.
pub fn tree_window_of(grant: &FsGrantV2, session: u32, now_boot_ns: u64) -> TreeWindow {
    let this_boot = grant.nonce != 0 && grant.nonce == session;
    TreeWindow {
        generation: if this_boot { grant.generation } else { 0 },
        open: grant.active(now_boot_ns, session),
    }
}

/// What an upgrade's stand-down does next ([`watch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// The window with the stand-down's generation is in force and the
    /// span its grant signed runs: keep the role armed, wait for the agent
    /// the window starts.
    Wait,
    /// The stand-down is over (why): the watchdog starts the agent again.
    Ended(&'static str),
}

/// Lot 2.5: an upgrade's stand-down holds only while the span its grant
/// signed runs (`signed_until`, unix seconds, against the watchdog's clock
/// `now_unix`) and the window it names (`generation`) is the one the
/// kernel holds open (`window`; `None`: not read) — whichever ends first
/// ends it. It never outlasts what was signed, and never follows another
/// window or one the kernel closed (its deadline, a close, the agent-absent
/// grace).
pub fn watch(
    generation: u64,
    signed_until: u64,
    now_unix: u64,
    window: Option<TreeWindow>,
) -> Watch {
    if now_unix >= signed_until {
        return Watch::Ended("the span the window's grant signed has ended");
    }
    match window {
        None => Watch::Ended("the window could not be read in the kernel"),
        Some(w) if w.generation != generation => {
            Watch::Ended("the kernel holds no window with the stand-down's generation")
        }
        Some(w) if !w.open => Watch::Ended("the kernel closed the window"),
        Some(_) => Watch::Wait,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The arm reaches the most the hook honours, never further (a further
    /// one is no arm: `agent_slot_armed`), and a renewal comes well before
    /// it lapses.
    #[test]
    fn the_arm_is_the_most_the_hook_honours() {
        assert_eq!(arm_deadline(5), 5 + ARM_MAX_NS);
        assert_eq!(arm_deadline(u64::MAX), u64::MAX);
        assert!(common::exec_marks::agent_slot_open(
            true,
            true,
            arm_deadline(100),
            100
        ));
        assert!(common::exec_marks::agent_slot_open(
            true,
            true,
            arm_deadline(100),
            100 + ARM_MAX_NS - 1
        ));
        assert!(!common::exec_marks::agent_slot_open(
            true,
            true,
            arm_deadline(100),
            100 + ARM_MAX_NS
        ));
        assert!(ARM_REFRESH.as_nanos() * 3 <= u128::from(ARM_MAX_NS));
    }

    fn grant(nonce: u32, generation: u64, expires: u64, heartbeat: u64) -> FsGrantV2 {
        FsGrantV2 {
            nonce,
            root_tgid: 7,
            generation,
            expires_boot_ns: expires,
            root_start_ticks: 1,
            heartbeat_boot_ns: heartbeat,
            first_grant_boot_ns: 1,
        }
    }

    /// The kernel's window as the stand-down reads it: this boot's grant,
    /// its generation, open by the kernel's own test (deadline, heartbeat).
    #[test]
    fn the_tree_window_is_the_kernel_s_own_test() {
        // a boot's session, as the agent draws it at its start (never 0)
        let s = std::process::id().wrapping_mul(0x9E37_79B9) | 1;
        let now = 100_000_000_000;
        let w = tree_window_of(&grant(s, 9, now + 1, now - 1), s, now);
        assert_eq!(
            w,
            TreeWindow {
                generation: 9,
                open: true
            }
        );
        // past its deadline
        let w = tree_window_of(&grant(s, 9, now, now - 1), s, now);
        assert_eq!(
            w,
            TreeWindow {
                generation: 9,
                open: false
            }
        );
        // its agent's heartbeat older than the grace
        let w = tree_window_of(
            &grant(s, 9, now + 1, now - common::wire::WINDOW_AGENT_GRACE_NS),
            s,
            now,
        );
        assert!(!w.open);
        // another boot's session: none
        let w = tree_window_of(&grant(s + 1, 9, now + 1, now - 1), s, now);
        assert_eq!(
            w,
            TreeWindow {
                generation: 0,
                open: false
            }
        );
        // none granted
        let w = tree_window_of(&FsGrantV2::default(), s, now);
        assert_eq!(
            w,
            TreeWindow {
                generation: 0,
                open: false
            }
        );
    }

    /// An upgrade's stand-down waits only while the signed span runs and
    /// the kernel holds open the window it names; anything else ends it.
    #[test]
    fn a_stand_down_never_outlasts_its_grant_or_its_window() {
        let open = Some(TreeWindow {
            generation: 4,
            open: true,
        });
        assert_eq!(watch(4, 1_000, 999, open), Watch::Wait);
        assert!(matches!(watch(4, 1_000, 1_000, open), Watch::Ended(w) if w.contains("signed")));
        assert!(matches!(watch(4, 1_000, 5_000, open), Watch::Ended(_)));
        assert!(matches!(
            watch(5, 1_000, 999, open),
            Watch::Ended(w) if w.contains("generation")
        ));
        assert!(matches!(
            watch(4, 1_000, 999, Some(TreeWindow { generation: 4, open: false })),
            Watch::Ended(w) if w.contains("closed")
        ));
        assert!(matches!(watch(4, 1_000, 999, None), Watch::Ended(w) if w.contains("read")));
        // a window the agent's start zeroed (generation 0) is no longer it
        assert!(matches!(
            watch(
                4,
                1_000,
                999,
                Some(TreeWindow {
                    generation: 0,
                    open: false
                })
            ),
            Watch::Ended(_)
        ));
    }

    /// A test's slot: the deadline it holds, on the paused clock of the
    /// test (`CLOCK_BOOTTIME` as the hook reads it), and how often armed.
    #[derive(Clone)]
    struct Fake {
        t0: tokio::time::Instant,
        deadline: std::rc::Rc<std::cell::Cell<u64>>,
        arms: std::rc::Rc<std::cell::Cell<u32>>,
        fail: bool,
    }

    impl Fake {
        fn new(fail: bool) -> Self {
            Self {
                t0: tokio::time::Instant::now(),
                deadline: Default::default(),
                arms: Default::default(),
                fail,
            }
        }
        /// The hook's clock: never 0 (a boot's first instant).
        fn now_ns(&self) -> u64 {
            1_000_000_000 + self.t0.elapsed().as_nanos() as u64
        }
        /// The hook's test now, with a live watchdog that declared the arm.
        fn open(&self) -> bool {
            common::exec_marks::agent_slot_open(true, true, self.deadline.get(), self.now_ns())
        }
    }

    impl Slot for Fake {
        fn arm(&self) -> Result<u64> {
            if self.fail {
                anyhow::bail!("the pin cannot be written (a test)");
            }
            self.arms.set(self.arms.get() + 1);
            self.deadline.set(arm_deadline(self.now_ns()));
            Ok(self.deadline.get())
        }
        fn disarm(&self) -> Result<()> {
            self.deadline.set(0);
            Ok(())
        }
    }

    /// The review of #669 (P2-3): a hold arms the role at its start and
    /// keeps it armed ([`keep_armed`]) however long it lasts — the start
    /// that ends it (the operator's, its own retry) is never refused for a
    /// lapsed arm — and its end disarms it: a start after it is refused
    /// again.
    #[tokio::test(start_paused = true)]
    async fn a_hold_keeps_the_role_armed_until_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let slot = Fake::new(false);
        // the hold's arm (`arm_for_start`), then its renewals
        slot.arm().unwrap();
        let armed = Armed::new(slot.clone(), &dir.path().join("holds"), 7);
        assert!(slot.open(), "armed at the hold's start");
        let held = async {
            for _ in 0..190 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                assert!(
                    slot.open(),
                    "the role lapsed {:?} into the hold",
                    slot.t0.elapsed()
                );
            }
        };
        tokio::select! {
            () = held => {}
            never = keep_armed(Some(&armed)) => match never {},
        }
        assert!(
            // the hold's arm, then a renewal every 10 s
            slot.arms.get() >= 10,
            "renewed every {ARM_REFRESH:?}: {} arms in 95 s",
            slot.arms.get()
        );
        drop(armed);
        assert_eq!(slot.deadline.get(), 0, "the hold's end disarms");
        assert!(!slot.open(), "a start after the hold is refused again");
        // nothing to renew: pending, never an arm
        let none: Option<&Armed<Fake>> = None;
        assert!(
            tokio::time::timeout(Duration::from_secs(60), keep_armed(none))
                .await
                .is_err()
        );
    }

    /// The review of #669 (P3-7): a renewal that fails is signed (the hold
    /// record the agent signs, naming [`RENEW_FAILED`]), not only logged.
    #[test]
    fn a_failed_renewal_is_signed() {
        let dir = tempfile::tempdir().unwrap();
        let holds = dir.path().join("holds");
        let armed = Armed::new(Fake::new(true), &holds, 7);
        assert!(armed.renew().is_err());
        let recorded = std::fs::read_to_string(&holds).expect("a hold record");
        assert!(recorded.contains(RENEW_FAILED), "{recorded}");
        assert!(
            recorded.contains(nn_proto::watchdog_hold::REASON_PIN_HANDLE_FAILED),
            "{recorded}"
        );
    }

    /// The review of #669 (P3-5): a panic (`panic = "abort"`: no teardown)
    /// withdraws the declaration first.
    #[test]
    fn a_panic_withdraws_the_arm() {
        let dir = tempfile::tempdir().unwrap();
        let _ = ROOT.set(dir.path().to_path_buf());
        DECLARED.store(true, Ordering::Release);
        withdraw_at_panic();
        assert!(
            std::thread::spawn(|| panic!("a test's panic"))
                .join()
                .is_err()
        );
        assert!(!declared(), "withdrawn at the panic");
    }
}
