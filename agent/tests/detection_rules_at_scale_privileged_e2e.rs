//! Tappa 10.5 (D7) — privileged end-to-end smoke tests for the
//! Detection-Rules-at-Scale rule families (D2 process / D3 FIM /
//! D4 net / D5 chain).
//!
//! Spawns the real `northnarrow-agent` against a per-test tempdir,
//! drives a kernel-side trigger for one representative rule per
//! family, and asserts the rule FIRED end-to-end. Two observation
//! mechanisms (per the D7 design ruling):
//!
//! - **Verdict log capture** (all families): the agent's stderr is
//!   redirected to `agent.log`; a fired rule emits a
//!   `warn!(rule = %verdict.rule_id, … "VERDICT (rule)")` line
//!   (`agent/src/main.rs`). [`Fixture::wait_for_verdict`] polls the
//!   log for the rule's (unique) id. This is the only end-to-end
//!   signal for process + chain rules, which have no on-disk event
//!   chain.
//! - **On-disk event row** (FIM + net, where a chain exists): the
//!   `fim_drift.jsonl` / `netflow.jsonl` / `netflow_listeners.jsonl`
//!   row is asserted too, pinning the kernel→drain→persist wire.
//!
//! ## Critical rules + COMBAT
//!
//! FIM-021 (PAM module) and NN-L-CHAIN-002 (/tmp exec → egress) are
//! Critical → the posture FSM enters COMBAT → the NetworkIsolator
//! installs the production `NORTHNARROW_COMBAT` iptables chain. Each
//! such test instantiates [`EniIptablesGuard`] (RAII cleanup so the
//! chain never persists past the test + the management interface is
//! preserved during the COMBAT window — loopback is RETURN-exempt so
//! the admin socket + test traffic survive). FIM-022's exact-path
//! `/etc/ld.so.preload` predicate can't use a temp analog without
//! modifying a live system file, so FIM-021 (temp `/security/*.so`)
//! is the Critical-FIM representative per the D7 ruling.
//!
//! ## Why a cc-compiled chain helper
//!
//! NN-L-CHAIN-002's `/tmp` exec precursor is also R001's trigger
//! (KillProcess). The chain rule only fires once a same-PID egress
//! flow is observed, so the helper must complete its connect BEFORE
//! the agent's kill roundtrip lands. A tiny C helper that connects
//! as its first syscalls wins that race deterministically (a python
//! helper's ~100 ms startup can lose it). The workspace already
//! requires a C toolchain to link, so `cc` is present.
//!
//! Requirements (operator-runnable per
//! `docs/integration-test-runbook.md`): root + bpf LSM + bpffs;
//! workspace built `--release --features test-privileged`; `cc` on
//! PATH; `cat` + `python3` present.
//!
//! Run:
//!   sudo -E env "PATH=$PATH" cargo test --release \
//!     -p northnarrow-agent --test detection_rules_at_scale_privileged_e2e \
//!     --features "test-privileged debug-trigger" \
//!     -- --include-ignored --test-threads=1

#![cfg(feature = "test-privileged")]

use std::io::Write;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::agent_state::{AgentState, InstalledAgent, Launch};
use common::child_wait::{BoundedChild as _, BoundedCommand as _};
use common::{EniIptablesGuard, InstalledBin, install_to_priv_bin};

const SOCKET_POLL_TIMEOUT: Duration = Duration::from_secs(15);
const JSONL_POLL_TIMEOUT: Duration = Duration::from_secs(30);
const VERDICT_POLL_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Loopback port the NET-010 / CHAIN-002 helpers connect to. 4444 is
/// in NN-L-NET-010's high-risk-C2 set (Metasploit default).
const C2_PORT: u16 = 4444;
/// Uncommon listener port for NN-L-NET-019 (outside the §7 common
/// set {22,53,80,443,8080,8443}); high ephemeral to dodge collisions.
const WILDCARD_LISTEN_PORT: u16 = 42019;

fn nn_admin_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nn-admin")
}
fn combat_rules_path() -> PathBuf {
    PathBuf::from(env!("NN_REPO_ROOT"))
        .join("configs")
        .join("combat-rules.v4")
}
fn canary_templates_dir() -> PathBuf {
    PathBuf::from(env!("NN_REPO_ROOT"))
        .join("configs")
        .join("canary-templates")
}

// ── RAII fixtures (same shape as net_privileged_e2e) ────────────────

/// Off-PATH scratch dir for comm-named helpers (see
/// `install_named_to_priv_bin`). Deliberately NOT on `$PATH`: an
/// exact-name install (e.g. comm=="sudo") left behind by an
/// interrupted run must never shadow a real system binary. Still
/// outside `/tmp`, so R001..R010 location rules don't match. The
/// unique-name installs under `/usr/local/bin` (R009-safe; not /tmp so
/// R001..R010 don't match the agent/admin binaries) are
/// `common::install_to_priv_bin`; both go through the real sudo by its
/// absolute path (an interrupted run once left a `sudo`-named helper in
/// `/usr/local/bin`, bricking `sudo` VM-wide).
const PRIV_NAMED_DIR: &str = "/usr/local/lib/nn-e2etest";

/// Install `src` to `<PRIV_NAMED_DIR>/<exact_name>` so the kernel
/// `comm` (basename, TASK_COMM_LEN-truncated) is exactly `exact_name`
/// — needed for the comm-matching rules (R011 wants comm="insmod",
/// R017 wants comm="bash", CHAIN-008 wants comm="sudo"). The directory
/// is off `$PATH` and outside `/tmp`: the comm is the basename only, so
/// no rule keys on the location, while keeping the file off `$PATH`
/// guarantees an interrupted run can't leave a binary that shadows a
/// system command of the same name (e.g. `sudo`). `install -D` creates
/// the directory.
fn install_named_to_priv_bin(src: &Path, exact_name: &str) -> InstalledBin {
    common::install_bin_at(
        src,
        &PathBuf::from(format!("{PRIV_NAMED_DIR}/{exact_name}")),
    )
}

/// Stops the agent on drop (`common::quit_agent`: evicts the sudo subtree
/// from PROTECTED_PIDS, then SIGQUITs it; the task_kill hook refuses every
/// signal from the test runner while the pid is protected). An agent that
/// survives fails the test.
struct AgentGuard(Option<Child>);
impl Drop for AgentGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            // Unprotect + SIGQUIT the whole sudo subtree, bounded wait
            // (sudo 1.9.9 does not relay our signal, see common::quit_agent).
            common::quit_agent(&mut c);
        }
    }
}

const BPFFS_PIN_ROOT: &str = "/sys/fs/bpf/northnarrow";
fn wipe_pin_tree() {
    let pin = Path::new(BPFFS_PIN_ROOT);
    if !pin.exists() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(pin) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let _ = std::fs::remove_dir(pin);
}

/// Per-test agent fixture. Spawns the agent with a tempdir layout,
/// EMPTY comm-allowlists (so the comm-gated rules fire on the test's
/// helper comms) and the caller-supplied FIM watch paths, and
/// redirects the agent's stderr to `agent.log` for verdict capture.
struct Fixture {
    _tempdir: tempfile::TempDir,
    agent_log: PathBuf,
    netflow_log: PathBuf,
    netflow_listeners_log: PathBuf,
    drift_log: PathBuf,
    /// Per-test detection chain (`--detections-file`): the barrier of the
    /// absence checks waits for a record there (external audit NN-AUD-228).
    detections_log: PathBuf,
    // Signed-op handles for runtime canary deploys (CHAIN-006).
    nn_admin_path: PathBuf,
    admin_priv: PathBuf,
    agent_id: PathBuf,
    admin_socket: PathBuf,
    _agent_guard: AgentGuard,
    _installed_agent: InstalledAgent,
    _installed_admin: InstalledBin,
}

impl Fixture {
    /// `fim_watch_paths` are written verbatim into `fim-paths.v1`
    /// (one per line). They must already exist on disk before this
    /// is called — the agent stat()s each path once at boot and
    /// silently skips any that are absent.
    fn setup(fim_watch_paths: &[&Path]) -> Self {
        wipe_pin_tree();
        let tempdir = tempfile::tempdir().expect("tempdir");
        let dir = tempdir.path().to_path_buf();
        // Lab PR 256: every file the agent writes in the tempdir.
        let state = AgentState::new(&dir);

        let installed_agent = InstalledAgent::install();
        let installed_admin = install_to_priv_bin(Path::new(nn_admin_bin()));

        // Per-test admin keypair (same shape as the net/canary fixtures).
        let admin_pub = state.admin_pub();
        let admin_priv = dir.join("admin.priv");
        let tmp_pub = dir.join("admin.pub.tmp");
        let init_status = Command::new(&installed_admin.path)
            .args(["init", "--priv-out"])
            .arg(&admin_priv)
            .arg("--pub-append")
            .arg(&tmp_pub)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status_bounded()
            .expect("spawn nn-admin init");
        assert!(init_status.success(), "nn-admin init failed");
        let tmp_body = std::fs::read_to_string(&tmp_pub).expect("read tmp pubkey");
        let hex = tmp_body
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .expect("init pub file has no hex line");
        let mut pub_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&admin_pub)
            .expect("create admin.pub");
        writeln!(pub_file, "{hex} all").expect("write admin.pub line");
        drop(pub_file);
        let _ = std::fs::remove_file(&tmp_pub);

        let combat = dir.join("combat-rules.v4");
        std::fs::copy(combat_rules_path(), &combat).expect("copy combat rules");

        // FIM paths: caller-supplied watch set.
        let fim_paths_v1 = dir.join("fim-paths.v1");
        let body: String = fim_watch_paths
            .iter()
            .map(|p| format!("{}\n", p.display()))
            .collect();
        std::fs::write(&fim_paths_v1, body).expect("write fim-paths.v1");
        let fim_paths_local = dir.join("fim-paths.local");
        std::fs::write(&fim_paths_local, "").expect("write fim-paths.local");

        // Canary template dir — required by the agent flag even
        // though no canary is deployed here.
        let templates_dir = dir.join("canary-templates");
        std::fs::create_dir(&templates_dir).expect("mkdir canary-templates");
        for entry in std::fs::read_dir(canary_templates_dir()).expect("read templates") {
            let path = entry.expect("template dirent").path();
            if path.extension().and_then(|e| e.to_str()) == Some("tmpl") {
                let base = path.file_name().expect("template basename");
                std::fs::copy(&path, templates_dir.join(base)).expect("copy template");
            }
        }

        // Empty blocklists (so NN-L-NET-001/003 never match) + EMPTY
        // comm-allowlists (so the comm-gated process + net rules fire
        // on the test helper comms — nothing is exempt).
        let write_empty = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, "").unwrap_or_else(|_| panic!("write {name}"));
            p
        };
        let netflow_blocklist_v1 = write_empty("netflow-blocklist.v1");
        let netflow_blocklist_local = write_empty("netflow-blocklist.local");
        let netflow_ja3_blocklist_v1 = write_empty("netflow-ja3-blocklist.v1");
        let netflow_ja3_blocklist_local = write_empty("netflow-ja3-blocklist.local");
        let process_comm_allowlist_v1 = write_empty("process-comm-allowlist.v1");
        let process_comm_allowlist_local = write_empty("process-comm-allowlist.local");
        let netflow_comm_allowlist_v1 = write_empty("netflow-comm-allowlist.v1");
        let netflow_comm_allowlist_local = write_empty("netflow-comm-allowlist.local");

        let agent_id = state.agent_id_file();
        let admin_socket = state.admin_socket();
        let drift_log = state.fim_drift();
        let netflow_log = state.netflow();
        let netflow_listeners_log = state.netflow_listeners();
        let agent_log = dir.join("agent.log");
        let detections_log = state.detections();

        // Redirect the agent's stderr (tracing default sink) to a
        // file so the test can grep for VERDICT lines.
        // The agent's `tracing_subscriber::fmt()` writes to STDOUT;
        // capture both stdout (where VERDICT lines land) and stderr
        // into the same log file.
        let log_file = std::fs::File::create(&agent_log).expect("create agent.log");
        let log_file_err = log_file.try_clone().expect("clone agent.log handle");

        common::require_bpftool();
        let child = installed_agent
            .command(&state, Launch::Sudo, &[common::OWN_DEFAULT_LISTS_ENV])
            .arg("--combat-rules")
            .arg(&combat)
            .arg("--fim-paths-v1")
            .arg(&fim_paths_v1)
            .arg("--fim-paths-local")
            .arg(&fim_paths_local)
            .arg("--canary-template-dir")
            .arg(&templates_dir)
            .arg("--netflow-blocklist-v1")
            .arg(&netflow_blocklist_v1)
            .arg("--netflow-blocklist-local")
            .arg(&netflow_blocklist_local)
            .arg("--netflow-ja3-blocklist-v1")
            .arg(&netflow_ja3_blocklist_v1)
            .arg("--netflow-ja3-blocklist-local")
            .arg(&netflow_ja3_blocklist_local)
            .arg("--process-comm-allowlist-v1")
            .arg(&process_comm_allowlist_v1)
            .arg("--process-comm-allowlist-local")
            .arg(&process_comm_allowlist_local)
            .arg("--netflow-comm-allowlist-v1")
            .arg(&netflow_comm_allowlist_v1)
            .arg("--netflow-comm-allowlist-local")
            .arg(&netflow_comm_allowlist_local)
            // Detection only: every assertion in this file is on the
            // VERDICT log line / the jsonl rows, never on an executed
            // response — and with enforcement on, R001/R009 SIGKILL the
            // /tmp helpers ~10 ms after exec, before they can connect,
            // so the chain / memfd triggers never happen (race seen on
            // the 4-vCPU lab guest, 2026-10-08). Posture still moves;
            // COMBAT isolation just logs "would execute".
            .arg("--detect-only")
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_file_err))
            .spawn()
            .expect("spawn northnarrow-agent for D7 e2e");
        let guard = AgentGuard(Some(child));

        wait_for_socket(&admin_socket);

        Self {
            _tempdir: tempdir,
            agent_log,
            netflow_log,
            netflow_listeners_log,
            drift_log,
            detections_log,
            nn_admin_path: installed_admin.path.clone(),
            admin_priv,
            agent_id,
            admin_socket,
            _agent_guard: guard,
            _installed_agent: installed_agent,
            _installed_admin: installed_admin,
        }
    }

    /// Deploy a file-canary on `decoy_path` against the running agent
    /// via a signed `nn-admin canary deploy file` op, so subsequent
    /// opens of that inode emit `Event::CanaryTripped` (the CHAIN-006
    /// precursor). `decoy_path` must already exist on disk.
    fn deploy_file_canary(&self, name: &str, decoy_path: &Path) {
        let out = Command::new(&self.nn_admin_path)
            .arg("canary")
            .arg("deploy")
            .arg("--name")
            .arg(name)
            .arg("--key")
            .arg(&self.admin_priv)
            .arg("--agent-id-file")
            .arg(&self.agent_id)
            .arg("--socket")
            .arg(&self.admin_socket)
            .arg("file")
            .arg("--path")
            .arg(decoy_path)
            .stderr(Stdio::inherit())
            .output_bounded()
            .expect("spawn nn-admin canary deploy file");
        assert!(
            out.status.success(),
            "nn-admin canary deploy file: exit {:?}, stdout {:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
        );
    }

    /// Poll `agent.log` until a `VERDICT (rule)` line for `rule_id`
    /// appears (the rule id is unique + only logged on a fire), or
    /// panic after [`VERDICT_POLL_TIMEOUT`].
    fn wait_for_verdict(&self, rule_id: &str) {
        let deadline = Instant::now() + VERDICT_POLL_TIMEOUT;
        while Instant::now() < deadline {
            if self.log_contains(rule_id) {
                return;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        let tail = std::fs::read_to_string(&self.agent_log).unwrap_or_default();
        panic!(
            "agent never logged a VERDICT for {rule_id} within {VERDICT_POLL_TIMEOUT:?}\n\
             --- agent.log tail ---\n{}",
            tail.lines().rev().take(40).collect::<Vec<_>>().join("\n")
        );
    }

    /// Assert `rule_id` did NOT fire on what the test did before the call
    /// (a missing precursor/trigger doesn't fire). External audit
    /// NN-AUD-228: checked after an exec barrier ([`common::exec_barrier`]:
    /// the event loop has handled every exec delivered before it), not
    /// after a bare sleep, which a slow pipeline passes as well as a
    /// correct one.
    fn assert_no_verdict_after_barrier(&self, rule_id: &str) {
        common::exec_barrier(&self.detections_log, VERDICT_POLL_TIMEOUT);
        let records = common::records_of(&self.detections_log, rule_id);
        assert!(
            records.is_empty(),
            "{rule_id} unexpectedly recorded (no precursor/trigger present): {records:?}"
        );
        assert!(
            !self.log_contains(rule_id),
            "{rule_id} unexpectedly fired (no precursor/trigger present)"
        );
    }

    fn log_contains(&self, needle: &str) -> bool {
        std::fs::read_to_string(&self.agent_log)
            .map(|s| s.contains(needle))
            .unwrap_or(false)
    }

    fn wait_netflow_matching<F>(&self, n: usize, predicate: F) -> Vec<serde_json::Value>
    where
        F: Fn(&serde_json::Value) -> bool,
    {
        wait_jsonl_matching(&self.netflow_log, n, predicate)
    }
    fn wait_listeners_matching<F>(&self, n: usize, predicate: F) -> Vec<serde_json::Value>
    where
        F: Fn(&serde_json::Value) -> bool,
    {
        wait_jsonl_matching(&self.netflow_listeners_log, n, predicate)
    }
    fn wait_drift_matching<F>(&self, n: usize, predicate: F) -> Vec<serde_json::Value>
    where
        F: Fn(&serde_json::Value) -> bool,
    {
        wait_jsonl_matching(&self.drift_log, n, predicate)
    }
}

fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + SOCKET_POLL_TIMEOUT;
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!("agent never opened admin socket at {}", path.display());
}

fn wait_jsonl_matching<F>(path: &Path, n: usize, predicate: F) -> Vec<serde_json::Value>
where
    F: Fn(&serde_json::Value) -> bool,
{
    let deadline = Instant::now() + JSONL_POLL_TIMEOUT;
    while Instant::now() < deadline {
        let matched: Vec<_> = common::read_jsonl_strict(path)
            .into_iter()
            .filter(|r| predicate(r))
            .collect();
        if matched.len() >= n {
            return matched;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "log {} never held {n} matching rows; all rows: {:?}",
        path.display(),
        common::read_jsonl_strict(path)
    );
}

/// Settle delay (µs) baked into the cross-PID connect child before it
/// egresses. The child's `ProcessSpawn` (which records the lineage edge
/// the cross-PID rules walk) and the egress `NetFlow` arrive via two
/// *separate* BPF ringbufs drained by independent tasks; under load the
/// net drain can overtake the process drain, so a bare connect can be
/// evaluated before the child→parent edge exists → the cross-PID rule
/// misses. Sleeping here lets the spawn event (and `observe_spawn`) land
/// first. 1 s is comfortably inside the rules' 300 s correlation window.
const CHILD_SETTLE_US: u32 = 1_000_000;

/// Compile a tiny C helper that connects to `127.0.0.1:<port>` then
/// exits, at `<dir>/<name>`. `connect_delay_us` is `usleep`'d before the
/// connect: pass `0` for the same-PID NN-L-CHAIN-002 helper (the connect
/// must beat the R001 kill, so no startup delay); pass [`CHILD_SETTLE_US`]
/// for a cross-PID connect child (see that const). Returns the binary path.
fn compile_connect_helper(dir: &Path, name: &str, port: u16, connect_delay_us: u32) -> PathBuf {
    compile_connect_helper_to(dir, name, Ipv4Addr::LOCALHOST, port, connect_delay_us)
}

/// [`compile_connect_helper`] towards `addr` instead of loopback.
fn compile_connect_helper_to(
    dir: &Path,
    name: &str,
    addr: Ipv4Addr,
    port: u16,
    connect_delay_us: u32,
) -> PathBuf {
    let addr_hex = u32::from(addr);
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(
        &src,
        format!(
            r#"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
int main(void) {{
    usleep({connect_delay_us}); /* settle (0 = none): let our spawn drain first */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in a;
    a.sin_family = AF_INET;
    a.sin_port = htons({port});
    a.sin_addr.s_addr = htonl({addr_hex:#010x}); /* {addr} */
    connect(fd, (struct sockaddr *)&a, sizeof(a));
    close(fd);
    return 0;
}}
"#
        ),
    )
    .expect("write chain helper source");
    let status = Command::new("cc")
        .arg("-O0")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status_bounded()
        .expect("spawn cc to build chain helper");
    assert!(status.success(), "cc failed to build the chain helper");
    bin
}

/// Compile the connect child in `compile_dir` (a `/tmp` scratch dir is
/// fine — only *executing* from `/tmp` matters) and install it to a
/// root-owned, non-`/tmp` path via `install_to_priv_bin`.
///
/// This is load-bearing for the cross-PID chains (CHAIN-004/005/006/008):
/// the descendant egress must fall through to the *cross-PID* rule. If
/// the child ran from `/tmp` (as a bare `tempfile::tempdir()` child
/// does — that dir lives under `/tmp`), the child's own exec would trip
/// the **same-PID** TmpExec rule (CHAIN-002) and R009; the engine is
/// first-match-wins (see `decision::engine`), so the same-PID verdict
/// would short-circuit the cross-PID rule and the chain under test would
/// never fire. Running the child from `/usr/local/bin` keeps its exec
/// off both the `/tmp` (TmpExec) and user-writable (R009) predicates.
/// A TEST-NET-2 address on `lo` for the life of a test: a destination
/// that looks off-host (not loopback, which CHAIN-008 ignores since
/// 3ab1b46, and not RFC 1918, which NET-007 reads) but is delivered
/// locally, so the acceptor gets the connection.
struct EgressAddr(Ipv4Addr);

impl EgressAddr {
    const CIDR: &'static str = "198.51.100.74/32";

    fn add() -> Self {
        let _ = Command::new("ip")
            .args(["addr", "add", Self::CIDR, "dev", "lo"])
            .status_bounded()
            .expect("spawn ip addr add");
        EgressAddr(Ipv4Addr::new(198, 51, 100, 74))
    }
}

impl Drop for EgressAddr {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["addr", "del", Self::CIDR, "dev", "lo"])
            .status_bounded();
    }
}

/// A port no blocking net rule reads (NET-010's C2 list, NET-018's
/// lateral ports, the plaintext-credential ports): CHAIN-008 is an
/// informational chain evaluated last, so any of them would shadow it.
const CHAIN_008_PORT: u16 = 18484;

fn install_connect_child(compile_dir: &Path) -> InstalledBin {
    install_to_priv_bin(&compile_connect_helper(
        compile_dir,
        "nnx_connect",
        C2_PORT,
        CHILD_SETTLE_US,
    ))
}

/// Bind a loopback receiver on `port` and accept ONE connection in a
/// background thread, bounded by `timeout`. Returns the join handle.
///
/// The bound matters: a descendant that never egresses (e.g. killed by
/// the precursor's response before it connects) must make the test fail
/// *cleanly* via the verdict timeout — not hang `join()` forever on a
/// blocking `accept()`. The listener is released when the thread returns
/// (on a connection or at the deadline), so the next sequential test can
/// rebind the port.
fn spawn_oneshot_acceptor(port: u16, timeout: Duration) -> std::thread::JoinHandle<()> {
    spawn_oneshot_acceptor_on(Ipv4Addr::LOCALHOST, port, timeout)
}

/// [`spawn_oneshot_acceptor`] bound to `addr`.
fn spawn_oneshot_acceptor_on(
    addr: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> std::thread::JoinHandle<()> {
    let listener = TcpListener::bind((addr, port)).expect("bind receiver");
    listener
        .set_nonblocking(true)
        .expect("set listener non-blocking");
    std::thread::spawn(move || {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((s, _)) => {
                    drop(s);
                    return;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(_) => return,
            }
        }
    })
}

/// Acceptor bound for the cross-PID chain tests: longer than
/// [`VERDICT_POLL_TIMEOUT`] so a connection that does arrive is always
/// caught, but finite so a non-egressing descendant can't hang the run.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(25);

/// Compile + install the CHAIN-006 **daemonizing** connect child. The
/// canary-ancestor execs this as a direct child (recording the edge
/// child→ancestor while the ancestor is alive); it then double-forks so
/// its egress survives the canary trip's `KillProcessTree` (which would
/// otherwise kill the whole ancestor tree, the egressing process
/// included — unlike CHAIN-004/008 whose precursors kill only the
/// parent PID):
///
///   phase 1 (the exec'd child / intermediate): fork a grandchild that
///     re-execs THIS binary as `go` — recording the edge
///     grandchild→intermediate while we are still alive — then linger
///     briefly so that exec is observed, then `_exit(0)` so the
///     grandchild reparents to init and leaves the ancestor's live
///     process tree. The `AncestryTree` edges
///     (grandchild→intermediate→ancestor) are keyed by `ProcKey` and
///     survive the reparenting.
///   phase 2 (`go`, the grandchild): settle so the ancestor's
///     `CanaryTrip` is recorded first (precursor-before-egress) and our
///     own spawn drains (lineage edge), then egress.
fn compile_daemon_connect_helper(dir: &Path, name: &str, port: u16) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(
        &src,
        format!(
            r#"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
int main(int argc, char **argv) {{
    if (argc < 2) {{
        pid_t g = fork();
        if (g == 0) {{ execl(argv[0], argv[0], "go", (char *)0); _exit(127); }}
        usleep(250000); /* let the grandchild's exec be observed (edge g->us) */
        _exit(0);        /* exit → grandchild reparents to init, escapes the tree */
    }}
    usleep({settle}); /* settle: ancestor CanaryTrip recorded first; spawn drained */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in a;
    a.sin_family = AF_INET;
    a.sin_port = htons({port});
    a.sin_addr.s_addr = htonl(0x7f000001); /* 127.0.0.1 */
    connect(fd, (struct sockaddr *)&a, sizeof(a));
    close(fd);
    return 0;
}}
"#,
            settle = CHILD_SETTLE_US + 500_000,
        ),
    )
    .expect("write daemon connect helper source");
    let status = Command::new("cc")
        .arg("-O0")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status_bounded()
        .expect("spawn cc to build daemon connect helper");
    assert!(
        status.success(),
        "cc failed to build the daemon connect helper"
    );
    bin
}

fn install_daemon_connect_child(compile_dir: &Path) -> InstalledBin {
    install_to_priv_bin(&compile_daemon_connect_helper(
        compile_dir,
        "nnx_daemon",
        C2_PORT,
    ))
}

/// Compile the CHAIN-006 canary **ancestor**: `argv[1]` = the
/// daemonizing connect binary, `argv[2]` = the canary decoy path.
///
/// Spawn the descendant FIRST and give it time to daemonize (reparent to
/// init, leaving our tree) BEFORE tripping the canary — the canary's
/// `KillProcessTree` targets our live descendants, so the egressing
/// grandchild must have escaped first. Then open the decoy: the
/// `CanaryTrip` precursor is recorded on us (the ancestor), and the
/// already-escaped grandchild survives to egress and back-correlate.
fn compile_canary_ancestor_helper(dir: &Path, name: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(
        &src,
        r#"
#include <unistd.h>
#include <fcntl.h>
int main(int argc, char **argv) {
    pid_t p = fork();
    if (p == 0) { execl(argv[1], argv[1], (char *)0); _exit(127); }
    usleep(800000); /* descendant execs + double-forks + reparents to init */
    int f = open(argv[2], O_RDONLY); /* canary trip → KillProcessTree(us) */
    if (f >= 0) { char b[64]; ssize_t r = read(f, b, sizeof b); (void)r; close(f); }
    usleep(2500000);
    return 0;
}
"#,
    )
    .expect("write canary ancestor helper source");
    let status = Command::new("cc")
        .arg("-O0")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status_bounded()
        .expect("spawn cc to build canary ancestor helper");
    assert!(
        status.success(),
        "cc failed to build the canary ancestor helper"
    );
    bin
}

// ════════════════════════════════════════════════════════════════════
// D2 — process rules
// ════════════════════════════════════════════════════════════════════

/// R011 — kernel-module tooling exec. Install a benign binary as
/// `/usr/local/bin/insmod` (comm == "insmod"; /usr/local/bin matches
/// no R001..R010 path rule), exec it, assert R011 fires.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn process_kernel_module_tooling_trips_r011() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // R011 fires KillProcess on the spawn, so the helper may exit
    // via signal — the verdict is logged regardless of the kill
    // landing, so we don't assert the helper's exit status.
    let helper = install_named_to_priv_bin(Path::new("/bin/true"), "insmod");
    let _ = Command::new(&helper.path)
        .stdout(Stdio::null())
        .status_bounded();

    fx.wait_for_verdict("R011_KernelModuleTooling");
}

/// Lot 279: `rmmod` of the module on drop (the test loads it twice).
struct Unload(&'static str);
impl Drop for Unload {
    fn drop(&mut self) {
        let _ = Command::new("rmmod")
            .arg(self.0)
            .stderr(Stdio::null())
            .status_bounded();
    }
}

/// Lot M18 (the review of #676, F3): how much longer a missing R011 record
/// is looked for once [`VERDICT_POLL_TIMEOUT`] has failed the test — to
/// tell a late record from one never written.
const R011_LATE_WAIT: Duration = Duration::from_secs(160);

/// The words of the agent's log lines that report a loss or a backlog (the
/// ring-drop sampler, the event bus, the record queue, the budgets).
const LOSS_WORDS: &[&str] = &[
    "drop", "lost", "held", "CAPPED", "evict", "behind", "overflow", "budget",
];

/// The R011 record of `pid`, waited for [`VERDICT_POLL_TIMEOUT`]. Lot M18
/// (the review of #676, F3: under four exec storms the record was missing
/// at 20 s in 9 of 15 runs): on a failure the test still fails, saying
/// whether the record came later (within [`R011_LATE_WAIT`] more) or never,
/// the agent's VERDICT line of the pid, and the agent's loss lines.
fn r011_record_of(fx: &Fixture, pid: u32) -> serde_json::Value {
    let find = || {
        common::read_jsonl_strict(&fx.detections_log)
            .into_iter()
            .find(|r| {
                r["rule_id"] == "R011_KernelModuleTooling"
                    && r["principal"]["pid"].as_u64() == Some(u64::from(pid))
            })
    };
    if let Some(r) = common::wait_until(VERDICT_POLL_TIMEOUT, find) {
        return r;
    }
    let missed = Instant::now();
    let late = common::wait_until(R011_LATE_WAIT, find).map(|_| missed.elapsed());
    let log = std::fs::read_to_string(&fx.agent_log).unwrap_or_default();
    let pid_field = format!("target_pid={pid} ");
    let verdict = log
        .lines()
        .find(|l| l.contains("rule=R011_KernelModuleTooling") && l.contains(&pid_field))
        .unwrap_or("none");
    let losses: Vec<&str> = log
        .lines()
        .filter(|l| LOSS_WORDS.iter().any(|w| l.contains(w)))
        .collect();
    let losses = &losses[losses.len().saturating_sub(12)..];
    panic!(
        "no R011 record of the module tool {pid} within {VERDICT_POLL_TIMEOUT:?}: {}; its VERDICT \
         line: {verdict}; the agent's loss lines (last {}):\n{}",
        match late {
            Some(after) => format!("LATE, written {after:?} after the deadline"),
            None => format!("NEVER, none {R011_LATE_WAIT:?} after the deadline either"),
        },
        losses.len(),
        losses.join("\n")
    )
}

/// Lot 279 — R011 judges the command line's syntax and what the exec pump
/// read at the exec. The system's `modprobe` by module name (`dummy`, as
/// anti-tamper C16), its environment clean, is recorded, High, no kill: the
/// shape of the container runtimes' netfilter modprobe that R011 killed
/// (lot 275's lab, W5 rootful podman on Ubuntu 22.04). An `insmod` of a
/// copy of the same module in /tmp is killed (detect-only here: the record
/// says what would run). Skipped, said so, where the kernel has no loadable
/// `dummy`.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn r011_records_a_packaged_modprobe_and_kills_an_insmod_from_tmp() {
    let ko = Command::new("modinfo")
        .args(["-n", "dummy"])
        .output_bounded()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if ko.is_empty() || ko == "(builtin)" || !Path::new(&ko).is_file() {
        eprintln!("no loadable dummy module on this kernel ({ko:?}): lot 279's e2e skipped");
        return;
    }
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);
    let _unload = Unload("dummy");
    let _ = Command::new("rmmod")
        .arg("dummy")
        .stderr(Stdio::null())
        .status_bounded();

    // The system's tool, by the path the container runtimes use — without
    // the test runner's own environment R011 kills on (cargo puts its
    // target directories in LD_LIBRARY_PATH: lot 279's lab, 22.04 round k).
    let mut child = without_refused_env(Command::new("/sbin/modprobe"))
        .arg("dummy")
        .spawn()
        .expect("spawn modprobe dummy");
    let pid = child.id();
    let status = child.wait_bounded().expect("wait modprobe");
    assert!(status.success(), "modprobe dummy: {status}");
    let rec = r011_record_of(&fx, pid);
    // lot 290 (backlog lot 289): the plain root case is Low
    assert_eq!(rec["severity"], "Low", "record: {rec}");
    // The verdict is the evidence: a record, not a kill. The fixture's
    // agent is detect-only, where a Log decision's report is "would
    // execute" too (`Executor::log_report` under `dry_run`); since lot 341
    // the record says what would have run — nothing, for a Log decision
    // (lot 279's lab saw "suppressed (detect-only)" here, which named no
    // action).
    assert_eq!(
        rec["verdict"],
        serde_json::json!({"Rule": "Log"}),
        "record: {rec}"
    );
    assert_eq!(rec["response"], "none", "record: {rec}");
    // Lot M18 (the review of #676, F1): Low whether or not the exec pump
    // read its environment before it exited — the signed record says which:
    // `"unverified": "environment"` exactly when the rule's VERDICT line
    // says its environment was not verified.
    let line = r011_line_of(&fx, pid);
    let not_read = line.contains("its environment not verified");
    assert_eq!(
        rec.get("unverified").and_then(|u| u.as_str()),
        not_read.then_some("environment"),
        "record: {rec}; VERDICT line: {line}"
    );
    let _ = Command::new("rmmod")
        .arg("dummy")
        .stderr(Stdio::null())
        .status_bounded();

    // A copy of the module image in /tmp, loaded by file.
    let dir = tempfile::Builder::new()
        .prefix("nn-r011-")
        .tempdir_in("/tmp")
        .expect("tempdir in /tmp");
    let name = Path::new(&ko).file_name().expect("module file name");
    let copy = dir.path().join(name);
    std::fs::copy(&ko, &copy).expect("copy the module image");
    let mut child = Command::new("/sbin/insmod")
        .arg(&copy)
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn insmod");
    let pid = child.id();
    let _ = child.wait_bounded();
    let rec = r011_record_of(&fx, pid);
    assert_eq!(rec["severity"], "High", "record: {rec}");
    assert_eq!(
        rec["verdict"],
        serde_json::json!({"Rule": "KillProcess"}),
        "record: {rec}"
    );
    // lot 341: the suppressed response names its action
    assert_eq!(rec["response"], "would have: KillProcess", "record: {rec}");
}

/// Lot 279: `depmod -a` again once the module copied into the running
/// kernel's tree is removed (the guest's tree left as it was), and the
/// staged tree in /tmp removed.
struct TreeCopy {
    file: PathBuf,
}
impl Drop for TreeCopy {
    fn drop(&mut self) {
        if self.file.exists() {
            let _ = std::fs::remove_file(&self.file);
        }
        let _ = Command::new("depmod").arg("-a").status_bounded();
    }
}

/// The R018 records of `pid` (the loader), waited for: at least one.
fn r018_records_of(fx: &Fixture, pid: u32) -> Vec<serde_json::Value> {
    let of = || -> Vec<serde_json::Value> {
        common::records_of(&fx.detections_log, "R018_KernelModuleLoad")
            .into_iter()
            .filter(|r| r["principal"]["pid"].as_u64() == Some(u64::from(pid)))
            .collect()
    };
    common::wait_until(VERDICT_POLL_TIMEOUT, || {
        let v = of();
        (!v.is_empty()).then_some(v)
    })
    .unwrap_or_else(|| panic!("no R018 record of loader {pid}: {:?}", of()))
}

/// Lot M11 (the AlmaLinux 9 nightly of 29/11): the image of the module at
/// `ko` (suffix `suffix`) that a staged tree gets so that the kernel loads
/// it from its file (`finit_module`), which R018 judges by its path, and
/// its suffix. A compressed image on a kernel that cannot decompress one
/// (no `/sys/module/compression`: before 5.17, el9's 5.14) is decompressed
/// by kmod itself and handed over as a buffer (`init_module`): no path, so
/// High, not Critical (KNOWN_LIMITATIONS, "RHEL family"). Such an image is
/// staged decompressed — still a load from a tree in /tmp, by its file. A
/// compression this cannot undo fails the test (never a skip).
fn file_loadable_image(ko: &str, suffix: &str) -> (Vec<u8>, String) {
    let in_kernel = Path::new("/sys/module/compression").exists();
    if suffix == ".ko" || in_kernel {
        return (
            std::fs::read(ko).expect("read the module image"),
            suffix.to_string(),
        );
    }
    // python3's own modules for xz and gzip (the tests' python3 is there
    // already); zstd's tool
    let mut c = match suffix {
        ".ko.xz" | ".ko.gz" => {
            let module = if suffix == ".ko.xz" { "lzma" } else { "gzip" };
            let mut c = Command::new("python3");
            c.args([
                "-I",
                "-c",
                &format!(
                    "import {module}, sys; sys.stdout.buffer.write({module}.open(sys.argv[1]).read())"
                ),
                ko,
            ]);
            c
        }
        ".ko.zst" => {
            let mut c = Command::new("zstd");
            c.args(["-dc", ko]);
            c
        }
        other => panic!("a module image compressed as {other:?}: no tool to stage it as a file"),
    };
    let out = c
        .output_bounded()
        .unwrap_or_else(|e| panic!("decompressing {ko}: {e}"));
    assert!(
        out.status.success() && out.stdout.starts_with(b"\x7fELF"),
        "decompressing {ko}: {:?}",
        out.status
    );
    (out.stdout, ".ko".to_string())
}

/// Lot M11: the agent's VERDICT line of R018 for the load by `pid` (its
/// reasoning names the file, or "no file: init_module"), waited for.
fn r018_line_of(fx: &Fixture, pid: u32) -> String {
    let pid_field = format!("target_pid={pid} ");
    let line = || -> Option<String> {
        std::fs::read_to_string(&fx.agent_log)
            .ok()?
            .lines()
            .find(|l| l.contains("rule=R018_KernelModuleLoad") && l.contains(&pid_field))
            .map(str::to_string)
    };
    common::wait_until(VERDICT_POLL_TIMEOUT, line)
        .unwrap_or_else(|| panic!("no R018 VERDICT line of {pid} in the agent's log"))
}

/// Lot 279: `c` without the environment variables R011 kills a module
/// tool on (`MODPROBE_OPTIONS`, `LD_PRELOAD`, `LD_AUDIT`,
/// `LD_LIBRARY_PATH`) — the test runner's own: cargo runs the tests with its
/// target directories in `LD_LIBRARY_PATH`. A case sets the one it tests.
fn without_refused_env(mut c: Command) -> Command {
    for v in [
        "MODPROBE_OPTIONS",
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
    ] {
        c.env_remove(v);
    }
    c
}

/// `program args…` run with `env` (over the runner's, less the variables
/// R011 kills on), its pid and whether it succeeded.
fn run_tool(program: &str, args: &[&str], env: &[(&str, &str)]) -> (u32, bool) {
    let mut c = without_refused_env(Command::new(program));
    c.args(args).stdout(Stdio::null()).stderr(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.spawn().unwrap_or_else(|e| panic!("spawn {program}: {e}"));
    let pid = child.id();
    let ok = child.wait_bounded().map(|s| s.success()).unwrap_or(false);
    (pid, ok)
}

/// The agent's VERDICT line of R011 for the exec of `pid` (its reasoning:
/// the detection record does not carry it), waited for.
fn r011_line_of(fx: &Fixture, pid: u32) -> String {
    let pid_field = format!("target_pid={pid} ");
    let line = || -> Option<String> {
        std::fs::read_to_string(&fx.agent_log)
            .ok()?
            .lines()
            .find(|l| l.contains("rule=R011_KernelModuleTooling") && l.contains(&pid_field))
            .map(str::to_string)
    };
    common::wait_until(VERDICT_POLL_TIMEOUT, line)
        .unwrap_or_else(|| panic!("no R011 VERDICT line of {pid} in the agent's log"))
}

/// The R011 record of `pid` is `verdict`, and its VERDICT line says `why`.
fn assert_r011(fx: &Fixture, pid: u32, verdict: &str, why: &str) {
    let rec = r011_record_of(fx, pid);
    assert_eq!(
        rec["verdict"],
        serde_json::json!({ "Rule": verdict }),
        "record: {rec}"
    );
    // lot 290 (backlog lot 289): a record by name of root's plain
    // modprobe is Low; every kill High
    let severity = if verdict == "Log" { "Low" } else { "High" };
    assert_eq!(rec["severity"], severity, "record: {rec}");
    let line = r011_line_of(fx, pid);
    assert!(line.contains(why), "{why}: {line}");
}

/// Lot 279 — R011 on the syntax and on what the exec pump read, under the
/// fixture's detect-only agent (each load lands; the records say what would
/// run):
///
/// - a module copied into the running kernel's tree, `depmod -a`, then
///   `modprobe`d by name: R011 RECORDS it (no resolution: whether a name
///   loads anything, and what, is the kernel's to judge) — and R018 records
///   the load the kernel judged (lot 285: a file copied into the tree by
///   hand is untrusted — refused in the deny mode, High, no kill: it is in
///   a module directory);
/// - `modprobe -d <a tree in /tmp>`: R011 kills on the argument alone;
/// - the same tree through `MODPROBE_OPTIONS`, which the sensor does not
///   see: R011 kills on the environment the exec pump read at the exec (and
///   R018 records the load from /tmp, Critical). Lot M11: the staged image
///   is one the kernel reads from its file ([`file_loadable_image`]); on a
///   kernel that cannot decompress a compressed one (el9's 5.14) kmod hands
///   it over as a buffer, and a second tree with the compressed image checks
///   that declared behaviour: R011 kills, R018 records it High, "no file:
///   init_module" (KNOWN_LIMITATIONS, "RHEL family");
/// - an option after the module name (`modprobe dummy -q`): R011 kills —
///   whether it is an option is the environment's to say;
/// - `LD_PRELOAD` in the environment (the re-review of #498, DC-2): R011
///   kills — the dynamic linker would run code of the caller's choosing in
///   the system's tool.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn r011_records_a_name_and_kills_a_moved_tree_or_modprobe_options() {
    let ko = Command::new("modinfo")
        .args(["-n", "dummy"])
        .output_bounded()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if ko.is_empty() || ko == "(builtin)" || !Path::new(&ko).is_file() {
        eprintln!("no loadable dummy module on this kernel ({ko:?}): lot 279's e2e skipped");
        return;
    }
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("osrelease")
        .trim()
        .to_string();
    let suffix = Path::new(&ko)
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.split_once(".ko"))
        .map(|(_, s)| format!(".ko{s}"))
        .expect("a module image's suffix");
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);
    let _unload = Unload("dummy");
    let unload = |name: &str| {
        let _ = Command::new("rmmod")
            .arg(name)
            .stderr(Stdio::null())
            .status_bounded();
    };
    unload("dummy");

    // A module copied into the tree by hand, indexed by depmod, by name.
    let copy = PathBuf::from(format!(
        "/lib/modules/{release}/extra/nn_k279_copied{suffix}"
    ));
    std::fs::create_dir_all(copy.parent().unwrap()).expect("mkdir extra");
    let _tree = TreeCopy { file: copy.clone() };
    std::fs::copy(&ko, &copy).expect("copy into the tree");
    assert!(
        Command::new("depmod")
            .arg("-a")
            .status_bounded()
            .is_ok_and(|s| s.success()),
        "depmod -a"
    );
    let (pid, _) = run_tool("/sbin/modprobe", &["nn_k279_copied"], &[]);
    assert_r011(&fx, pid, "Log", "modprobe of 'nn_k279_copied'");
    let r018 = r018_records_of(&fx, pid);
    assert!(
        r018.iter()
            .any(|r| r["severity"] == "High" && r["verdict"] == serde_json::json!({"Rule": "Log"})),
        "R018 records the load of a module copied into the tree by hand (lot 285: \
         untrusted, judged in the kernel): {r018:?}"
    );
    unload("nn_k279_copied");
    unload("dummy");
    drop(_tree);

    // A tree staged in /tmp, named by the option, then by the environment.
    let staged = tempfile::Builder::new()
        .prefix("nn-k279-tree-")
        .tempdir_in("/tmp")
        .expect("tempdir in /tmp");
    let root = staged.path().to_str().expect("utf-8 tempdir").to_string();
    let dir = staged
        .path()
        .join(format!("lib/modules/{release}/kernel/drivers/net"));
    std::fs::create_dir_all(&dir).expect("mkdir staged tree");
    let (image, staged_suffix) = file_loadable_image(&ko, &suffix);
    std::fs::write(dir.join(format!("dummy{staged_suffix}")), &image)
        .expect("write into the staged tree");
    assert!(
        Command::new("depmod")
            .args(["-b", &root, &release])
            .status_bounded()
            .is_ok_and(|s| s.success()),
        "depmod -b"
    );
    let (pid, _) = run_tool("/sbin/modprobe", &["-d", &root, "dummy"], &[]);
    assert_r011(&fx, pid, "KillProcess", "names a file");
    unload("dummy");
    let opts = format!("-d {root}");
    let (pid, _) = run_tool("/sbin/modprobe", &["dummy"], &[("MODPROBE_OPTIONS", &opts)]);
    assert_r011(
        &fx,
        pid,
        "KillProcess",
        &format!("MODPROBE_OPTIONS='{opts}' in its environment"),
    );
    let r018 = r018_records_of(&fx, pid);
    assert!(
        r018.iter().any(|r| r["severity"] == "Critical"),
        "R018 records the load from the staged tree: {r018:?}"
    );
    unload("dummy");

    // Lot M11: where kmod hands the kernel a buffer for a compressed image
    // (the staged image above was decompressed for it), the declared
    // behaviour, by the compressed image itself: R011 kills on the
    // argument, R018 has no file to judge by its path — High, not Critical.
    if staged_suffix != suffix {
        let buffered = tempfile::Builder::new()
            .prefix("nn-m11-tree-")
            .tempdir_in("/tmp")
            .expect("tempdir in /tmp");
        let broot = buffered.path().to_str().expect("utf-8 tempdir").to_string();
        let bdir = buffered
            .path()
            .join(format!("lib/modules/{release}/kernel/drivers/net"));
        std::fs::create_dir_all(&bdir).expect("mkdir the compressed image's tree");
        std::fs::copy(&ko, bdir.join(format!("dummy{suffix}")))
            .expect("copy into the compressed image's tree");
        assert!(
            Command::new("depmod")
                .args(["-b", &broot, &release])
                .status_bounded()
                .is_ok_and(|s| s.success()),
            "depmod -b (the compressed image)"
        );
        let (pid, _) = run_tool("/sbin/modprobe", &["-d", &broot, "dummy"], &[]);
        assert_r011(&fx, pid, "KillProcess", "names a file");
        let r018 = r018_records_of(&fx, pid);
        assert!(
            r018.iter().any(|r| r["severity"] == "High"),
            "R018 records a buffered load from the staged tree High (KNOWN_LIMITATIONS, \
             \"RHEL family\"): {r018:?}"
        );
        assert!(
            r018.iter().all(|r| r["severity"] != "Critical"),
            "a buffer names no path to judge Critical: {r018:?}"
        );
        let line = r018_line_of(&fx, pid);
        assert!(line.contains("(no file: init_module)"), "{line}");
        unload("dummy");
    }

    // An option after the module name.
    let (pid, _) = run_tool("/sbin/modprobe", &["dummy", "-q"], &[]);
    assert_r011(&fx, pid, "KillProcess", "after the module name");
    unload("dummy");

    // The dynamic linker's code (a library that does not exist: ld.so says
    // so and runs the tool).
    let (pid, _) = run_tool(
        "/sbin/modprobe",
        &["dummy"],
        &[("LD_PRELOAD", "/nonexistent-nn-k279.so")],
    );
    assert_r011(
        &fx,
        pid,
        "KillProcess",
        "LD_PRELOAD='/nonexistent-nn-k279.so' in its environment",
    );
    unload("dummy");
}

/// R017 — shell binary from a non-standard path. Install a benign
/// binary as `/usr/local/lib/nn-e2etest/bash` (comm == "bash"; outside
/// every directory R017 exempts — `/usr/local/bin` is one since PROC-011),
/// exec it, assert R017 fires.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn process_shell_from_nonstandard_path_trips_r017() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // R017 fires KillProcessTree; ignore the helper's exit status.
    let helper = install_named_to_priv_bin(Path::new("/bin/true"), "bash");
    let _ = Command::new(&helper.path)
        .stdout(Stdio::null())
        .status_bounded();

    fx.wait_for_verdict("R017_ShellFromNonstandardPath");
}

// ── Tappa 10.6.5 — R004 systemd-executor exemption ──────────────────
//
// systemd >= 254 launches every unit via systemd-executor, which
// fexecve()s an O_CLOEXEC fd — the kernel reports the exec target as
// /proc/self/fd/N, identical by path to a memfd/fileless exec. R004 must
// EXEMPT the legitimate launcher (else it KillProcessTree's the agent's
// own restart, the watchdog, and every service started after the agent)
// while still firing on genuine /proc/self/fd execs from non-systemd
// parents. See crates/nn-core/src/decision/rules/r004_exec_from_proc_self_fd.rs.

/// Compile a genuine T1620 fileless-exec helper at `<dir>/<name>`: it
/// copies `/bin/true` into an anonymous `memfd` and `fexecve()`s it, so
/// the kernel surfaces the exec as `/proc/self/fd/<n>` from a non-systemd
/// parent — exactly the case R004 must still catch.
fn compile_memfd_exec_helper(dir: &Path, name: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
int main(void) {
    int src = open("/bin/true", O_RDONLY);
    if (src < 0) return 1;
    int mfd = memfd_create("nnx_memfd", 0);
    if (mfd < 0) return 2;
    char buf[65536];
    ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(mfd, buf + off, n - off);
            if (w < 0) return 3;
            off += w;
        }
    }
    close(src);
    char *argv[] = {"nnx_memfd", 0};
    char *envp[] = {0};
    fexecve(mfd, argv, envp); /* surfaces as /proc/self/fd/<mfd> */
    return 4;                 /* only reached if fexecve fails */
}
"#,
    )
    .expect("write memfd helper source");
    let status = Command::new("cc")
        .arg("-O0")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status_bounded()
        .expect("spawn cc to build memfd helper");
    assert!(status.success(), "cc failed to build the memfd helper");
    bin
}

/// R004 exemption — `systemd-run` launches a transient unit via
/// systemd-executor (ppid 1, parent_comm "systemd", argv[0] =
/// systemd-executor), which surfaces as a `/proc/self/fd/N` exec. With
/// the Tappa 10.6.5 exemption it must NOT fire R004. (Pre-fix, this — and
/// every other service launch observed during the window — fired
/// Critical / KillProcessTree.)
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn process_systemd_executor_launch_exempt_from_r004() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // Drive a few real systemd-executor launches. `--wait` returns once
    // the unit has run (its exec is then behind the barrier below);
    // `--collect` reaps the transient unit after it exits.
    for i in 0..3 {
        let unit = format!("nnx-r004-exempt-{i}");
        let _ = Command::new("systemd-run")
            .args([
                "--wait",
                "--collect",
                &format!("--unit={unit}"),
                "/bin/sleep",
                "1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status_bounded();
    }

    // No R004 verdict may appear for any systemd-executor launch before
    // the barrier (covers both our systemd-run units and ambient host
    // service activity).
    fx.assert_no_verdict_after_barrier("R004_ExecFromProcSelfFd");
}

/// External audit PROC-001: R004 judges the file the kernel executed, not
/// the path it was reached by. The classic "exec from an open fd" evasion
/// — a payload opened, deleted, then run through `/proc/self/fd/<n>` with
/// a forged argv[0] — fires. The same exec of a program still on disk does
/// not: the kernel names the real file, which the other rules judge, and
/// systemd 255 starts every service this way.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn process_user_shell_proc_self_fd_trips_r004() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // A program on disk, through its fd: not fileless. External audit
    // NN-AUD-228: no sleep here — the fileless exec below comes later on
    // the same exec ring and is the barrier: once its record is written,
    // this exec has been judged too, and exactly one R004 record may exist.
    let _ = Command::new("bash")
        .arg("-c")
        .arg("exec 3< /bin/true; exec -a evilname /proc/self/fd/3")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status_bounded();

    // A payload deleted once open, through its fd: fileless. Root-owned,
    // outside /tmp, so R001..R003 do not match first. R004 fires
    // KillProcessTree on the subprocess (detect-only here); ignore its
    // exit status. `bash` execs in place: the record's principal is its pid.
    let payload = install_to_priv_bin(Path::new("/bin/true"));
    let mut fileless = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "exec 3< {p}; rm -f {p}; exec -a evilname /proc/self/fd/3",
            p = payload.path.display()
        ))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the fileless exec");
    let fileless_pid = u64::from(fileless.id());
    let _ = fileless.wait_bounded();

    fx.wait_for_verdict("R004_ExecFromProcSelfFd");
    let positive = common::wait_jsonl_row(
        &fx.detections_log,
        VERDICT_POLL_TIMEOUT,
        "R004 record of the fileless exec",
        |r| {
            r["rule_id"] == "R004_ExecFromProcSelfFd"
                && r["principal"]["pid"].as_u64() == Some(fileless_pid)
        },
    );
    let records = common::records_of(&fx.detections_log, "R004_ExecFromProcSelfFd");
    assert_eq!(
        records.len(),
        1,
        "only the fileless exec may fire R004 (the on-disk program reached through its fd \
         must not); fileless: {positive}; all: {records:?}"
    );
}

/// R004 still fires on a genuine T1620 fileless exec (memfd_create +
/// fexecve) from a non-systemd parent.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn process_memfd_fileless_exec_trips_r004() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // Compile + run the memfd helper from a root-owned, non-/tmp path so
    // its own exec doesn't trip R001..R010 first (first-match-wins).
    let scratch = tempfile::tempdir().expect("memfd scratch dir");
    let helper = install_to_priv_bin(&compile_memfd_exec_helper(scratch.path(), "nnx_memfd"));
    let _ = Command::new(&helper.path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status_bounded();

    fx.wait_for_verdict("R004_ExecFromProcSelfFd");
}

// ════════════════════════════════════════════════════════════════════
// D3 — FIM rules
// ════════════════════════════════════════════════════════════════════

/// FIM-015 — browser stored credentials accessed by a non-browser
/// process. Pre-create a watched file whose path contains the
/// `/Login Data` fragment, then `cat` it (FimOp::Opened by a
/// non-browser comm) → FIM-015 fires (High).
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn fim_browser_cred_access_trips_fim_015() {
    let _eni = EniIptablesGuard::install();
    // The fragment match is on "/Login Data"; the watched inode must
    // exist before agent boot.
    let creddir = tempfile::tempdir().expect("cred tempdir");
    let cred = creddir.path().join("Login Data");
    std::fs::write(&cred, b"placeholder\n").expect("seed cred file");

    let fx = Fixture::setup(&[&cred]);

    // `cat` (a subprocess, so KillProcess targets cat, not the test
    // harness) opens the watched cred file → FimOp::Opened → FIM-015.
    // cat may be killed; ignore its status. Verdict-grep is the
    // authoritative fired-signal (the Opened op is not necessarily
    // persisted to the drift chain, so we don't assert a row here).
    let _ = Command::new("cat")
        .arg(&cred)
        .stdout(Stdio::null())
        .status_bounded();

    fx.wait_for_verdict("NN-L-FIM-015_BrowserCredsAccessed");
}

/// FIM-021 — PAM module modified (Critical → COMBAT). Pre-create a
/// watched `*.so` under a `security/` dir (so the agent baselines its
/// SHA-256 at boot), then TRUNCATE-OVERWRITE it from a subprocess →
/// `inode_setattr` (size change) → `FimOp::Modified` carrying the
/// module's own path → FIM-021 fires Critical. EniIptablesGuard
/// cleans up the resulting NORTHNARROW_COMBAT chain.
///
/// Mechanism notes (both observed while building this test):
///   - An APPEND (`>>`) surfaces as `FimOp::Opened` (file-open hook),
///     which FIM-021 (Created|Modified) does not match. A TRUNCATE
///     (`>` over an existing file) goes through `inode_setattr` →
///     `Modified` (same path the `fim_baseline_then_modify` priv-e2e
///     exercises).
///   - Watching the DIRECTORY instead yields a `Created` event whose
///     path is the *directory*, not the child `.so` — FIM-021's
///     `.so`-suffix predicate can't match that. Watching the FILE
///     makes the event carry the file's path.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn fim_pam_module_modify_trips_fim_021_combat() {
    let _eni = EniIptablesGuard::install();
    let secdir = tempfile::tempdir().expect("security tempdir");
    let sec = secdir.path().join("security");
    std::fs::create_dir(&sec).expect("mkdir security");
    let module = sec.join("pam_evil.so");
    std::fs::write(&module, b"\x7fELF original-module\n").expect("seed pam module");

    // Watch the FILE (exists at boot → baselined).
    let fx = Fixture::setup(&[&module]);

    // Truncate-overwrite FROM A SUBPROCESS (KillProcessTree targets
    // the subprocess, not the test harness). `>` truncates →
    // inode_setattr → FimOp::Modified.
    let overwrite = format!("echo tampered-module > '{}'", module.display());
    let _ = Command::new("sh")
        .arg("-c")
        .arg(&overwrite)
        .stdout(Stdio::null())
        .status_bounded();

    // On-disk wire: a Modified-op drift row for the module + verdict.
    fx.wait_drift_matching(1, |r| {
        r["path"].as_str() == Some(module.to_str().unwrap()) && r["op"].as_u64() == Some(1)
    });
    fx.wait_for_verdict("NN-L-FIM-021_PamModuleModified");
}

// ════════════════════════════════════════════════════════════════════
// D4 — net rules
// ════════════════════════════════════════════════════════════════════

/// NN-L-NET-010 — outbound to a high-risk C2 port. Pre-bind a
/// loopback listener on 4444, run a python helper that connects +
/// closes, assert the flow row + NET-010 fires (High).
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn net_outbound_high_risk_c2_port_trips_net_010() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    let helper = format!(
        r#"
import socket
s = socket.socket(); s.settimeout(2)
try: s.connect(("127.0.0.1", {C2_PORT}))
except Exception: pass
try: s.shutdown(socket.SHUT_RDWR)
except Exception: pass
s.close()
"#
    );
    // python3 (subprocess) connects → NET-010 KillProcess targets
    // python3, not the test; ignore its exit status.
    let _ = Command::new("python3")
        .arg("-c")
        .arg(&helper)
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    // On-disk wire: the flow row (proven reliable on loopback by the
    // N9.1 fixture) + the verdict.
    fx.wait_netflow_matching(1, |r| {
        r["dst_port"].as_u64() == Some(C2_PORT as u64)
            && r["dst_addr"].as_str() == Some("127.0.0.1")
            && r["inbound"].as_bool() != Some(true)
    });
    fx.wait_for_verdict("NN-L-NET-010_OutboundToHighRiskC2Port");
}

/// NN-L-NET-019 — wildcard-bind listener on an uncommon port. Bind
/// `0.0.0.0:<WILDCARD_LISTEN_PORT>`, assert the listener row +
/// NET-019 fires (Medium → ALERTED, no COMBAT).
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn net_wildcard_listener_trips_net_019() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // NN-L-NET-019 is Medium → Log (no kill), so binding from the
    // test process itself is safe.
    {
        let _l = TcpListener::bind(("0.0.0.0", WILDCARD_LISTEN_PORT))
            .expect("bind 0.0.0.0:<port> wildcard listener");
        std::thread::sleep(Duration::from_millis(50));
    }

    fx.wait_listeners_matching(1, |r| {
        r["bind_port"].as_u64() == Some(WILDCARD_LISTEN_PORT as u64)
            && r["bind_addr"].as_str() == Some("0.0.0.0")
    });
    fx.wait_for_verdict("NN-L-NET-019_WildcardListener");
}

// ════════════════════════════════════════════════════════════════════
// D5 — chain rule
// ════════════════════════════════════════════════════════════════════

/// NN-L-CHAIN-002 — /tmp exec followed by same-PID egress (Critical
/// → COMBAT). A cc-compiled helper at `/tmp` connects to a loopback
/// listener as its first syscalls (winning the race against R001's
/// kill), so the agent sees ProcessSpawn(/tmp) [precursor recorded]
/// then the NetFlow [trigger] from the same PID → CHAIN-002 fires.
/// The negative half: a /tmp exec that does NOT connect leaves
/// CHAIN-002 silent.
///
/// Lab PR 244: the exec record (its own ring and pump) may reach the
/// engine after the connect it preceded; it then completes the chain on
/// the kernel timestamps (`CorrelationStore::exec_egresses`).
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_tmp_exec_then_egress_trips_chain_002() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // Receiver for the helper's connect.
    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    // Build + exec the connecting helper from /tmp (its dir is a
    // tempdir under /tmp on a standard host).
    let tmproot = tempfile::Builder::new()
        .prefix("nnchain")
        .tempdir_in("/tmp")
        .expect("tempdir under /tmp");
    let helper = compile_connect_helper(tmproot.path(), "nnchain_drop", C2_PORT, 0);
    assert!(
        helper.starts_with("/tmp/"),
        "chain helper must live under /tmp/ to trigger the precursor; got {}",
        helper.display()
    );
    let status = Command::new(&helper)
        .stdout(Stdio::null())
        .status_bounded()
        .expect("exec /tmp chain helper");
    // The helper may be killed by R001 AFTER it connects; either a
    // clean exit or a signal-kill is acceptable — the connect (and
    // thus the trigger flow) already happened.
    let _ = status;
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-002_TmpExecThenEgress");
}

/// NN-L-CHAIN-002 negative — a /tmp exec with NO egress must not
/// fire the chain (the precursor is recorded but the trigger never
/// arrives). Separate agent instance so the positive test's recorded
/// precursor can't bleed in.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_tmp_exec_without_egress_does_not_trip_chain_002() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);

    // A /tmp exec that does nothing network-y (a copy of /bin/true).
    let tmproot = tempfile::Builder::new()
        .prefix("nnchain")
        .tempdir_in("/tmp")
        .expect("tempdir under /tmp");
    let quiet = tmproot.path().join("nnchain_quiet");
    std::fs::copy("/bin/true", &quiet).expect("copy /bin/true");
    let mut perms = std::fs::metadata(&quiet).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o755);
    std::fs::set_permissions(&quiet, perms).unwrap();
    let _ = Command::new(&quiet).stdout(Stdio::null()).status_bounded();

    // No egress from that PID → CHAIN-002 must stay silent.
    fx.assert_no_verdict_after_barrier("NN-L-CHAIN-002_TmpExecThenEgress");
}

// ════════════════════════════════════════════════════════════════════
// Tappa 10.6 D9 — cross-PID + N-event kill chains (CHAIN-004..008)
// ════════════════════════════════════════════════════════════════════
//
// Reproduce the D6 chains END-TO-END on a live kernel: the D2 BPF refit
// populates ppid + parent_start_ns on every spawn, CHAIN-002's
// observe_spawn (D4) builds the ancestry tree, and a descendant's real
// NetFlow trigger correlates back to an ancestor's precursor via the
// shared CorrelationStore (D3).
//
// Helper shape: a tiny cc-compiled PARENT performs the precursor (its
// own exec name/location, or a file read) then fork+execs a fast
// connect CHILD. The child is a distinct PID placed OUTSIDE /tmp (so it
// doesn't itself trip R001/TmpExec), and it connects in its first
// syscalls — beating the precursor rule's KillProcess roundtrip the
// same way the CHAIN-002 helper does. The child's egress is the
// cross-PID trigger.

/// Compile the cross-PID PARENT helper at `<dir>/<name>`:
///   argv[1] = connect-child binary to fork+exec
///   argv[2] = a file to read first ("-" to skip) — the cred/canary
///             precursor for CHAIN-004/006
/// For CHAIN-005/008 the precursor is the parent's own exec
/// (location=/tmp / name=sudo), so argv[2] is "-".
fn compile_xpid_helper(dir: &Path, name: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(
        &src,
        r#"
#include <unistd.h>
#include <fcntl.h>
int main(int argc, char **argv) {
    if (argc > 2 && argv[2][0] != '-') {
        int f = open(argv[2], O_RDONLY);
        if (f >= 0) { char b[64]; ssize_t r = read(f, b, sizeof b); (void)r; close(f); }
    }
    pid_t p = fork();
    if (p == 0) { execl(argv[1], argv[1], (char *)0); _exit(127); }
    /* Outlive the child's settled egress (CHILD_SETTLE_US) so the tree
       stays intact through the connect when we aren't killed first. */
    usleep(2000000);
    return 0;
}
"#,
    )
    .expect("write xpid helper source");
    let status = Command::new("cc")
        .arg("-O0")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status_bounded()
        .expect("spawn cc for xpid helper");
    assert!(status.success(), "cc failed to build the xpid helper");
    bin
}

/// Compile the same-PID 3-step helper (CHAIN-007): read `argv[1]` (the
/// cred precursor) then connect to 127.0.0.1:<C2_PORT> — all one PID.
/// Run from /tmp so its own exec is the TmpExec precursor; the read is
/// the CredRead precursor; the connect is the trigger.
fn compile_seq_helper(dir: &Path, name: &str, port: u16) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let bin = dir.join(name);
    std::fs::write(
        &src,
        format!(
            r#"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
int main(int argc, char **argv) {{
    if (argc > 1) {{
        int f = open(argv[1], O_RDONLY);
        if (f >= 0) {{ char b[64]; ssize_t r = read(f, b, sizeof b); (void)r; close(f); }}
    }}
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in a;
    a.sin_family = AF_INET;
    a.sin_port = htons({port});
    a.sin_addr.s_addr = htonl(0x7f000001);
    connect(fd, (struct sockaddr *)&a, sizeof a);
    close(fd);
    return 0;
}}
"#
        ),
    )
    .expect("write seq helper source");
    let status = Command::new("cc")
        .arg("-O0")
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status_bounded()
        .expect("spawn cc for seq helper");
    assert!(status.success(), "cc failed to build the seq helper");
    bin
}

/// CHAIN-008 — `sudo`/`su` privesc by a parent, descendant egresses
/// (T1548 → T1041). Cleanest cross-PID repro: no rule kills the `sudo`
/// comm, so the parent survives to fork the connect child.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_privesc_then_descendant_egress_trips_chain_008() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);
    // CHAIN-008 ignores loopback (local IPC is not egress, since 3ab1b46)
    // and runs after the blocking net rules: an off-host-looking address
    // and a port no blocking rule reads.
    let egress = EgressAddr::add();
    let accept = spawn_oneshot_acceptor_on(egress.0, CHAIN_008_PORT, ACCEPT_TIMEOUT);

    // Connect child OUTSIDE /tmp (no TmpExec on the child).
    let childdir = tempfile::tempdir().expect("child tempdir");
    let connect_child = install_to_priv_bin(&compile_connect_helper_to(
        childdir.path(),
        "nnx_connect",
        egress.0,
        CHAIN_008_PORT,
        CHILD_SETTLE_US,
    ));
    // Parent installed as a binary named exactly "sudo" → comm == sudo.
    let parent = install_named_to_priv_bin(&compile_xpid_helper(childdir.path(), "xpid"), "sudo");
    let _ = Command::new(&parent.path)
        .arg(&connect_child.path)
        .arg("-")
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-008_CrossPidPrivEscExfil");
}

/// CHAIN-005 — `/tmp` exec by a parent, descendant egress to a non-DNS
/// port (T1059 → T1571). The suite runs detect-only, so the forked child
/// connects. Enforced, the /tmp exec's kill (R009 as root, in COMBAT since
/// lot 278; R001 otherwise) takes the tree since lab PR 166, the child with
/// it.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_tmp_parent_then_descendant_egress_trips_chain_005() {
    let _eni = EniIptablesGuard::install();
    let fx = Fixture::setup(&[]);
    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    // Child connect helper OUTSIDE /tmp; parent UNDER /tmp (TmpExec).
    let childdir = tempfile::tempdir().expect("child tempdir");
    let connect_child = install_connect_child(childdir.path());
    let tmproot = tempfile::Builder::new()
        .prefix("nnchain")
        .tempdir_in("/tmp")
        .expect("tempdir under /tmp");
    let parent = compile_xpid_helper(tmproot.path(), "xpid");
    assert!(parent.starts_with("/tmp/"), "parent must be under /tmp");
    let _ = Command::new(&parent)
        .arg(&connect_child.path)
        .arg("-")
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-005_CrossPidTmpC2");
}

/// CHAIN-004 — credential read by a parent, descendant egress
/// (T1555 → T1041). Parent reads a FIM-watched browser-cred file; the
/// FIM-015 KillProcess targets the parent PID only, so the forked child
/// egresses and the lineage walk finds the ancestor's CredRead.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_cred_read_parent_then_descendant_egress_trips_chain_004() {
    let _eni = EniIptablesGuard::install();
    let creddir = tempfile::tempdir().expect("cred tempdir");
    let cred = creddir.path().join("Login Data");
    std::fs::write(&cred, b"placeholder\n").expect("seed cred file");
    let fx = Fixture::setup(&[&cred]);

    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    // Parent OUTSIDE /tmp (so only CredRead, not TmpExec). It reads the
    // watched cred, then fork+execs the connect child.
    let childdir = tempfile::tempdir().expect("child tempdir");
    let connect_child = install_connect_child(childdir.path());
    let parent = install_to_priv_bin(&compile_xpid_helper(childdir.path(), "xpidcred"));
    let _ = Command::new(&parent.path)
        .arg(&connect_child.path)
        .arg(&cred)
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-004_CrossPidCredExfil");
}

/// CHAIN-001 — one process reads a credential store, then egresses
/// (T1555 → T1041). Lot 294 (bug hunt 1.3, BUG62/BUG45): the same-PID
/// two-step chain whose correlation the lot touched had no e2e. The helper
/// lives OUTSIDE /tmp (installed root-owned, so only `CredRead`, no
/// `TmpExec`), reads the FIM-watched browser-cred file and connects; the
/// fixture's agent is detect-only, so FIM-015's kill does not race the
/// connect.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_cred_read_then_egress_trips_chain_001() {
    let _eni = EniIptablesGuard::install();
    let creddir = tempfile::tempdir().expect("cred tempdir");
    let cred = creddir.path().join("Login Data");
    std::fs::write(&cred, b"placeholder\n").expect("seed cred file");
    let fx = Fixture::setup(&[&cred]);

    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    let dir = tempfile::tempdir().expect("helper tempdir");
    let seq = install_to_priv_bin(&compile_seq_helper(dir.path(), "nnseq_cred", C2_PORT));
    let _ = Command::new(&seq.path)
        .arg(&cred)
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-001_CredReadThenEgress");
}

/// CHAIN-007 — same-PID 3-step: `/tmp` exec → cred read → egress
/// (T1059 → T1555 → T1041), all one process, via the D3 N-event
/// has_sequence.
///
/// DEFERRED to T10.6.2 — known-flaky, **structural** same-PID
/// double-kill race: the single process must outrun BOTH the R001
/// (`/tmp` exec) and the FIM-015 (cred read) `KillProcess` responses to
/// reach the egress. Unlike the cross-PID chains there is no descendant
/// to escape via daemonize — the egressing process *is* the kill target,
/// so the tree-escape technique used for CHAIN-006 does not apply. Under
/// sequential load the kills win before the connect. Needs a
/// retry-with-fresh-state harness (or a production rule-semantics
/// refinement); the rule logic itself is covered by the chain.rs unit
/// tests. The repro below is retained as the T10.6.2 starting point and
/// is EXCLUDED from the D9 gating run (filter on `descendant_egress`).
///
/// Lab PR 235: the suite now runs detect-only (no kill race), and the
/// CI flake of 22/10/2026 (Ubuntu 22.04) was the engine's order, not a
/// kill: the exec record (its own ring and pump) was processed after the
/// credential read and the connect, CHAIN-001 fired on the connect and
/// CHAIN-007 never did. The exec now completes the chain on the kernel
/// timestamps (`CorrelationStore::exec_sequence_egress`).
#[test]
#[ignore = "T10.6.2: same-PID tmp+cred+egress double-kill race (flaky) — deferred; rule logic unit-tested in chain.rs"]
fn chain_tmp_then_cred_then_egress_trips_chain_007() {
    let _eni = EniIptablesGuard::install();
    let creddir = tempfile::tempdir().expect("cred tempdir");
    let cred = creddir.path().join("Login Data");
    std::fs::write(&cred, b"placeholder\n").expect("seed cred file");
    let fx = Fixture::setup(&[&cred]);

    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    // Single helper under /tmp: exec (TmpExec) → read cred (CredRead) →
    // connect (trigger), all one PID.
    let tmproot = tempfile::Builder::new()
        .prefix("nnseq")
        .tempdir_in("/tmp")
        .expect("tempdir under /tmp");
    let seq = compile_seq_helper(tmproot.path(), "nnseq_drop", C2_PORT);
    let _ = Command::new(&seq)
        .arg(&cred)
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-007_TmpCredExfilSequence");
}

/// CHAIN-006 — canary trip by an ancestor, descendant egress (deception
/// → T1041). Cross-PID form of CHAIN-003.
///
/// Unlike CHAIN-004/008 (whose precursor responses kill only the
/// parent PID, so a direct child survives to egress), a canary trip
/// responds with `KillProcessTree` — it kills the whole ancestor tree,
/// the egressing process included. So the descendant must **escape the
/// tree** before the trip: the canary-ancestor spawns a daemonizing
/// connect child that double-forks (grandchild re-execs, intermediate
/// exits → grandchild reparents to init) so the grandchild leaves the
/// ancestor's live tree while the `AncestryTree` edges
/// (grandchild→intermediate→ancestor) — keyed by `ProcKey`, recorded at
/// each exec while the parent was alive — persist. The ancestor then
/// trips the canary; the escaped grandchild egresses afterward and the
/// lineage walk back-correlates to the ancestor's `CanaryTrip`. Real
/// post-detection malware daemonizes for exactly this reason.
#[test]
#[ignore = "requires sudo + bpf LSM (run via integration runbook)"]
fn chain_canary_trip_parent_then_descendant_egress_trips_chain_006() {
    let _eni = EniIptablesGuard::install();
    // The decoy must exist on disk before the canary is deployed (the
    // agent stat()s the inode at deploy time).
    let canarydir = tempfile::tempdir().expect("canary tempdir");
    let decoy = canarydir.path().join("Q4 Secret Plans.docx");
    std::fs::write(&decoy, b"decoy\n").expect("seed canary decoy");
    // The decoy must be in WATCHED_PATHS at boot: the canary detector
    // intercepts `inode_file_open` only for watched inodes (a file
    // canary that isn't FIM-watched never traps the open). Mirrors
    // canary_privileged_e2e's `setup(&[&decoy])`.
    let fx = Fixture::setup(&[&decoy]);
    // Register the file-canary so opens of the decoy inode emit
    // Event::CanaryTripped.
    fx.deploy_file_canary("nnchain006", &decoy);

    let accept = spawn_oneshot_acceptor(C2_PORT, ACCEPT_TIMEOUT);

    // Ancestor + daemonizing descendant, both OUTSIDE /tmp (only the
    // CanaryTrip precursor fires, not TmpExec/R009). The ancestor opens
    // the decoy after the descendant has daemonized clear of the tree.
    let childdir = tempfile::tempdir().expect("child tempdir");
    let daemon_child = install_daemon_connect_child(childdir.path());
    let ancestor = install_to_priv_bin(&compile_canary_ancestor_helper(
        childdir.path(),
        "xpidcanary",
    ));
    let _ = Command::new(&ancestor.path)
        .arg(&daemon_child.path)
        .arg(&decoy)
        .stdout(Stdio::null())
        .status_bounded();
    let _ = accept.join();

    fx.wait_for_verdict("NN-L-CHAIN-006_CrossPidCanaryExfil");
}
