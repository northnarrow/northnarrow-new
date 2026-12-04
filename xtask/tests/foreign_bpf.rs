//! Lot 290: foreign BPF — the parts no host test runs. The eBPF programs
//! run only in a kernel (the lab's `nn-lab.sh foreign-bpf-check` shows what
//! they refuse, record and enumerate); here the code is read: each check
//! the defence rests on is there, in the order that makes it hold, and the
//! agent wires it where it decides.

mod support;

use std::fs;

use support::{repo_root, strip_comments};

fn code(rel: &str) -> String {
    strip_comments(
        &fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}")),
    )
}

/// `needles` all in `hay`, in this order.
fn in_order(hay: &str, needles: &[&str]) -> Result<(), String> {
    let mut at = 0;
    for n in needles {
        match hay[at..].find(n) {
            Some(i) => at += i + n.len(),
            None => return Err(format!("{n:?} not found after byte {at}")),
        }
    }
    Ok(())
}

/// The body of `fn name` (to its matching brace).
fn body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = code
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("fn {name} not found"));
    let open = start + code[start..].find('{').expect("a body");
    let len = support::matching_brace(&code[open..]);
    &code[open..open + len]
}

/// Named (item 2): a load of a refused type by a caller outside the family
/// is refused outside a window, past a fresh instance, unless the signed
/// opt-out names its executable and the type — in EVERY mode (no
/// `enforce()` on the path), before the observation; the opt-out reads the
/// caller's executable by device and inode.
#[test]
fn the_bpf_hook_refuses_the_rootkit_grade_types_in_every_mode() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let h = body(&c, "try_bpf_syscall_observe");
    in_order(
        h,
        &[
            "if !observed(cmd) {\n            return 0;\n        }",
            "if caller_is_exempt() {",
            "if cmd == BPF_PROG_LOAD {\n                crate::bpf_census::mark_load();\n            }\n            return 0;\n        }",
            "| BPF_PROG_LOAD",
            "crate::fail_open::bump(fail_open_hook::BPF);",
            "if cmd == BPF_PROG_LOAD {\n            if denied_by_default(arg)\n                && !crate::inode_protect::override_active()\n                && !fresh_instance_may_load()\n            {",
            "if nn_loader_opted_out(u64::from(arg)) != LOADER_OPTED_OUT {\n                    emit_denial(FS_OP_BPF_PROG_TYPE, arg);\n                    return -EPERM;\n                }",
            "emit_denial(FS_OP_BPF_PROG_OPT_OUT, arg);",
            "crate::bpf_census::mark_load();",
            "should_report(pid, dedup)",
        ],
    )
    .unwrap();
    let start = h
        .find("if cmd == BPF_PROG_LOAD {\n            if denied_by_default(arg)")
        .expect("the load's refusal");
    let load = &h[start..start + h[start..].find("crate::bpf_census::mark_load();").unwrap()];
    assert!(
        !load.contains("enforce()"),
        "the type refusal holds in every mode"
    );
    in_order(
        body(&c, "nn_loader_opted_out"),
        &[
            "let bit = type_bit(prog_type as u32);",
            "caller_exe_key()",
            "BPF_LOADER_OPTOUT.get(&k)",
            "Some(mask) if *mask & bit != 0 => LOADER_OPTED_OUT,",
        ],
    )
    .unwrap();
    assert!(c.contains(
        "pub static BPF_LOADER_OPTOUT: HashMap<InodeKey, u32> = HashMap::pinned(64, 0);"
    ));
    // the types are common's, the hook calls its function: the nine, the
    // tracepoint and perf_event ones among them (the coordinator's decision
    // after the benign corpus)
    let k = code("common/src/bpf_prog_class.rs");
    assert!(k.contains(
        "        PROG_TYPE_KPROBE\n            | PROG_TYPE_TRACEPOINT\n            \
         | PROG_TYPE_PERF_EVENT\n            | PROG_TYPE_RAW_TRACEPOINT\n            \
         | PROG_TYPE_RAW_TRACEPOINT_WRITABLE\n            | PROG_TYPE_TRACING\n            \
         | PROG_TYPE_STRUCT_OPS\n            | PROG_TYPE_EXT\n            | PROG_TYPE_LSM\n    )"
    ));
}

/// Named (item 1): a handle on one of the agent's maps or programs by id,
/// and an `OBJ_GET` of a path under its pin directories, refused outside a
/// window in enforce mode (the link refusal unchanged, before it); the
/// `bpf_map` guard refuses a READ handle too (any path), the `bpf_prog`
/// guard a program handle (any path); a write handle stays refused in a
/// window.
#[test]
fn the_agent_s_maps_and_programs_are_off_limits_outside_a_window() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let h = body(&c, "try_bpf_syscall_observe");
    in_order(
        h,
        &[
            "let own_map_handle = cmd == BPF_MAP_GET_FD_BY_ID && is_own_kind(arg, OWN_KIND_MAP);",
            "let own_prog_handle = cmd == BPF_PROG_GET_FD_BY_ID && is_own_kind(arg, OWN_KIND_PROG);",
            "let own_link_handle = cmd == BPF_LINK_GET_FD_BY_ID && is_own_kind(arg, OWN_KIND_LINK);",
            "Ok(p) => nn_obj_get_own_link(p),",
            "if pin == PIN_UNREADABLE {\n            crate::fail_open::bump(fail_open_hook::BPF);\n        }",
            "let own_dir_pin = pin == PIN_UNDER_DIRS;",
            "if (own_link_handle || own_link_pin) && enforce() {\n            emit_denial(FS_OP_BPF_LINK,",
            "if (own_map_handle || own_prog_handle || own_dir_pin)\n            && enforce()\n            && !crate::inode_protect::override_active()\n            && !fresh_instance_may_load()\n        {",
            "emit_denial_kind(FS_OP_BPF_HANDLE, kind, if kind == 0 { 0 } else { arg });\n            return -EPERM;",
        ],
    )
    .unwrap();
    assert!(c.contains("const PIN_DIRS_PREFIX: &[u8; 23] = b\"/sys/fs/bpf/northnarrow\";"));
    in_order(
        body(&c, "obj_get_names_own_link"),
        &[
            "let n = match bpf_probe_read_user_str_bytes(user_ptr as *const u8, &mut *buf) {",
            "let mut under = n >= PIN_DIRS_PREFIX.len();",
            "if (*buf)[k] != PIN_DIRS_PREFIX[k] {\n                under = false;",
            "let other: u64 = if under { PIN_UNDER_DIRS } else { 0 };",
            "let m = match bpf_probe_read_user_str_bytes(win_ptr as *const u8, win) {",
            "Some(kind) if *kind == OWN_KIND_LINK => PIN_OWN,\n            _ => other,",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "try_bpf_map_guard"),
        &[
            "let write = fmode & FMODE_WRITE != 0;",
            "if !write && (!enforce() || crate::inode_protect::override_active()) {\n            return 0;\n        }",
            "if !is_own_kind(id, OWN_KIND_MAP) || caller_is_exempt() || fresh_instance_may_load() {",
            "if !write {",
            "emit_denial_kind(FS_OP_BPF_HANDLE, OWN_KIND_MAP, id);\n            return -EPERM;",
            "if enforce() {\n            emit_denial(FS_OP_BPF_MAP, id);\n            return -EPERM;\n        }",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "try_bpf_prog_guard"),
        &[
            "let loading = crate::bpf_census::take_load_mark();",
            "let id = match prog_id_of(prog) {",
            "if loading {\n            crate::bpf_census::mark_seen(id, prog);\n            return 0;\n        }",
            "if !is_own_kind(id, OWN_KIND_PROG) || caller_is_exempt() || fresh_instance_may_load() {",
            "if enforce() && !crate::inode_protect::override_active() {\n            emit_denial_kind(FS_OP_BPF_HANDLE, OWN_KIND_PROG, id);\n            return -EPERM;",
        ],
    )
    .unwrap();
    assert!(
        c.contains("#[lsm(hook = \"bpf_prog\")]\npub fn bpf_prog_guard(ctx: LsmContext) -> i32 {")
    );
    // the agent attaches it and registers it as its own (lot 302: pinned,
    // the bpf() guard with it — `the_bpf_guard_s_hooks_are_pinned`)
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    // whitespace aside (rustfmt breaks a long call over lines)
    let flat = |t: &str| t.replace(char::is_whitespace, "");
    in_order(
        &flat(body(&u, "attach")),
        &[
            "attach_guard_hook(ebpf,OBSERVE_PROGRAM,OBSERVE_HOOK,btf,pin_root,enforce",
            "attach_guard_hook(ebpf,PROG_GUARD_PROGRAM,PROG_GUARD_HOOK,btf,pin_root,enforce",
            "crate::bpf_crossview::Parts::setup(ebpf,btf)",
        ],
    )
    .unwrap();
}

/// Lot 302 (named, the host half of "the bpf guard denies during the gap"):
/// the BPF guard's three LSM hooks are pinned under the pin root like the
/// deny hooks and re-attached fresh (attach before purge: the previous
/// start's keeps refusing until this start's runs) — the `bpf` hook was
/// attached for the agent's life only, so through a restart or an
/// upgrade's gap a handle on one of the agent's links (the start-in-cgroup
/// tracker's, pinned beside the root and running all along) was given by
/// id (lot 301's residual). And the agent is an exempt caller of the
/// previous start's guard before its first program loads (registered in
/// `PROTECTED_PIDS` right after the object's load), whatever thread loads
/// and however long the start takes. The lab checks the gap
/// (`deny-selftest-check.sh` G).
#[test]
fn the_bpf_guard_s_hooks_are_pinned() {
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    let a = body(&u, "attach");
    // lot 2.4d (S7): beside the previous start's until the census
    assert!(
        a.contains("attach_map_guard(ebpf, btf, pin_root)"),
        "the map guard pinned"
    );
    in_order(
        body(&u, "attach_map_guard"),
        &[
            "Some(root) => attach_beside_or_fresh(ebpf, GUARD_PROGRAM, GUARD_HOOK, btf, root),",
            "None => antitamper_bpf::reattach_fresh(ebpf, GUARD_PROGRAM, GUARD_HOOK, btf, None),",
        ],
    )
    .unwrap();
    in_order(
        body(&u, "attach_beside_or_fresh"),
        &[
            "antitamper_bpf::attach_fresh_beside(",
            "None => antitamper_bpf::reattach_fresh(ebpf, program, hook, btf, Some(root)),",
        ],
    )
    .unwrap();
    in_order(a, &["let enforce = enforce_mode();"]).unwrap();
    let flat = a.replace(char::is_whitespace, "");
    for (program, hook) in [
        ("OBSERVE_PROGRAM", "OBSERVE_HOOK"),
        ("PROG_GUARD_PROGRAM", "PROG_GUARD_HOOK"),
    ] {
        assert!(
            flat.contains(&format!(
                "attach_guard_hook(ebpf,{program},{hook},btf,pin_root,enforce"
            )),
            "{program} pinned where the guard enforces"
        );
    }
    assert!(
        !a.contains("attach_transient"),
        "no guard hook for the agent's life only"
    );
    // pinned where the guard enforces; an observing guard (the lab's and the
    // tests' builds) lives with the agent and retires an earlier start's pins
    in_order(
        body(&u, "attach_guard_hook"),
        &[
            "Some(root) if enforce => attach_beside_or_fresh(ebpf, program, hook, btf, root),",
            "antitamper_bpf::attach_transient(ebpf, program, hook, btf)?;",
            "antitamper_bpf::purge_stale_pin(&link_pin);",
            "antitamper_bpf::purge_stale_pin(&prog_pin);",
        ],
    )
    .unwrap();
    let lib = code("antitamper-bpf/src/lib.rs");
    in_order(body(&lib, "attach_fresh_beside_as"), &["prog.attach()"]).unwrap();
    in_order(
        body(&lib, "retire_and_pin"),
        &[
            "purge_stale_pin(&link_path);",
            "held::pin_prog(prog.fd()?, &prog_path)",
            "held::pin_link(fd_link, &link_path)",
        ],
    )
    .unwrap();
    let m = code("crates/nn-linux/src/sensors/multiplexer.rs");
    in_order(
        &m,
        &[
            ".load(EBPF_BYTES)",
            "crate::anti_tamper::register_self_before_load(&mut ebpf)",
            "attach_exec_tracepoint(&mut ebpf, &attach_points)?;",
        ],
    )
    .unwrap();
    let t = code("crates/nn-linux/src/anti_tamper/mod.rs");
    in_order(
        body(&t, "register_self_before_load"),
        &["register_protected_pids(ebpf, &[std::process::id()])"],
    )
    .unwrap();
}

/// Named (item 4): a load the hook let through marks its thread, a handle
/// command clears it, the `bpf_prog` hook takes the mark before anything
/// else and records the program's id with its loader; the iterators write
/// whole records through the typed seq file.
#[test]
fn a_seen_load_is_marked_and_the_iterators_write_whole_records() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "try_bpf_syscall_observe"),
        &[
            "crate::bpf_census::mark_load();",
            "} else if matches!(cmd, BPF_PROG_GET_FD_BY_ID | BPF_OBJ_GET) {",
            "crate::bpf_census::clear_load_mark();",
        ],
    )
    .unwrap();
    let k = code("agent-ebpf/src/bpf_census.rs");
    in_order(
        body(&k, "take_load_mark"),
        &[
            "let marked = unsafe { PROG_LOAD_INFLIGHT.get(&tid) }.is_some();",
            "let _ = PROG_LOAD_INFLIGHT.remove(&tid);",
            "marked",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "mark_seen"),
        &[
            "tgid: (pid_tgid >> 32) as u32,",
            "let _ = SEEN_PROGS.insert(&id, &seen, 0);",
        ],
    )
    .unwrap();
    assert!(k.contains(
        "#[unsafe(link_section = \"iter/bpf_prog\")]\npub fn census_progs(ctx: *mut c_void) -> i32 {"
    ));
    assert!(k.contains(
        "#[unsafe(link_section = \"iter/bpf_link\")]\npub fn census_links(ctx: *mut c_void) -> i32 {"
    ));
    in_order(
        body(&k, "try_iter_progs"),
        &[
            "let meta = *(ctx as *const *const *mut c_void);",
            "let prog = *(ctx as *const u64).add(1);",
            "if prog == 0 || meta.is_null() {\n            return;\n        }",
            "let seq = *meta;",
            "crate::zero::zero(rec);",
            "(*rec).id = id;",
            "if let Some(o) = off_opt!(BPF_PROG_AUX_LOAD_TIME_OFFSET) {\n            (*rec).load_time = rd_u64(aux + o as u64).unwrap_or(0);",
            "core::mem::size_of::<ProgRecord>() as u32,",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "try_iter_links"),
        &[
            "let seq = *meta;",
            "core::mem::size_of::<LinkRecord>() as u32,",
        ],
    )
    .unwrap();
}

/// Named (item 4): the kernel-state round runs the cross-view each round
/// and signs its findings through the bus; the start hands it the guard's
/// parts; the own programs are both registrations'.
#[test]
fn the_cross_view_runs_in_the_kernel_state_round() {
    let k = code("crates/nn-linux/src/kernel_state.rs");
    in_order(
        body(&k, "spawn"),
        &[
            // lot 304: the cross-view first (the root's programs are told
            // by its enumeration of the round), its findings sent after
            // the round's
            "let crossed = match cross.as_mut() {",
            "Some(c) => crossview_round(c, &mut failing, agent_start),",
            "common::bpf_prog_class::KnownLink::RootCgroupSysctl,",
            "c.watch.program(id),",
            "round(&mut w, Path::new(\"/\"), &known)",
            "found.extend(crossed);",
            "tx.send(event_of(&f, monotonic_ns()))",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "crossview_round"),
        &[
            "match cross.round() {",
            // lot 304: a known system program's baseline marked first
            "mark_known_baselines(&mut found, &|id, link| {",
            // the re-check of #558 (F7): within the round's deadline
            "known_within(id, link, cross.watch.program(id), agent_start, None)",
            "found.into_iter().map(Finding::Bpf).collect()",
            "crate::boot::degradation::report(DEGRADATION, &line)",
        ],
    )
    .unwrap();
    let e = code("agent/src/boot/evidence.rs");
    in_order(
        &e,
        &[
            "let crossview = sensor.bpf_guard().crossview(",
            "nn_linux::kernel_state::spawn(sensor.event_tx_for(\"fs_protect\"), crossview);",
        ],
    )
    .unwrap();
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    assert!(
        body(&u, "register_own_objects")
            .contains("guard.0.own_progs.lock().extend(prog_ids.iter().copied());")
    );
    assert!(
        body(&u, "register_late_objects")
            .contains("guard.0.own_progs.lock().extend(prog_ids.iter().copied());")
    );
    let x = code("crates/nn-linux/src/bpf_crossview.rs");
    in_order(
        body(&x, "round"),
        &[
            "let seen = self.parts.seen()?;",
            "let en = self.parts.enumerate()?;",
            "let mut own = (self.own)();",
            "let me = std::process::id();",
            "own.extend(seen.iter().filter(|(_, l)| l.tgid == me).map(|(id, _)| *id));",
            "judge(&mut self.watch, seen, &en, &own)",
        ],
    )
    .unwrap();
}

/// Named (item 3): the configuration maps written once are frozen where
/// they are written; the per-loader opt-outs reach the kernel at the start,
/// at the registration and at `policy set`.
#[test]
fn the_configuration_maps_are_frozen_and_the_opt_out_is_applied() {
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    assert!(u.contains(
        "pub const FROZEN_AT_REGISTRATION: [&str; 3] = [MODE_MAP, OWN_EXE_MAP, PIN_NAMES_MAP];"
    ));
    in_order(
        body(&u, "register_own_objects"),
        &[
            "mode.set(0, if enforce { &1 } else { &0 }, 0)",
            "write_loader_opt_outs_object(ebpf)",
            "for (name, outcome) in freeze_config_maps(ebpf) {",
        ],
    )
    .unwrap();
    in_order(
        body(&u, "freeze_map"),
        &[
            "match fdinfo_frozen(&info) {",
            "Some(true) => return Ok(false),",
            "MAP_FREEZE,",
            "Ok(freeze_outcome(errno)? == Freeze::Now)",
        ],
    )
    .unwrap();
    in_order(
        body(
            &code("crates/nn-linux/src/sysctl_cgroup.rs"),
            "set_judge_flag",
        ),
        &["a.set(0, &v, 0)", "freeze_named(ebpf, JUDGE_MAP)"],
    )
    .unwrap();
    in_order(
        body(
            &code("crates/nn-linux/src/sensors/dns_sensor.rs"),
            "exempt_resolvers",
        ),
        &[
            "exempt.insert(uid, &1, 0)",
            "freeze_named(ebpf, \"DNS_EXEMPT_UIDS\")",
        ],
    )
    .unwrap();
    in_order(
        body(&code("crates/nn-linux/src/sensors/connect_deny.rs"), "arm"),
        &["mode.set(0, &1, 0)", "freeze_named(ebpf, MAP_MODE)"],
    )
    .unwrap();
    in_order(
        body(&u, "apply_loader_policy"),
        &[
            "let (resolved, unresolved) = if signed {",
            "*LOADER_OPT_OUTS.write() = resolved;",
            "write_loader_opt_outs_pin(&pin)",
        ],
    )
    .unwrap();
    assert!(
        code("agent/src/boot/policy.rs")
            .contains("nn_linux::anti_tamper::bpf_defense::apply_loader_policy(&policy, signed)")
    );
    assert!(
        code("agent/src/admin/handlers/config.rs")
            .contains("nn_linux::anti_tamper::bpf_defense::apply_loader_policy(")
    );
}

/// Named (lot 290, the lab's first start): `OWN_BPF_IDS` holds every map,
/// program and link of the object — at least twice its maps and programs
/// (a program has at most one link of its own here). At 256 the start of
/// this lot's object failed with `E2BIG` at the 257th registration.
#[test]
fn the_own_ids_map_holds_every_object_of_the_agent() {
    let dir = repo_root().join("agent-ebpf/src");
    let (mut maps, mut progs) = (0usize, 0usize);
    for e in fs::read_dir(&dir).unwrap().flatten() {
        let src = strip_comments(&fs::read_to_string(e.path()).unwrap());
        // lot 2.8e: and the BTF maps (`.maps`: the task storage)
        maps += src.matches("#[map]").count() + src.matches("#[btf_map]").count();
        progs += src
            .lines()
            .filter(|l| {
                let l = l.trim_start();
                [
                    "#[lsm(",
                    "#[kprobe",
                    "#[kretprobe",
                    "#[tracepoint",
                    "#[raw_tracepoint",
                    "#[btf_tracepoint",
                    "#[fentry",
                    "#[fexit",
                    "#[uprobe",
                    "#[cgroup_sysctl",
                    "#[unsafe(link_section = \"",
                ]
                .iter()
                .any(|p| l.starts_with(p))
            })
            .count();
    }
    assert!(
        maps > 100 && progs > 90,
        "{maps} maps, {progs} programs counted"
    );
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let cap: usize = c
        .split("pub const OWN_IDS_CAPACITY: u32 = ")
        .nth(1)
        .and_then(|r| r.split(';').next())
        .and_then(|v| v.trim().parse().ok())
        .expect("OWN_IDS_CAPACITY");
    assert!(
        cap >= 2 * (maps + progs),
        "OWN_BPF_IDS holds {cap}: the object has {maps} maps and {progs} programs"
    );
    assert!(c.contains("HashMap::with_max_entries(OWN_IDS_CAPACITY, 0);"));
}

/// Lot 344 (named, the alpha's false positives): a fresh agent or watchdog
/// opening the agent's pins (maps, programs, the pin directories) before it
/// is a protected pid is the family's own start — let through by the deny
/// path above, and no longer reported as a foreign handle (NN-L-BPF-002
/// High for OUR watchdog at every start). The choice comes after every
/// refusal (a link handle is never exempt by executable, and is judged
/// first), names the maps', programs' and directories' handles only, and is
/// the report's own command — the review of #554 (F2): recorded (Low in
/// userland), never silenced, so a foreign program made the watchdog's
/// binary (`PR_SET_MM_EXE_FILE`) while the role is vacant leaves a trace.
#[test]
fn a_fresh_instance_s_own_start_is_not_reported_as_a_foreign_handle() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let h = body(&c, "try_bpf_syscall_observe");
    in_order(
        h,
        &[
            "if (own_link_handle || own_link_pin) && enforce() {",
            "&& !fresh_instance_may_load()\n        {\n            let kind",
            "if matches!(cmd, BPF_LINK_DETACH | BPF_LINK_UPDATE) && enforce() {",
            "let foreign_handle =\n            own_map_handle || own_prog_handle || own_link_handle || own_link_pin || own_dir_pin;",
            "let fresh_instance =\n            (own_map_handle || own_prog_handle || own_dir_pin) && fresh_instance_may_load();",
            // lot 370 (F10-4): the start's record, or a vacated role's
            // lot 2.2: a root cgroup attach's record between the two
            "let report_cmd = if fresh_instance {\n            fresh_instance_cmd()\n        } else if root_cgroup_attach {\n            BPF_CMD_ROOT_CGROUP_ATTACH\n        } else if foreign_handle {\n            BPF_CMD_FOREIGN_GET_FD",
            "if should_report(pid, dedup) {\n            emit_syscall(report_cmd, arg);",
        ],
    )
    .unwrap();
    // the review of #554 (F2): nothing between the choice and the report
    // returns — the fresh instance's handle is recorded, not silenced
    let from = h.find("let foreign_handle =").unwrap();
    let to = h.find("emit_syscall(report_cmd, arg);").unwrap();
    assert!(
        !h[from..to].contains("return"),
        "a handle silenced before its report: {}",
        &h[from..to]
    );
    // the exemption is the deny path's: the binary by device and inode,
    // the role vacant, the main thread, the first minute — lot 370
    // (F10-4): a role vacated this boot only to a successor started for it
    in_order(
        body(&c, "fresh_instance_test"),
        &[
            "if (pid_tgid >> 32) as u32 != pid_tgid as u32 {\n        return false;\n    }",
            "let role = caller_role();",
            "Some(t) if *t == 0 => false,",
            "Some(t) if *t == ROLE_VACATED => true,",
            "_ => return false,",
            ">= FRESH_INSTANCE_NS {\n        return false;\n    }",
            "!vacated || unsafe { started_for_the_role(task, slot) }",
        ],
    )
    .unwrap();
    // lot 374: started for it is the restart of the role's unit — PID 1's
    // child (no longer the other role's), in the unit's own cgroup, with
    // clean lot 277/281 marks (not only untainted)
    let sftr = body(&c, "started_for_the_role");
    in_order(
        sftr,
        &[
            "ptgid == 1\n            && nn_in_role_unit(task as u64, u64::from(slot)) == 1\n            && crate::cgroup_join::caller_marks_clean()",
        ],
    )
    .unwrap();
    for gone in [
        "by_family",
        "caller_untainted",
        "ROLE_TGIDS",
        "override_active",
    ] {
        assert!(!sftr.contains(gone), "started_for_the_role: {gone}");
    }
    in_order(
        body(&c, "in_role_unit"),
        &[
            "off_opt!(TASK_STRUCT_CGROUPS_OFFSET)",
            "off_opt!(CSS_SET_DFL_CGRP_OFFSET)",
            "off_opt!(CGROUP_KN_OFFSET)",
            "else {\n            return false;\n        };",
            "let Some(cset) = read_ptr(task, o_cgroups) else {",
            "let Some(cgrp) = read_ptr(cset, o_dfl) else {",
            "let Some(kn) = read_ptr(cgrp, o_kn) else {",
            "role_unit_words(0)",
            "role_unit_words(1)",
            "if !kn_named(kn, o_name, &unit) {\n            return false;\n        }",
            "let Some(slice) = read_ptr(kn, o_parent) else {",
            "kn_name_words(OUR_SLICE)",
            "if !kn_named(slice, o_name, &SLICE) {\n            return false;\n        }",
            "let Some(root) = read_ptr(slice, o_parent) else {",
            "Ok(p) if p.is_null()",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "kn_named"),
        &[
            "32,",
            "n > 1 && w[0] == want[0] && w[1] == want[1] && w[2] == want[2] && w[3] == want[3]",
        ],
    )
    .unwrap();
    // the exit vacates, it does not zero
    assert!(body(&c, "role_exit").contains("unsafe { *t = ROLE_VACATED };"));
    assert!(!body(&c, "role_exit").contains("*t = 0"));
    // the review of #578 (N2): a vacated role's successor is High outside a
    // signed window, the family's own start (Low) inside one
    in_order(
        body(&c, "fresh_instance_cmd"),
        &[
            "Some(t) if *t == ROLE_VACATED);",
            "if vacated && !crate::inode_protect::override_active() {\n        BPF_CMD_VACATED_ROLE_GET_FD",
            "} else {\n        BPF_CMD_FRESH_INSTANCE_GET_FD",
        ],
    )
    .unwrap();
}

/// Lot 344 (#554's KVM suites): the `bpf` hook's watchdog role is the
/// watchdog the agent verifies (`--watchdog-exe`, else its sibling) — the
/// one value the stale-pid scan takes too. It named the agent's sibling
/// `northnarrow-watchdog` on its own, so a watchdog the agent was told of
/// elsewhere took the agent's pins at its start as a foreign process
/// (NN-L-BPF-002 High). No binary is guessed in the guard's registration.
#[test]
fn the_hook_s_watchdog_is_the_watchdog_the_agent_verifies() {
    let c = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    let prod = &c[..c.find("#[cfg(test)]").expect("the tests")];
    assert!(
        !prod.contains("\"northnarrow-watchdog\""),
        "the guard names a watchdog binary of its own"
    );
    let reg = body(prod, "register_own_objects");
    assert!(reg.contains("let exe_keys = own_exe_keys(own_exes);"));
    assert!(
        !reg.contains("current_exe"),
        "the guard reads an executable of its own"
    );
    in_order(
        body(prod, "own_exe_keys"),
        // lot 2.4d: each with its inode's generation (a reused number never
        // takes the role)
        &[
            "(own.agent, own.agent_generation, ROLE_AGENT),",
            "(own.watchdog, own.watchdog_generation, ROLE_WATCHDOG),",
        ],
    )
    .unwrap();
    let at = code("crates/nn-linux/src/anti_tamper/mod.rs");
    in_order(
        body(&at, "attach_reporting"),
        &[
            "match evict_stale_pids(ebpf, &own.keep()) {",
            "bpf_defense::register_own_objects(bpf_guard, ebpf, pin_root, own)",
        ],
    )
    .unwrap();
    in_order(
        &code("agent/src/boot/attach.rs"),
        &[
            "let own = cli.own_exes();",
            ".attach_anti_tamper(verified, &pids, &own)",
        ],
    )
    .unwrap();
    in_order(
        body(&code("agent/src/boot/cli.rs"), "own_exes"),
        // lot 2.4d: the identities read first, each with its generation
        &[
            "let agent = ExeIdentity::of_process(std::process::id());",
            "let wd_path = self.resolved_watchdog_exe();",
            "let watchdog = ExeIdentity::of_file(&wd_path);",
        ],
    )
    .unwrap();
}

/// Named (lot 345; the re-check of #550, N2 and point 1 (ii)): what an
/// allowed loader (`install.sh --allow-bpf-tools`, `--allow-bpf-loader`)
/// still cannot load — read in the code the kernel runs, in the order that
/// makes it hold:
/// - the `bpf` hook refuses an fmod_ret (`expected_attach_type` at byte 68
///   of the kernel's copy of the attr) to a load the opt-out let through,
///   an unreadable one too;
/// - 6.9 and later: `bpf_prog_load` judges the kernel's copy of a foreign
///   load's instructions (a type refused by default: an opted-out one) for
///   the forbidden helpers and kfunc, before the verifier and any id;
/// - before 6.9: `bpf_prog` judges every foreign handle (the load's and one
///   by id) once verified, against targets it calibrates from the agent's
///   own programs, and the verifier's lockdown question for
///   `bpf_probe_write_user` is refused to a foreign caller;
/// - the agent arms one stage or the other, and freezes the configuration.
#[test]
fn an_allowed_loader_cannot_load_what_kills_or_blinds_the_agent() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "try_bpf_syscall_observe"),
        &[
            "if nn_loader_opted_out(u64::from(arg)) != LOADER_OPTED_OUT {",
            "(attr as *const u8).add(PROG_LOAD_ATTACH_TYPE_OFFSET) as *const u32,",
            "Ok(eat) => opt_out_refuses_attach(eat),\n                    Err(_) => true,",
            "if refused_attach {\n                    emit_denial_kind(FS_OP_BPF_PROG_TYPE, CONTENT_FMOD_RET, arg);\n                    return -EPERM;",
            "emit_denial(FS_OP_BPF_PROG_OPT_OUT, arg);",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "content_refusal"),
        &[
            "let kfuncs_only = !denied_by_default(ty);\n        if (kfuncs_only && !every_type)\n            || caller_is_exempt()\n            || crate::inode_protect::override_active()\n            || fresh_instance_may_load()",
            "let Some(addr) = ptr_scalar(prog) else {\n            return Some((CONTENT_UNJUDGED, ty));",
            "match nn_prog_forbidden_call(addr, kfuncs_only as u64) {\n            SCAN_CLEAN => None,",
            "_ => Some((CONTENT_UNJUDGED, ty)),",
        ],
    )
    .unwrap();
    assert!(c.contains("#[lsm(hook = \"bpf_prog_load\")]\npub fn bpf_prog_load_guard("));
    in_order(
        body(&c, "try_bpf_prog_load_guard"),
        &[
            "if content_stage() != CONTENT_STAGE_LOAD {",
            "if let Some((why, ty)) = content_refusal(prog, every_type_armed()) {\n            emit_denial_kind(FS_OP_BPF_PROG_TYPE, why, ty);\n            return -EPERM;",
        ],
    )
    .unwrap();
    // before the load's seen mark and any own-object exemption: every
    // handle of a foreign caller
    in_order(
        body(&c, "try_bpf_prog_guard"),
        &[
            "if content_stage() == CONTENT_STAGE_HANDLE && !is_own_kind(id, OWN_KIND_PROG) {\n            if let Some((why, ty)) = content_refusal(prog, false) {\n                emit_denial_kind(FS_OP_BPF_PROG_TYPE, why, ty);\n                return -EPERM;",
            "if loading && calibration_armed() && (caller_is_exempt() || fresh_instance_may_load()) {\n            if let Some(addr) = ptr_scalar(prog) {\n                nn_calibrate(addr);",
            "if loading {\n            crate::bpf_census::mark_seen(id, prog);",
        ],
    )
    .unwrap();
    // the whole program read: CONTENT_MAX_INSNS = 32 spans x 32 blocks x
    // 32 chunks x 32 instructions, each instruction one key lookup
    in_order(
        body(&c, "nn_prog_forbidden_call"),
        &[
            "if len > CONTENT_MAX_INSNS as u64 {\n        return SCAN_UNJUDGED;",
            "while k < SCAN_FAN {",
            "let r = nn_scan_span(insns, from, len, kfuncs_only);",
        ],
    )
    .unwrap();
    assert!(
        body(&c, "nn_scan_span").contains("let r = nn_scan_block(insns, at, len, kfuncs_only);")
    );
    assert!(
        body(&c, "nn_scan_block").contains("let r = nn_scan_chunk(insns, at, len, kfuncs_only);")
    );
    assert_eq!(
        32 * 32 * 32 * 32,
        northnarrow_common_max_insns(),
        "the scan covers the most a load may hold"
    );
    in_order(
        body(&c, "nn_scan_chunk"),
        &[
            "Err(_) => return SCAN_UNJUDGED,",
            "match unsafe { PROG_CONTENT_KEYS.get(&call_key(insn)) } {\n            Some(slot) => {\n                if kfuncs_only == 0 || judged_for_every_type(*slot) {\n                    return *slot as u64;",
        ],
    )
    .unwrap();
    assert!(c.contains("#[lsm(hook = \"locked_down\")]\npub fn bpf_write_user_guard("));
    in_order(
        body(&c, "try_bpf_write_user_guard"),
        &[
            "if want == 0\n        || what != want\n        || caller_is_exempt()\n        || crate::inode_protect::override_active()\n        || fresh_instance_may_load()",
            "emit_denial_kind(FS_OP_BPF_PROG_TYPE, CONTENT_CALL, 0);\n    -EPERM",
        ],
    )
    .unwrap();
    // the agent's side
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    in_order(
        body(&u, "attach"),
        &[
            "let at_load = resolved.is_some_and(|r| r.prog_load_hook)",
            "PROG_LOAD_GUARD_PROGRAM,\n            PROG_LOAD_GUARD_HOOK,",
            "write_content_judge(ebpf, &judge, true)",
            "attach_guard_hook(ebpf, OBSERVE_PROGRAM, OBSERVE_HOOK, btf, pin_root, enforce)",
            "PROG_GUARD_PROGRAM,\n        PROG_GUARD_HOOK,",
            "if !at_load {",
            "match arm_content_at_handle(ebpf, btf, pin_root, enforce, lockdown) {",
        ],
    )
    .unwrap();
    in_order(
        body(&u, "arm_content_at_handle"),
        &[
            "WRITE_USER_GUARD_PROGRAM,\n            WRITE_USER_GUARD_HOOK,",
            "clear_seen(ebpf)?;\n        set_calibration(ebpf, kind)?;\n        let loaded = load_calibration(ebpf, program);\n        set_calibration(ebpf, CALIB_NONE)?;",
            "if let Err(e) = place_calibration(kind, &read_seen(ebpf)?, &mut calibrated) {",
            "freeze_named(ebpf, CALIB_MAP)?;",
            "write_content_judge(ebpf, &judge, true)?;",
        ],
    )
    .unwrap();
    assert!(body(&u, "load_calibration").contains("prog.unload()"));
}

/// Named (the review of #553, F1): on 6.13+ any root loaded a `syscall`
/// program (run by `BPF_PROG_RUN`), an XDP or a tc one — types no opt-out
/// is needed for, so the judge never read them — calling
/// `bpf_task_from_pid` and `bpf_send_signal_task`, and killed the agent
/// past its `task_kill` hook (`SI_KERNEL`). At the load stage a foreign
/// load of EVERY type is now read for the kfunc targets (and only them,
/// for those types), wherever this kernel has one; the agent counts them
/// into the configuration's every-type slot.
#[test]
fn a_load_of_every_type_is_read_for_the_signal_kfuncs() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "try_bpf_prog_load_guard"),
        &[
            "if content_stage() != CONTENT_STAGE_LOAD {",
            "content_refusal(prog, every_type_armed())",
            "return -EPERM;",
        ],
    )
    .unwrap();
    assert!(
        body(&c, "every_type_armed").contains("PROG_CONTENT_CONF.get(CONTENT_EVERY_TYPE_SLOT)")
    );
    let refusal = body(&c, "content_refusal");
    assert!(refusal.contains("let kfuncs_only = !denied_by_default(ty);"));
    assert!(refusal.contains("if (kfuncs_only && !every_type)"));
    assert!(!refusal.contains("if !denied_by_default(ty)"));
    in_order(
        body(&c, "nn_scan_chunk"),
        &[
            "PROG_CONTENT_KEYS.get(&call_key(insn))",
            "if kfuncs_only == 0 || judged_for_every_type(*slot) {",
        ],
    )
    .unwrap();
    for f in ["nn_prog_forbidden_call", "nn_scan_span", "nn_scan_block"] {
        assert!(
            body(&c, f).contains(", kfuncs_only);"),
            "{f} passes kfuncs_only on"
        );
    }
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    in_order(
        body(&u, "write_content_judge"),
        &[
            "let every = common::bpf_prog_class::CONTENT_EVERY_TYPE_SLOT;",
            "conf.set(every, &judge.every_type, 0)",
            "freeze_named(ebpf, CONTENT_CONF_MAP)?;",
        ],
    )
    .unwrap();
    assert!(
        body(&u, "at_load").contains("every_type: kfunc_btf_ids.iter().flatten().count() as u32,")
    );
    assert!(body(&u, "attach").contains("r.forbidden_kfunc_ids"));
}

/// Named (the review of #553, F4): before 6.9, a failed calibration
/// dropped the `locked_down` guard for `bpf_probe_write_user` (which reads
/// no calibration) and left the opted-out loaders every signalling helper.
/// The guard is attached first now, and while the judge is off (its stage
/// not armed) the `bpf` hook honours no opt-out: their types are refused
/// again, and the observe failure says so.
#[test]
fn a_failed_calibration_suspends_the_opt_outs_and_keeps_the_lockdown_guard() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "nn_loader_opted_out"),
        &[
            "if bit == 0 || content_stage() == CONTENT_STAGE_OFF {\n        return 0;",
            "caller_exe_key()",
        ],
    )
    .unwrap();
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    in_order(
        body(&u, "arm_content_at_handle"),
        &[
            "WRITE_USER_GUARD_PROGRAM,\n            WRITE_USER_GUARD_HOOK,",
            "conf.set(CONTENT_LOCKDOWN_SLOT, v, 0)",
            "clear_seen(ebpf)?;",
            "if let Some(why) = &judge.off {\n        freeze_named(ebpf, CONTENT_CONF_MAP)?;\n        return Err(format!(\"{why} — {OPT_OUTS_SUSPENDED}{write_user_note}\"));",
        ],
    )
    .unwrap();
    assert!(
        u.contains("refused to every loader outside a window again, until a start arms the judge")
    );
}

/// `bpf_prog_class::CONTENT_MAX_INSNS`, read from its source.
fn northnarrow_common_max_insns() -> u64 {
    let c = code("common/src/bpf_prog_class.rs");
    assert!(c.contains("pub const CONTENT_MAX_INSNS: u32 = 1 << 20;"));
    let e = code("agent-ebpf/src/bpf_defense.rs");
    assert!(e.contains("const SCAN_FAN: u64 = 32;"));
    1 << 20
}

/// Lot 349 (pre-alpha R002, named; the lab on Ubuntu 26.04, 7.0): from 6.9
/// the judge reads a load's content at `bpf_prog_load` only, and a window
/// lets a load through whatever it calls — a kprobe calling
/// `bpf_send_signal` or a syscall program calling `bpf_send_signal_task`,
/// loaded in a window, was then taken by id or through its pin by any root
/// process (and the syscall program run) with no refusal and no record. The
/// load's verdict is kept now, and the program's later handles outside a
/// window are refused to a caller outside the family and signed as the
/// load's refusal would be — in every mode (no `enforce()`), before the
/// census marks the load seen.
#[test]
fn a_window_s_forbidden_load_is_refused_at_its_later_handles() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "try_bpf_prog_load_guard"),
        &[
            "if content_stage() != CONTENT_STAGE_LOAD {",
            "let _ = PROG_CONTENT_HELD_INFLIGHT.remove(&tid);",
            "content_refusal(prog, every_type_armed())",
            "return -EPERM;",
            "if let Some(v) = window_verdict(prog, every_type_armed()) {",
            "PROG_CONTENT_HELD_INFLIGHT.insert(&tid, &v, 0);",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "window_verdict"),
        &[
            "if !crate::inode_protect::override_active() || caller_is_exempt() || fresh_instance_may_load() {",
            "return None;",
            "content_scan(prog, every_type).map(|(why, ty)| (u64::from(why) << 32) | u64::from(ty))",
        ],
    )
    .unwrap();
    let guard = body(&c, "try_bpf_prog_guard");
    in_order(
        guard,
        &[
            "let loading = crate::bpf_census::take_load_mark();",
            "if content_stage() == CONTENT_STAGE_LOAD {",
            "if loading {",
            "PROG_CONTENT_HELD_INFLIGHT.get_ptr(&tid)",
            "let _ = PROG_CONTENT_HELD_INFLIGHT.remove(&tid);",
            "if !hold(id, v) {",
            "return -EPERM;",
            "} else if let Some(v) = PROG_CONTENT_HELD.get_ptr(&id) {",
            "if !caller_is_exempt() && !crate::inode_protect::override_active() && !fresh_instance_may_load() {",
            "emit_denial_kind(FS_OP_BPF_PROG_TYPE, (v >> 32) as u8, v as u32);",
            "return -EPERM;",
            "if loading {",
            "crate::bpf_census::mark_seen(id, prog);",
        ],
    )
    .unwrap();
    let held = &guard[guard
        .find("if content_stage() == CONTENT_STAGE_LOAD {")
        .unwrap()..];
    let held = &held[..held.find("crate::bpf_census::mark_seen").unwrap()];
    assert!(
        !held.contains("enforce()"),
        "the held programs' refusal holds in every mode"
    );
    // the window's verdict reads the content alone; the refusal keeps the
    // caller's exemptions
    let scan = body(&c, "content_scan");
    for exemption in [
        "caller_is_exempt",
        "override_active",
        "fresh_instance_may_load",
    ] {
        assert!(
            !scan.contains(exemption),
            "content_scan judges no caller ({exemption})"
        );
        assert!(
            body(&c, "content_refusal").contains(exemption),
            "{exemption}"
        );
    }
    in_order(
        scan,
        &[
            "let kfuncs_only = !denied_by_default(ty);",
            "if kfuncs_only && !every_type {",
            "match nn_prog_forbidden_call(addr, kfuncs_only as u64) {",
            "_ => Some((CONTENT_UNJUDGED, ty)),",
        ],
    )
    .unwrap();
    // the review of #558 (F5): pinned — an agent's restart keeps it
    assert!(c.contains(
        "pub static PROG_CONTENT_HELD: HashMap<u32, u64> = HashMap::pinned(PROG_CONTENT_HELD_MAX, 0);"
    ));
    // the lab check
    let lab =
        fs::read_to_string(repo_root().join("deploy/lab/malsim/bpf-content-check.sh")).unwrap();
    in_order(
        &lab,
        &[
            "trusted-installer-grant --key \"$KEY\" --window-secs 40",
            "load-tracing --call send_signal --name k349_sig --pin $PINS/sig",
            "load-kfunc-signal --type syscall --pid \"$APID\" --sig 28 --name k349_kf --pin $PINS/kf",
            "for how in \"prog-fd-by-id $id\" \"obj-get $pin\"; do",
            "[[ $r1 == \"ERR EPERM\"* && $r == *\"a call of $call\"* ]]",
            "sudo rm -rf \"$PINS\" </dev/null",
        ],
    )
    .unwrap();
}

/// The review of #558 (F1, P1): the window's loader kept its own descriptor
/// (or passed it, or another root took it with `pidfd_getfd`) and, after
/// the window, ran the held program (`BPF_PROG_RUN` of a `syscall` program
/// calling `bpf_send_signal_task`, 6.13+: cmd 10 was not even `observed`)
/// or attached it (a kprobe calling `bpf_send_signal`, every kernel: a perf
/// event's `PERF_EVENT_IOC_SET_BPF`, silent, or `BPF_LINK_CREATE`, Medium
/// only), or put it in a prog array's tail-call slot — no `bpf_prog` hook
/// runs for any of them. Every run and attach of a held id is refused now
/// outside a window, through any descriptor, signed: the `bpf` hook judges
/// before its `observed` filter, the `file_ioctl` hooks before their
/// chattr fast path, both through one global function.
#[test]
fn a_held_program_is_refused_at_every_run_and_attach() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "try_bpf_syscall_observe"),
        &[
            "if !attr.is_null() && held_use_refused(cmd, attr) {",
            "return -EPERM;",
            "if !observed(cmd) {",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "held_use_refused"),
        &[
            "if cmd == BPF_MAP_UPDATE_ELEM {",
            "bpf_probe_read_kernel::<u64>(a.add(MAP_UPDATE_VALUE_OFFSET) as *const u64),",
            "crate::fail_open::bump(fail_open_hook::BPF);",
            "return nn_held_slot(u64::from(map_fd), value) == HELD_REFUSED;",
            "let Some(off) = prog_fd_offset(cmd) else {",
            "Ok(fd) => nn_held_use(u64::from(fd), u64::from(cmd)) == HELD_REFUSED,",
            "crate::fail_open::bump(fail_open_hook::BPF);",
        ],
    )
    .unwrap();
    let use_ = body(&c, "nn_held_use");
    in_order(
        use_,
        &[
            "if caller_is_exempt() || crate::inode_protect::override_active() {",
            "return HELD_PASS;",
            // lot 2.3a: one number whose every bit is defined (the
            // verifier refused an undefined payload read after the window's
            // global call)
            "prog_id_word(fd as u32)",
            "PROG_ID_NONE => return HELD_PASS,",
            "crate::fail_open::bump(fail_open_hook::BPF);",
            "PROG_CONTENT_HELD.get(&id)",
            "if fresh_instance_may_load() {",
            "emit_held(FS_OP_BPF_HELD_USE, how as u32, verdict, id);",
            "HELD_REFUSED",
        ],
    )
    .unwrap();
    assert!(
        !use_.contains("enforce()"),
        "refused in every mode, as the load would be"
    );
    in_order(
        body(&c, "nn_held_slot"),
        &[
            "Ok(Some((id, ty))) if ty == MAP_TYPE_PROG_ARRAY => id,",
            "Ok(_) => return HELD_PASS,",
            "bpf_probe_read_user::<u32>(value as *const u32)",
            "nn_held_use(u64::from(fd), u64::from(BPF_MAP_UPDATE_ELEM))",
        ],
    )
    .unwrap();
    // the program, not the descriptor: its id through the caller's table
    in_order(
        body(&c, "prog_id_word"),
        &[
            "match private_of_fd(fd) {",
            "Err(()) => PROG_ID_UNREAD,",
            "Ok(None) => PROG_ID_NONE,",
            "prog_id_of(prog as *const c_void)",
            "Some(id) => u64::from(id),",
            "None => PROG_ID_UNREAD,",
        ],
    )
    .unwrap();
    // the perf event's attach, which no bpf command carries
    let ip = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&ip, "try_file_ioctl"),
        &[
            "let cmd: c_uint = ctx.arg(1);",
            "if cmd == PERF_EVENT_IOC_SET_BPF {",
            "let fd: u64 = ctx.arg(2);",
            "let held = crate::bpf_defense::nn_held_use(fd, u64::from(BPF_HELD_SET_BPF));",
            "if core::ptr::read_volatile(&held) == crate::bpf_defense::HELD_REFUSED {",
            "return -EPERM;",
            "if cmd != FS_IOC_SETFLAGS",
        ],
    )
    .unwrap();
    assert!(ip.contains(
        "const PERF_EVENT_IOC_SET_BPF: c_uint = northnarrow_common::bpf_cmd::PERF_EVENT_IOC_SET_BPF;"
    ));
}

/// The re-check of #558 (N1, P2): a prog array's update was let through
/// when the hook could not read its value through the user path — a page
/// not resident (the user path is nofault; the kernel's copy after the hook
/// faults it in) or `bpf_sys_bpf`'s kernel pointer from a `syscall`
/// program — so a held program went into a tail call's slot, and a clean
/// program's run jumped into it with no `bpf_held_use`. Now the kernel path
/// is read next, and a value neither path reads is refused and signed
/// (fail closed): after the value's reads, the only pass is a fresh
/// instance of the agent's own.
#[test]
fn a_prog_array_value_the_hook_cannot_read_is_refused_and_signed() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let slot = body(&c, "nn_held_slot");
    in_order(
        slot,
        &[
            "if caller_is_exempt() || crate::inode_protect::override_active() {",
            "Ok(Some((id, ty))) if ty == MAP_TYPE_PROG_ARRAY => id,",
            "let user = unsafe { bpf_probe_read_user::<u32>(value as *const u32) }.ok();",
            "None => unsafe { bpf_probe_read_kernel::<u32>(value as *const u32) }.ok(),",
            "match slot_value(user, kernel) {",
            "SlotValue::Fd(fd) => nn_held_use(u64::from(fd), u64::from(BPF_MAP_UPDATE_ELEM)),",
            "SlotValue::Unreadable => {",
            "if fresh_instance_may_load() {",
            "return HELD_PASS;",
            "emit_held(FS_OP_BPF_HELD_USE, BPF_HELD_SLOT_UNREAD, 0, map_id);",
            "HELD_REFUSED",
        ],
    )
    .unwrap();
    let after = &slot[slot.find("let user =").expect("the value's reads")..];
    assert_eq!(
        after.matches("HELD_PASS").count(),
        1,
        "after the value's reads, only a fresh instance passes: {after}"
    );
    assert!(
        !after.contains("fail_open::bump"),
        "an unreadable value is no fail-open: {after}"
    );
    // the decision is common's, unit-tested there
    let cmd = code("common/src/bpf_cmd.rs");
    in_order(
        body(&cmd, "slot_value"),
        &[
            "(Some(fd), _) | (None, Some(fd)) => SlotValue::Fd(fd),",
            "(None, None) => SlotValue::Unreadable,",
        ],
    )
    .unwrap();
}

/// The review of #558 (F1): the window's forbidden load itself was silent
/// (`content_refusal` returns None in a window) — on every kernel it is
/// signed now when it is held, High, so it is never silent even through a
/// use no hook sees (a link attached inside the window, a netlink XDP
/// attach). Before 6.9 the `bpf_prog` hook holds it at the load's handle;
/// from 6.9 the load's verdict, kept by thread, is held there.
#[test]
fn a_window_s_forbidden_load_is_signed_at_its_load() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "hold"),
        &[
            "if PROG_CONTENT_HELD.insert(&id, &verdict, 0).is_err() {",
            "emit_held(FS_OP_BPF_HELD_USE, BPF_HELD_FULL, verdict, id);",
            "return false;",
            // lot 356 (pre-alpha F3-8): through no budget, or refused
            "crate::inode_protect::emit_sole_trace(",
            "FS_OP_BPF_HELD_LOAD,",
            "if !signed {",
            "return false;",
            "true",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "try_bpf_prog_guard"),
        &[
            "if content_stage() == CONTENT_STAGE_HANDLE && !is_own_kind(id, OWN_KIND_PROG) {",
            "content_refusal(prog, false)",
            "return -EPERM;",
            "if loading {",
            "if let Some(v) = window_verdict(prog, false) {",
            "if !hold(id, v) {",
            "return -EPERM;",
            "if content_stage() == CONTENT_STAGE_LOAD {",
            "if !hold(id, v) {",
            "return -EPERM;",
        ],
    )
    .unwrap();
    in_order(
        body(&c, "emit_held"),
        &[
            "crate::inode_protect::emit_attempt(",
            "dev: bpf_held_dev(how, verdict),",
            "ino: id as u64,",
        ],
    )
    .unwrap();
}

/// The review of #558 (F5): the held set (1024 ids) was never emptied and,
/// full, kept nothing (a fail-open): a window holder's 1024 tiny forbidden
/// loads left every later window's forbidden load unheld. Full, the load
/// is refused now (fail closed, signed); each kernel-state round releases
/// the ids no longer loaded, read before its enumeration.
#[test]
fn a_full_held_set_refuses_the_window_s_load_and_the_round_empties_it() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let g = body(&c, "try_bpf_prog_guard");
    assert!(
        !g.contains("PROG_CONTENT_HELD.insert"),
        "every insert goes through hold(), which fails closed"
    );
    assert!(
        !body(&c, "hold").contains("fail_open"),
        "full is no fail-open"
    );
    let x = code("crates/nn-linux/src/bpf_crossview.rs");
    in_order(
        body(&x, "round"),
        &[
            "let held = self.parts.held();",
            "let en = self.parts.enumerate()?;",
            "let gone = stale_held(&ids, &en.progs);",
            "self.parts.release_held(&gone);",
            // the re-check of #558 (item 2): what outlives its window
            "judge(&mut self.watch, seen, &en, &own);",
            "found.extend(outlived(",
            "(self.window_open)(),",
        ],
    )
    .unwrap();
    // the re-check of #558 (item 2): signed once no window is open, once
    in_order(
        body(&x, "outlived"),
        &[
            "if window_open {",
            "return Vec::new();",
            "if w.outlived.insert(*id) {",
            "Finding::HeldOutlived(o.clone(), *verdict)",
        ],
    )
    .unwrap();
    let ev = code("agent/src/boot/evidence.rs");
    assert!(
        ev.contains("Box::new(move || window.is_window_open()),"),
        "the cross-view is told the window's state"
    );
    assert!(x.contains("pub const HELD_MAP: &str = \"PROG_CONTENT_HELD\";"));
    assert!(c.contains("pub static PROG_CONTENT_HELD: HashMap<u32, u64> ="));
}

/// The review of #582 (F2 c): the witness chain is the watchdog role's to
/// change alone — in the deny hooks' shared verdict, the family's exemption
/// holds for an inode of `ROLE_WRITE_INODES` only when the caller's binary
/// is that role's; nothing lets an exempt caller through before that test.
#[test]
fn an_inode_of_one_role_is_changed_by_that_role_alone() {
    let c = code("agent-ebpf/src/inode_protect.rs");
    assert!(
        c.contains("pub static ROLE_WRITE_INODES: HashMap<InodeKey, u8> = HashMap::pinned(8, 0);")
    );
    let v = body(&c, "protected_verdict");
    in_order(
        v,
        &[
            "let flags = match PROTECTED_INODES.get(&key) {",
            // lot 2.3a: the key files are lifted by no window
            "if override_active() && !window_kept(&key) {\n            return None;\n        }",
            "if crate::task_kill::is_exempt_pid(caller_tgid) {",
            "match ROLE_WRITE_INODES.get(&key) {",
            "Some(role) if *role != crate::bpf_defense::caller_role() => {}",
            "_ => return None,",
        ],
    )
    .unwrap();
    let exempt = v
        .find("if crate::task_kill::is_exempt_pid(caller_tgid) {")
        .unwrap();
    let role = v.find("match ROLE_WRITE_INODES.get(&key) {").unwrap();
    assert!(
        !v[exempt..role].contains("return None"),
        "an exempt caller let through before the role's test"
    );
}

/// The review of #582 (F4, F6): the kernel's liveness watch marks each
/// role's vacancy, whether the exit was inside a signed window, and (the
/// re-check, N4) when, right where it vacates the slot. The re-check of
/// #582 (N1): `BPF_F_RDONLY` is a descriptor's flag, not the map's — the
/// agent's load freezes both maps instead (`BPF_MAP_FREEZE`, map-wide),
/// before it reads them, and a reader takes a map not frozen as not known.
#[test]
fn the_kernel_marks_each_vacancy_in_maps_the_agent_s_load_freezes() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    assert!(c.contains("pub static ROLE_MARKS: Array<u32> = Array::pinned(2, 0);"));
    assert!(c.contains("pub static ROLE_EXITS: Array<u64> = Array::pinned(2, 0);"));
    assert!(
        !c.contains("BPF_F_RDONLY"),
        "a descriptor's flag is no map's"
    );
    in_order(
        body(&c, "role_exit"),
        &[
            "if unsafe { *t } == tgid {",
            "unsafe { *t = ROLE_VACATED };",
            "if let Some(m) = ROLE_MARKS.get_ptr_mut(slot) {",
            "unsafe { *m = role_exit_mark(crate::inode_protect::override_active()) };",
            "if let Some(e) = ROLE_EXITS.get_ptr_mut(slot) {",
            "unsafe { *e = bpf_ktime_get_boot_ns() };",
        ],
    )
    .unwrap();
    // frozen at the load, before the start reads them
    let m = code("crates/nn-linux/src/sensors/multiplexer.rs");
    in_order(
        &m,
        &[
            ".load(EBPF_BYTES)",
            "crate::anti_tamper::bpf_defense::freeze_role_marks(&ebpf)",
            "crate::anti_tamper::bpf_defense::roles_at_start(&ebpf",
        ],
    )
    .unwrap();
    // both maps frozen, and read as not known when they could not be
    let f = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    let freeze = body(&f, "freeze_role_marks");
    for needle in [
        "antitamper_bpf::ROLE_MARKS_MAP_NAME",
        "antitamper_bpf::ROLE_EXITS_MAP_NAME",
        "freeze_named(ebpf, name)",
    ] {
        assert!(freeze.contains(needle), "{needle}");
    }
    assert_eq!(
        body(&f, "roles_at_start")
            .matches(".filter(|_| frozen)")
            .count(),
        2
    );
    // and read only through a frozen descriptor
    let l = code("antitamper-bpf/src/lib.rs");
    in_order(
        body(&l, "frozen_pin"),
        &[
            "MapData::from_pin(",
            "require_frozen(&info, name)?;",
            "Ok(map_data)",
        ],
    )
    .unwrap();
    for reader in ["role_marks", "role_exit_ns"] {
        assert!(
            body(&l, reader).contains("frozen_pin(bpffs_root, "),
            "{reader}"
        );
    }
}

/// Fix round 4 of #582 (its KVM suites): a privileged test reads the
/// agent's maps while the guard enforces only through a read-only
/// descriptor — `bpftool`'s `map dump` opens the pin read-write, which the
/// guard refuses even inside a window (an empty stderr: the error is on its
/// JSON stdout) — and a witness import is matched by its whole kind
/// (`witness_row` is a prefix of `witness_row_uncertified`).
#[test]
fn enforce_mode_tests_read_maps_read_only_and_match_whole_kinds() {
    let common = code("agent/tests/common/mod.rs");
    let reader = body(&common, "pinned_words");
    in_order(
        reader,
        &[
            "a[3] = BPF_F_RDONLY;",
            "sys_bpf(BPF_OBJ_GET, &mut a)",
            "sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut a)",
        ],
    )
    .unwrap();
    let e2e = code("agent/tests/privileged_e2e.rs");
    let words = body(&e2e, "pinned_words");
    assert!(words.contains("common::raw_bpf::pinned_words("), "{words}");
    for b in [reader, words] {
        assert!(!b.contains("bpftool"), "a read through bpftool: {b}");
    }
    let wd = code("watchdog/tests/privileged_e2e.rs");
    assert!(
        !wd.contains(".contains(\"witness_row\")"),
        "a witness kind matched by its prefix"
    );
    let t = body(
        &wd,
        "the_watchdog_signs_the_agent_s_vacancy_and_its_successor",
    );
    assert!(t.contains("format!(\"\\\"kind\\\":\\\"{k}\\\"\")"), "{t}");
}

/// Lot 2.2 (named): the cgroup BPF guard — every cgroup attach type of
/// both attach commands is judged, outside a window and past a fresh
/// instance, in every mode (no `enforce()`), PID 1 not exempt; one on our
/// slice or below it is refused and signed before anything is recorded; a
/// root attach of the packet or device class is recorded High; the target
/// is read from the caller's own descriptor, and our slice is the root's
/// child of that name.
#[test]
fn a_cgroup_program_on_our_cgroups_is_refused() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let h = body(&c, "try_bpf_syscall_observe");
    in_order(
        h,
        &[
            "if caller_is_exempt() {",
            "if judges_cgroup_attach(cmd, arg)\n            && !crate::inode_protect::override_active()\n            && !fresh_instance_may_load()\n        {",
            "match nn_cgroup_attach_verdict(u64::from(arg), fd) {\n                CGV_REFUSED => return -EPERM,\n                CGV_ROOT_SIGNED => root_cgroup_attach = true,",
            "} else if root_cgroup_attach {\n            BPF_CMD_ROOT_CGROUP_ATTACH",
            "emit_syscall(report_cmd, arg);",
        ],
    )
    .unwrap();
    let guard =
        &h[h.find("if judges_cgroup_attach(").unwrap()..h.find("let foreign_handle =").unwrap()];
    assert!(
        !guard.contains("enforce()"),
        "the guard holds in every mode"
    );
    assert!(!guard.contains("== 1"), "PID 1 gets no exemption");
    in_order(
        body(&c, "nn_cgroup_attach_verdict"),
        &[
            "nn_fd_cgroup_place(fd)",
            "if at == CG_OURS {\n        emit_denial_kind(FS_OP_BPF_CGROUP_ATTACH, class, attach_type as u32);\n        return CGV_REFUSED;\n    }",
            "if at == CG_ROOT && root_attach_signed(class) {\n        CGV_ROOT_SIGNED",
        ],
    )
    .unwrap();
    let place = body(&c, "fd_cgroup_place");
    in_order(
        place,
        &[
            "Some(SpecialFs::Cgroup2)",
            "if ino == ROOT_CGROUP_INO {\n            return Ok(CG_ROOT);",
            "read_ptr(inode as *const u8, o_priv)",
            "while depth < CG_WALK_DEPTH {",
            "kn_named(kn, o_name, &SLICE)",
            "Ok(p) if p.is_null()",
            "return Ok(CG_OURS);",
        ],
    )
    .unwrap();
    let cmd = code("common/src/bpf_cmd.rs");
    assert!(cmd.contains(
        "pub const fn judges_cgroup_attach(cmd: u32, attach_type: u32) -> bool {\n    attach_target_offset(cmd).is_some() && cgroup_attach_class(attach_type) != 0\n}"
    ));
}

/// Lot 2.2 (named): the kernel-read option's two guards refuse only a
/// class in force, never the family, a window or a fresh instance; the
/// physical-memory class honours no opt-out; the agent arms them from a
/// signed policy only, the configuration frozen before the programs.
#[test]
fn the_kernel_read_option_refuses_what_it_names() {
    let c = code("agent-ebpf/src/bpf_defense.rs");
    let k = body(&c, "try_kernel_read_guard");
    in_order(
        k,
        &[
            "if mask == 0 {\n        return 0;\n    }",
            "if kread_conf(KREAD_SLOT_REASONS + i) == what {",
            "if class & mask == 0\n        || caller_is_exempt()\n        || crate::inode_protect::override_active()\n        || fresh_instance_may_load()",
            "if class != KERNEL_READ_PHYSICAL_MEMORY && nn_loader_opted_out(PROG_TYPE_KPROBE) == LOADER_OPTED_OUT {",
            "emit_denial_kind(FS_OP_KERNEL_READ, class as u8, what);\n    -EPERM",
        ],
    )
    .unwrap();
    let p = body(&c, "try_perf_event_guard");
    in_order(
        p,
        &[
            "if kread_conf(KREAD_SLOT_MASK) & KERNEL_READ_PERF == 0 {",
            "let what = perf_refusal(ty, sample, security_type, kread_conf(KREAD_SLOT_UPROBE_PMU));",
            "|| caller_is_exempt()",
            "emit_denial_kind(FS_OP_PERF_EVENT, what, ty);\n        -EPERM",
        ],
    )
    .unwrap();
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    assert!(u.contains(
        "if signed {\n            policy.kernel_read_refusals()\n        } else {\n            0\n        },"
    ));
    in_order(
        body(&u, "arm_kernel_read"),
        &[
            "antitamper_bpf::attach_set_lsm(ebpf, KERNEL_READ_PROGRAM, KERNEL_READ_HOOK, btf)",
            "match attach_guard_hook(\n        ebpf,\n        PERF_GUARD_PROGRAM,\n        PERF_GUARD_HOOK,\n        btf,\n        pin_root,\n        enforce,\n    ) {",
            "write_kernel_read_conf(&mut a)?;",
        ],
    )
    .unwrap();
    // the policy applied after the load (the start's, a `policy set`)
    // reaches the kernel through the pin
    in_order(
        body(&u, "apply_loader_policy"),
        &[
            "KERNEL_READ_POLICY.store(",
            "let pin = root.join(common::wire::KERNEL_READ_CONF_MAP_NAME);",
            "write_kernel_read_conf_pin(&pin)",
        ],
    )
    .unwrap();
}

/// Lot 2.2 (named; the review of #644, decision D10): a role is held only
/// with a marked main image and trusted code — the mapping hooks judge a
/// role holder or a process running our binaries once the marks are armed,
/// each mapping when it is made (an `mprotect` of a mapping already
/// executable is not judged again): the main image must carry the role
/// mark, any other mapped file must be marked or pass the trust test
/// (`exec_marks::role_mapping_verdict`), anonymous memory never does. The
/// loss is recorded in the map only the hooks write, and read where an
/// exemption is decided and where a vacant role is taken; the agent
/// freezes that map and writes the marks before it attaches the hooks, and
/// clears the arm flag when the write fails.
#[test]
fn an_unmarked_executable_mapping_takes_the_role_away() {
    let r = code("agent-ebpf/src/role_maps.rs");
    in_order(
        body(&r, "nn_role_map"),
        &[
            "if !armed() {\n            return 0;\n        }",
            "if role_lost(tgid) {\n            return 0;\n        }",
            "let holds = crate::task_kill::is_exempt_pid(tgid);",
            "if !holds && !crate::bpf_defense::task_runs_own_binary(task) {",
            "if flags & VM_EXEC != 0 {\n                return 0;\n            }",
            "file = bpf_probe_read_kernel::<u64>((vma as *const u8).add(o_file) as *const u64).unwrap_or(0);",
            "let main_marks = match crate::bpf_defense::task_exe_key(task) {\n            Some(k) => EXEC_MARKS.get(&k).copied(),",
            "file_marks = EXEC_MARKS.get(&k).copied();",
            "if unmarked_for_role(file_marks) {\n                        facts = code_facts(file as *const u8, inode as *const u8);",
            "if role_mapping_verdict(main_marks, file_marks, facts) == CODE_TRUSTED {\n            return 0;\n        }",
            "let _ = ROLE_UNMARKED.insert(&tgid, &start, 0);",
            "crate::inode_protect::emit_attempt(FS_OP_ROLE_UNMARKED, key);",
        ],
    )
    .unwrap();
    // every field of the trust test read, the mount's idmapping included
    in_order(
        body(&r, "code_facts"),
        &[
            "off!(INODE_I_MODE_OFFSET)",
            "off!(INODE_I_UID_OFFSET)",
            "off_opt!(INODE_I_NLINK_OFFSET)",
            "off!(SUPER_BLOCK_S_MAGIC_OFFSET)",
            "crate::execq::fs_type_is_virtiofs(sb)",
            "off_opt!(SUPER_BLOCK_S_USER_NS_OFFSET)",
            "idmapped: mount_idmapped(file),",
        ],
    )
    .unwrap();
    // the idmapping by its layout: maps of its own (6.7 on), an owner
    // (6.3 to 6.6), or the mount's user namespace (5.12 to 6.2)
    in_order(
        body(&r, "mount_idmapped"),
        &[
            "let o_userns = off_opt!(VFSMOUNT_MNT_USERNS_OFFSET);",
            "let o_map = off_opt!(VFSMOUNT_MNT_IDMAP_OFFSET);",
            "if let Some(o) = o_userns {",
            "return userns_level(ns) != 0;",
            "if let Some(o) = off_opt!(MNT_IDMAP_UID_NR_EXTENTS_OFFSET) {\n            return bpf_probe_read_kernel::<u32>(map.add(o) as *const u32).unwrap_or(0) != 0;\n        }",
            "match off_opt!(MNT_IDMAP_OWNER_OFFSET) {",
            "!= 0\n            }\n            None => {\n                crate::fail_open::bump(",
        ],
    )
    .unwrap();
    assert!(r.contains("if (raw_arg(ctx, 1) | raw_arg(ctx, 2)) & PROT_EXEC != 0 {\n            let _ = nn_role_map(file, 0);"));
    assert!(body(&r, "role_file_mprotect").contains(
        "if (raw_arg(&ctx, 1) | raw_arg(&ctx, 2)) & PROT_EXEC != 0 {\n            let vma = raw_arg(&ctx, 0);\n            if vma != 0 {\n                let _ = nn_role_map(0, vma);"
    ));
    let k = code("agent-ebpf/src/task_kill.rs");
    assert!(k.contains(
        "northnarrow_common::wire::pid_role::is_exempt(pid_role(tgid)) && crate::role_maps::nn_role_lost(u64::from(tgid)) == 0"
    ));
    let c = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&c, "fresh_instance_test"),
        &[
            "if crate::role_maps::nn_role_lost(pid_tgid >> 32) != 0 {\n        return false;\n    }",
            "if vacated && role == ROLE_AGENT && nn_agent_slot_armed() != 1 {\n        return false;\n    }",
            "!vacated || unsafe { started_for_the_role(task, slot) }",
        ],
    )
    .unwrap();
    assert!(
        body(&c, "started_for_the_role")
            .contains("&& crate::role_maps::nn_role_lost(bpf_get_current_pid_tgid() >> 32) == 0")
    );
    assert!(body(&c, "role_exit").contains("crate::role_maps::forget(tgid);"));
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    in_order(
        body(&u, "arm_role_marks"),
        &[
            "freeze_named(ebpf, ROLE_UNMARKED_MAP_NAME)?;",
            "write_role_marks(&mut map, &want)",
            "set_marks_armed(&mut a, written.is_ok())?;",
            "let n = written?;",
            "attach_guard_hook(ebpf, program, hook, btf, pin_root, enforce)",
        ],
    )
    .unwrap();
    // F5: a refresh that fails disarms the marks
    in_order(
        body(&u, "refresh_role_marks"),
        &[
            "match write_role_marks(&mut map, &want) {",
            "set_marks_armed(&mut a, false)",
        ],
    )
    .unwrap();
    // D10: the marks are the main images; no library is looked for
    let images = body(&u, "role_images");
    for needle in ["/maps", "nsswitch", "ld.so.preload"] {
        assert!(!images.contains(needle), "role_images reads {needle}");
    }
}

/// Lot M9 (the AlmaLinux 9 nightly of 28/11): a start marks its own two
/// binaries in the pinned `EXEC_MARKS` BEFORE its early `PROTECTED_PIDS`
/// entry. From that entry on it holds a role, and a predecessor's mapping
/// hook still attached judges its executable mappings against its main
/// image's mark: a binary the predecessor had not marked (an upgrade's, a
/// test copy) lost the role at its first one (el9: glibc's NSS module at
/// the worker account's lookup) and every BPF load of the start was
/// refused. The pre-mark adds the arm's own images and removes nothing.
#[test]
fn a_start_marks_its_binaries_before_it_claims_its_role() {
    let u = code("crates/nn-linux/src/anti_tamper/mod.rs");
    in_order(
        body(&u, "preregister_self"),
        &[
            "bpf_defense::premark_own_images(bpffs_root, own)",
            "register_protected_pid(Some(bpffs_root), std::process::id())?;",
        ],
    )
    .unwrap();
    assert_eq!(
        u.matches("register_protected_pid(Some(bpffs_root), std::process::id())")
            .count(),
        1,
        "the start's early PROTECTED_PIDS entry is preregister_self's alone"
    );
    let d = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    let pre = body(&d, "premark_own_images");
    assert!(pre.contains("add_role_marks(&mut map, &role_images(own, None))"));
    // the two writers go through the one planner (generic functions: their
    // text up to the next item)
    let between = |from: &str, to: &str| {
        let a = d.find(from).unwrap_or_else(|| panic!("{from} not found"));
        let b = a + d[a..]
            .find(to)
            .unwrap_or_else(|| panic!("{to} after {from}"));
        d[a..b].to_string()
    };
    let add = between("fn add_role_marks<", "pub fn premark_own_images(");
    assert!(add.contains("role_mark_writes(want,"), "{add}");
    assert!(
        !pre.contains("remove") && !add.contains("remove"),
        "the pre-mark removes no mark"
    );
    let write = between("fn write_role_marks<", "pub fn role_mark_writes(");
    assert!(write.contains("add_role_marks(map, want)"), "{write}");
    let s = code("agent/src/boot/state.rs");
    assert!(s.contains("preregister_self(\n        std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT),\n        &cli.own_exes(),\n    )"));
}

/// Lot 2.2 (the review of #644, F3 and F4): the role watch runs at the
/// agent's start and each round of the link self-check, and at once after
/// a cgroup attach the kernel let through (the `bpf` ring's row wakes it);
/// each finding is signed when it appears and its end when it goes; the
/// census only asks the kernel (`BPF_PROG_QUERY`), it never detaches.
#[test]
fn the_cgroup_census_runs_after_each_attach_and_never_detaches() {
    let m = code("crates/nn-linux/src/sensors/multiplexer.rs");
    assert!(m.contains("                    cgroup_attach_wakes_census,\n"));
    assert!(body(&m, "cgroup_attach_wakes_census").contains(
        "if crate::anti_tamper::role_watch::is_cgroup_attach_row(raw.cmd, raw.arg) {\n        crate::anti_tamper::role_watch::census_soon();"
    ));
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    in_order(
        body(&u, "spawn_link_self_check"),
        &[
            "if !first {\n                    super::role_watch::wait_round(",
            "ids.extend(crate::sysctl_cgroup::own_prog_id());",
            "super::role_watch::preload_findings(watchdog),\n                        super::role_watch::census(&own_ids),",
            "let (fresh, gone) = signed.fresh(&now, kept);",
            "crate::self_integrity::report_event(audit_log.as_ref(), f);",
            "crate::self_integrity::report_cleared(audit_log.as_ref(), f);",
        ],
    )
    .unwrap();
    let w = code("crates/nn-linux/src/anti_tamper/role_watch.rs");
    let census = body(&w, "census");
    assert!(census.contains("crate::sysctl_cgroup::query_cgroup(fd, t)"));
    for forbidden in [
        "BPF_PROG_DETACH",
        "bpf_cmd::BPF_PROG_DETACH",
        "query_flags: 1",
    ] {
        assert!(
            !w.contains(forbidden),
            "the census detaches nothing: {forbidden}"
        );
    }
    assert!(
        body(&w, "census_with")
            .contains("for (attach, t, _) in common::bpf_cmd::CGROUP_ATTACH_TYPES {")
    );
    let s = code("crates/nn-linux/src/sysctl_cgroup.rs");
    assert!(
        body(&s, "query_cgroup").contains("query_flags: 0,"),
        "the cgroup's own programs, not what it inherits"
    );
}

/// Lot 2.2 (named): a shared mapping of a write-protected file opened for
/// writing is refused to everyone outside the family, with no window test.
#[test]
fn a_shared_writable_mapping_of_a_protected_file_is_refused_in_a_window_too() {
    let r = code("agent-ebpf/src/role_maps.rs");
    let f = body(&r, "nn_shared_map_refused");
    in_order(
        f,
        &[
            "if fmode & FMODE_WRITE == 0 {\n            return 0;\n        }",
            "Some(f) => *f & FS_PROTECT_WRITE != 0,",
            "if crate::task_kill::is_exempt_pid(tgid) {\n            return 0;\n        }",
            "crate::inode_protect::emit_attempt(FS_OP_SHARED_MAP, key);\n        1",
        ],
    )
    .unwrap();
    assert!(
        !f.contains("override_active"),
        "a window lifts nothing here"
    );
    assert!(body(&r, "try_role_mmap_file").contains(
        "if file != 0 && matches!(flags & MAP_TYPE, MAP_SHARED | MAP_SHARED_VALIDATE) && nn_shared_map_refused(file) == 1 {\n            return -EPERM;\n        }"
    ));
}

/// Lot 2.3a: every pin a start makes under the pin root exists before the
/// census of the agent's own objects (`register_own_objects`) — the tree
/// window's programs too. Attached after it, a restart (an upgrade, a
/// respawn, the privileged suites' second fixture) found the previous
/// start's `prog_tree_*` and `link_tree_*` pins with their programs not
/// loaded yet: twenty `foreign_pin` findings held at every restart (the
/// status's sixteen lines filled, the findings after them only counted),
/// and the tree's link names missing from `OWN_PIN_NAMES`, frozen there.
#[test]
fn the_tree_window_s_pins_exist_before_the_census_of_own_objects() {
    let at = code("crates/nn-linux/src/anti_tamper/mod.rs");
    in_order(
        body(&at, "attach_reporting"),
        &[
            "bpf_defense::attach(bpf_guard, ebpf, &btf, pin_root)",
            "bpf_defense::zero_window_maps(ebpf)",
            "window_tree::attach(ebpf, &btf, pin_root)",
            "bpf_defense::register_own_objects(bpf_guard, ebpf, pin_root, own)",
            "filesystem::register_bpffs_pins(ebpf, root)",
        ],
    )
    .unwrap();
}

/// Named ratchet (lot 2.4d, S7 of the independent review): at a restart
/// the previous start's BPF guard — pinned, enforcing with the own ids and
/// the mode it knows — retires only once this start's census registered
/// its objects and armed its mode: its hooks attach beside it
/// (`GUARD_BESIDE` open at the head of `attach`, before the map guard),
/// and `retire_previous_guard` runs after `register_own_objects`, once, in
/// the start. Retired at the attach (as before), the fresh guard knew no
/// object and observed until the census: a foreign handle was given.
#[test]
fn a_restart_s_previous_guard_retires_only_after_this_start_s_census_armed() {
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    in_order(
        body(&u, "attach"),
        &[
            "*GUARD_BESIDE.lock() = Some(Vec::new());",
            "match attach_map_guard(ebpf, btf, pin_root) {",
        ],
    )
    .unwrap();
    in_order(
        body(&u, "retire_previous_guard"),
        &["GUARD_BESIDE.lock().take()", "beside.retire_and_pin(ebpf)"],
    )
    .unwrap();
    let at = code("crates/nn-linux/src/anti_tamper/mod.rs");
    in_order(
        body(&at, "attach_reporting"),
        &[
            "bpf_defense::attach(bpf_guard, ebpf, &btf, pin_root)",
            "bpf_defense::register_own_objects(bpf_guard, ebpf, pin_root, own)",
            "bpf_defense::retire_previous_guard(ebpf)",
        ],
    )
    .unwrap();
    let calls = at.matches("retire_previous_guard(ebpf)").count()
        + code("agent/src/boot/attach.rs")
            .matches("retire_previous_guard(")
            .count();
    assert_eq!(calls, 1, "retired once, by the start");
    // the census vouches for the previous start's guard pair (never a
    // signed foreign pin, never moved aside)
    assert!(body(&u, "register_own_objects").contains("beside: beside_tags,"));
}

/// Named ratchet (lot 2.4d): a clean restart signs no `foreign_pin` of the
/// agent's own pinned guard hooks. The census (`register_own_objects`)
/// judges every entry of the pin root; a previous start's `prog_<hook>` /
/// `link_<hook>` pair is vouched for only when this start attached its own
/// program of that hook beside it before the census (`GUARD_BESIDE`, by its
/// tag). The role marks' two hooks were attached after the census: their
/// previous start's four pins, with no program of this start to vouch for
/// them, were four `foreign_pin` findings and an INTEGRITY DRIFT at every
/// restart. So: every function that attaches a pinned guard hook
/// (`attach_guard_hook`) is `attach` or one it calls, or `arm_role_marks`,
/// which the start calls once, after `attach` and before the census.
#[test]
fn a_clean_restart_signs_no_foreign_pin_of_the_agent_s_own_guard_hooks() {
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    let attach = body(&u, "attach");
    let mut callers: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for line in u.lines() {
        let decl = line
            .strip_prefix("pub(crate) fn ")
            .or_else(|| line.strip_prefix("pub fn "))
            .or_else(|| line.strip_prefix("fn "));
        if let Some(rest) = decl {
            current = rest.split(['(', '<']).next().map(str::to_string);
        }
        if line.contains("attach_guard_hook(") && !line.contains("fn attach_guard_hook(") {
            let f = current.clone().expect("a call inside a function");
            if !callers.contains(&f) {
                callers.push(f);
            }
        }
    }
    assert!(callers.iter().any(|f| f == "arm_role_marks"), "{callers:?}");
    for f in &callers {
        assert!(
            f == "attach" || f == "arm_role_marks" || attach.contains(&format!("{f}(")),
            "`{f}` attaches a pinned guard hook outside `attach` and `arm_role_marks`: \
             after the census, a restart signs its previous pins as foreign"
        );
    }
    let at = code("crates/nn-linux/src/anti_tamper/mod.rs");
    in_order(
        body(&at, "attach_reporting"),
        &[
            "bpf_defense::attach(bpf_guard, ebpf, &btf, pin_root)",
            "bpf_defense::arm_role_marks(ebpf, &btf, pin_root, own)",
            "bpf_defense::register_own_objects(bpf_guard, ebpf, pin_root, own)",
            "bpf_defense::retire_previous_guard(ebpf)",
        ],
    )
    .unwrap();
    assert_eq!(
        at.matches("arm_role_marks(").count(),
        1,
        "armed once, by the start"
    );
    // the role hooks attach through the beside path while the census is
    // pending, and are retired with the guard's
    in_order(
        body(&u, "attach_guard_hook"),
        &["Some(root) if enforce => attach_beside_or_fresh(ebpf, program, hook, btf, root),"],
    )
    .unwrap();
}
