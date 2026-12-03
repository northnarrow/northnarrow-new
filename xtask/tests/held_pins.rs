//! Fix round 3 of #567 (the coordinator's decision): the agent holds a
//! descriptor of every link and program it pins — a ratchet.
//!
//! A link or a program pinned outside `antitamper-bpf/src/held.rs` (aya's
//! `FdLink::pin`, a program's `.pin(`, a raw `BPF_OBJ_PIN`) is kept by its
//! pin alone: the bpffs losing its last mount, or the pin removed or
//! hidden, detaches it while the agent runs. Every such pin goes through
//! `held::pin_link`, `held::pin_prog` or `held::pin_fd`; a map keeps its
//! own `.pin(` (the programs that use it hold it). Every pin the agent
//! removes goes through `purge_stale_pin`, which drops the descriptor held
//! for it before the unlink — the agent's own purge still detaches what it
//! retires. Each rule is shown failing on a planted violation.

mod support;

use support::{matching_brace, product_code, production, repo_root, strip_comments};

/// The one file that pins links and programs.
const HELD: &str = "antitamper-bpf/src/held.rs";

/// The trees that make pins: the eBPF crates name `BPF_OBJ_PIN` to judge
/// it, `common` defines it.
fn makes_pins(rel: &str) -> bool {
    !(rel.starts_with("agent-ebpf/")
        || rel.starts_with("ebpf-guard/")
        || rel.starts_with("common/"))
}

/// The `.pin(` calls of `code` that pin a link or a program: the argument
/// names one (`&link_path`, `&prog_pin`), or the receiver does (`prog`,
/// `fd_link`) — a map's pin (`&map_pin_path`, `dir.join(name)`, `&path`
/// after `map_mut(…)`) is not one.
fn link_or_prog_pins(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find(".pin(") {
        let call = from + at;
        let open = call + ".pin".len();
        let arg = &code[open..open + paren_len(&code[open..])];
        let recv: String = code[..call]
            .trim_end()
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let named = |s: &str| s.contains("link") || s.contains("prog");
        if named(arg) || named(&recv) {
            out.push(format!("{recv}.pin{arg}"));
        }
        from = open;
    }
    out
}

/// The length of the parenthesised group `s` starts with.
fn paren_len(s: &str) -> usize {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    s.len()
}

/// Named test: no link or program pinned outside `held.rs`, no raw
/// `BPF_OBJ_PIN` there either.
#[test]
fn every_link_and_program_pin_goes_through_held() {
    let root = repo_root();
    let mut bad = Vec::new();
    let mut held_seen = false;
    for (rel, code) in product_code(&root) {
        if rel == HELD {
            held_seen = true;
            continue;
        }
        if !makes_pins(&rel) {
            continue;
        }
        for p in link_or_prog_pins(&code) {
            bad.push(format!("{rel}: {p}"));
        }
        if code.contains("BPF_OBJ_PIN") {
            bad.push(format!("{rel}: a raw BPF_OBJ_PIN"));
        }
    }
    assert!(held_seen, "{HELD} is gone");
    assert!(
        bad.is_empty(),
        "a link or program pinned by its pin alone (pin it through \
         antitamper_bpf::held::pin_link / pin_prog / pin_fd):\n{}",
        bad.join("\n")
    );
}

/// The rule, failing on planted violations and quiet on a map's pins.
#[test]
fn the_pin_rule_catches_planted_violations() {
    for planted in [
        "let pinned: PinnedLink = fd_link.pin(&link_path)?;",
        "fd_link\n        .pin(&link_path)\n        .map_err(|e| e.to_string())?;",
        "prog.pin(&prog_path).with_context(|| \"x\")?;",
        "p.pin(&prog_pin)?;",
        "link.pin(&p)?;",
    ] {
        assert_eq!(link_or_prog_pins(planted).len(), 1, "not caught: {planted}");
    }
    for map in [
        "ebpf.map_mut(PROTECTED_PIDS_MAP_NAME)\n            .ok_or_else(|| anyhow!(\"map missing\"))?\n            .pin(&map_pin_path)?;",
        "map_data(ebpf, name)?\n                    .pin(dir.join(name))\n                    .map_err(|e| format!(\"pinning {name}: {e}\"))?;",
        "Some(Map::HashMap(d)) => d\n                        .pin(&path)",
    ] {
        assert!(
            link_or_prog_pins(map).is_empty(),
            "a map's pin flagged: {map}"
        );
    }
}

/// Named test: the agent's purge drops the descriptor held for a pin
/// before it unlinks it, and `held` pins and holds in that order.
#[test]
fn the_purge_releases_before_the_unlink() {
    let lib = strip_comments(
        &std::fs::read_to_string(repo_root().join("antitamper-bpf/src/lib.rs")).unwrap(),
    );
    let at = lib
        .find("pub fn purge_stale_pin(path: &Path) {")
        .expect("purge_stale_pin");
    let open = at + lib[at..].find('{').unwrap();
    let body = &lib[open..open + matching_brace(&lib[open..])];
    let release = body.find("held::release(path);").expect("the release");
    let unlink = body.find("std::fs::remove_file(path)").expect("the unlink");
    assert!(release < unlink, "the descriptor is dropped first");
    let held = strip_comments(&std::fs::read_to_string(repo_root().join(HELD)).unwrap());
    let pin_link = &held[held.find("pub fn pin_link(").unwrap()..];
    let (p, k) = (
        pin_link.find("link.pin(path)").expect("aya's pin"),
        pin_link
            .find("keep(path, Kind::Link, id, Holder::Own(fd));")
            .expect("ours held"),
    );
    assert!(p < k);
    assert!(pin_link.contains("keep(path, Kind::Link, id, Holder::Aya(pinned));"));
    let pin_fd = &held[held.find("pub fn pin_fd(").unwrap()..];
    assert!(pin_fd.find("obj_pin(fd, path)").unwrap() < pin_fd.find("Holder::Own(own)").unwrap());
}

/// Lot 2.8f (the lab of the review of #684): the lab's deny self-test
/// check detaches a hook on purpose (`debug-deny-detach`, debug-trigger
/// builds) by removing its link's pin. Since the agent holds a descriptor
/// of every link it pins, the pin removed alone left the hook attached
/// (the integrity round pinned it again) and the check's detached hook was
/// never missed: the detach goes through `purge_stale_pin`, which drops
/// the descriptor first, and removes no pin of its own.
#[test]
fn the_lab_s_detach_on_purpose_releases_the_held_link() {
    let code = strip_comments(
        &std::fs::read_to_string(repo_root().join("crates/nn-linux/src/telemetry_probe.rs"))
            .unwrap(),
    );
    let at = code.find("fn debug_detach(").expect("debug_detach");
    let open = at + code[at..].find('{').unwrap();
    let body = &code[open..open + matching_brace(&code[open..])];
    assert!(
        body.contains("antitamper_bpf::purge_stale_pin(&link);"),
        "the held descriptor released with the pin"
    );
    assert!(!body.contains("remove_file("), "a pin removed alone");
}

/// The pins `held.rs` makes outside a `pin_registered(` call — every
/// `obj_pin(` and `.pin(` call but `obj_pin`'s own definition and the
/// maps' `pin_map_fd` (the load's maps are registered by the census).
fn unregistered_pins(code: &str) -> Vec<String> {
    let spans: Vec<(usize, usize)> = code
        .match_indices("pin_registered(")
        .map(|(at, _)| {
            let open = at + "pin_registered".len();
            (open, open + paren_len(&code[open..]))
        })
        .collect();
    let mut out = Vec::new();
    for needle in ["obj_pin(", ".pin("] {
        for (at, _) in code.match_indices(needle) {
            let f = enclosing_fn(code, at);
            if code[..at].ends_with("fn ") || f == "pin_map_fd" {
                continue;
            }
            if spans.iter().any(|(a, b)| *a < at && at < *b) {
                continue;
            }
            let end = code[at..].find(';').map_or(code.len(), |e| at + e);
            out.push(format!("{f}: {}", &code[at..end]));
        }
    }
    out
}

/// Named test (lot 2.4b, part 9 — lab-vm's privileged
/// `every_object_pinned_under_the_pin_directories_is_registered_as_the_agent_s`):
/// every link and program pin `held.rs` makes registers its objects as the
/// agent's own first (`pin_registered`), and `pin_registered` registers
/// before it pins; the BPF guard's census sets the registrar, after it
/// registered the previous start's pins of the set pinned by name.
#[test]
fn every_pin_registers_its_objects_before_it_names_them() {
    let held = production(&strip_comments(
        &std::fs::read_to_string(repo_root().join(HELD)).unwrap(),
    ));
    let product = held.as_str();
    let bad = unregistered_pins(product);
    assert!(
        bad.is_empty(),
        "a pin made before its objects are registered as the agent's (pin through \
         pin_registered):\n{}",
        bad.join("\n")
    );
    for f in ["pub fn pin_link(", "pub fn pin_fd(", "pub fn repin("] {
        let at = product.find(f).unwrap_or_else(|| panic!("{f} gone"));
        let open = at + product[at..].find('{').unwrap();
        let body = &product[open..open + matching_brace(&product[open..])];
        assert!(
            body.contains("pin_registered(&REGISTRAR,")
                || body.contains("pin_registered(\n        &REGISTRAR,"),
            "{f}"
        );
    }
    let at = product
        .find("fn pin_registered<T>(")
        .expect("pin_registered");
    let open = at + product[at..].find('{').unwrap();
    let body = &product[open..open + matching_brace(&product[open..])];
    let (register, pin) = (
        body.find("register(*kind, *id)").expect("the registration"),
        body.rfind("pin()").expect("the pin"),
    );
    assert!(register < pin, "pin_registered pins before it registers");
    let census = strip_comments(
        &std::fs::read_to_string(
            repo_root().join("crates/nn-linux/src/anti_tamper/bpf_defense.rs"),
        )
        .unwrap(),
    );
    let at = census
        .find("pub(crate) fn register_own_objects(")
        .expect("the census");
    let open = at + census[at..].find('{').unwrap();
    let body = &census[open..open + matching_brace(&census[open..])];
    let previous = body
        .find("previous_own_ids(&pins.previous_objs)")
        .expect("the previous start's pins registered");
    let from_now = body
        .find("register_pins_from_now(guard, ebpf)")
        .expect("the registrar set");
    let line = body
        .find("own objects registered")
        .expect("the census line");
    assert!(previous < from_now && from_now < line, "the census's order");
}

/// The rule, failing on planted violations.
#[test]
fn the_registration_rule_catches_planted_violations() {
    for planted in [
        "pub fn pin_x(fd: BorrowedFd<'_>, path: &Path) -> Result<()> {\n    obj_pin(fd, path)?;\n    Ok(())\n}",
        "pub fn pin_y(link: FdLink, path: &Path) -> Result<()> {\n    let p = link.pin(path)?;\n    Ok(())\n}",
        "fn pin_z() {\n    pin_registered(&REGISTRAR, &[], path, || Ok(()))?;\n    obj_pin(fd, path)?;\n}",
    ] {
        assert_eq!(unregistered_pins(planted).len(), 1, "not caught: {planted}");
    }
    for fine in [
        "fn obj_pin(fd: BorrowedFd<'_>, path: &Path) -> io::Result<()> {\n    sys_obj(1, path, 0)\n}",
        "pub fn pin_map_fd(fd: BorrowedFd<'_>, path: &Path) -> Result<()> {\n    obj_pin(fd, path)\n}",
        "fn pin_w() {\n    pin_registered(&REGISTRAR, &[(Kind::Link, id)], path, || {\n        link.pin(path).context(\"x\")\n    })?;\n}",
    ] {
        assert!(unregistered_pins(fine).is_empty(), "flagged: {fine}");
    }
}

/// The places `from_selftest` is named in `code` (lexed: comments and
/// string literals are no names; a macro's body is): how many in all, and
/// how many inside the body of `fn <inside>`.
fn names_of_the_proof_maker(code: &str, inside: &str) -> (usize, usize) {
    use proc_macro2::{TokenStream, TokenTree};
    fn walk(ts: TokenStream, inside: &str, in_body: bool, all: &mut usize, within: &mut usize) {
        let mut after_fn = false;
        let mut armed = false;
        for tt in ts {
            match tt {
                TokenTree::Ident(i) => {
                    let name = i.to_string();
                    if name == "from_selftest" {
                        *all += 1;
                        if in_body {
                            *within += 1;
                        }
                    }
                    if after_fn && name == inside {
                        armed = true;
                    }
                    after_fn = name == "fn";
                }
                TokenTree::Group(g) => {
                    let body = armed && g.delimiter() == proc_macro2::Delimiter::Brace;
                    walk(g.stream(), inside, in_body || body, all, within);
                    if body {
                        armed = false;
                    }
                    after_fn = false;
                }
                TokenTree::Punct(p) => {
                    // a declaration with no body
                    if p.as_char() == ';' {
                        armed = false;
                    }
                    after_fn = false;
                }
                TokenTree::Literal(_) => after_fn = false,
            }
        }
    }
    let ts: TokenStream = code
        .parse()
        .unwrap_or_else(|e| panic!("a product file does not lex: {e:?}"));
    let (mut all, mut within) = (0, 0);
    walk(ts, inside, false, &mut all, &mut within);
    (all, within)
}

/// Lot 2.4b (the hardened handover's requirement 5): the proof that frees
/// the predecessor's set is made by the deny self-test only — the fix
/// round of #662 (P3): the maker `from_selftest` is NAMED nowhere in the
/// product code but in its definition and once in `handover_proof`'s body
/// (an alias of `Verified`, `<Verified>::from_selftest`, a function
/// pointer, a macro's body or another function of deny_selftest.rs all
/// name it: the textual `Verified::from_selftest(` rule missed them),
/// `Verified` has no other constructor (no `Default`, no `Clone`, no
/// public field: no other crate can build one), and `release_predecessor`
/// uses the proof it takes (no `let _ = verified`).
#[test]
fn only_the_deny_self_test_makes_the_handover_s_proof() {
    const MAKER: &str = "agent/src/boot/deny_selftest.rs";
    let root = repo_root();
    let callers = |files: &[(String, String)]| -> Vec<String> {
        files
            .iter()
            .filter(|(rel, _)| rel != HELD && rel != MAKER)
            .filter(|(_, code)| {
                let c: String = code.chars().filter(|c| !c.is_whitespace()).collect();
                c.contains("Verified::from_selftest(") || c.contains("Verified{programs")
            })
            .map(|(rel, _)| rel.clone())
            .collect()
    };
    let files: Vec<(String, String)> = product_code(&root)
        .into_iter()
        .map(|(rel, code)| (rel, strip_comments(&code)))
        .collect();
    let bad = callers(&files);
    assert!(
        bad.is_empty(),
        "the handover's proof made outside the deny self-test: {bad:?}"
    );
    // structural: the maker's name, lexed, in every product file
    for (rel, code) in product_code(&root) {
        if rel == HELD {
            continue;
        }
        // the release build's code; a file the textual cuts leave unlexable
        // (a literal cut in two) is read whole from disk — stricter, its
        // tests too (the lexer drops comments and keeps literals whole)
        let code = if code.parse::<proc_macro2::TokenStream>().is_ok() {
            code
        } else {
            std::fs::read_to_string(root.join(&rel)).unwrap()
        };
        let (all, within) = names_of_the_proof_maker(&code, "handover_proof");
        if rel == MAKER {
            assert_eq!(
                (all, within),
                (1, 1),
                "{MAKER}: the proof's maker named outside handover_proof (or not once)"
            );
        } else {
            assert_eq!(all, 0, "{rel} names the handover proof's maker");
        }
    }
    for planted in [
        "use antitamper_bpf::held::Verified as V; fn f() { V::from_selftest(1, &[], true, true); }",
        "fn f() { <antitamper_bpf::held::Verified>::from_selftest(1, &[], true, true); }",
        "fn f() { let m = antitamper_bpf::held::Verified::from_selftest; }",
        "fn f() { let v = vec![Verified::from_selftest(1, &[], true, true)]; }",
    ] {
        assert_eq!(
            names_of_the_proof_maker(planted, "handover_proof").0,
            1,
            "{planted}"
        );
    }
    let other_fn = "pub fn handover_proof() { Verified::from_selftest(1, &[], true, true) }\n\
                    fn another() { Verified::from_selftest(1, &[], true, true) }";
    assert_eq!(names_of_the_proof_maker(other_fn, "handover_proof"), (2, 1));
    assert_eq!(
        names_of_the_proof_maker(
            "fn f() { let s = \"from_selftest\"; } // from_selftest",
            "f"
        ),
        (0, 0)
    );
    // the rule fails on a planted maker
    let planted = vec![(
        "agent/src/boot/attach.rs".to_string(),
        "let v = held::Verified::from_selftest(\n 1, &[], true, true);".to_string(),
    )];
    assert_eq!(callers(&planted), ["agent/src/boot/attach.rs"]);

    let held = strip_comments(&std::fs::read_to_string(root.join(HELD)).unwrap());
    let at = held.find("pub struct Verified {").expect("Verified");
    let decl = &held[held[..at].rfind("#[derive(").expect("its derive")..at];
    assert!(
        !decl.contains("Default") && !decl.contains("Clone"),
        "Verified may be made or copied otherwise: {decl}"
    );
    let body = &held[at..at + matching_brace(&held[at..])];
    let fields = &body[body.find('{').unwrap()..];
    assert!(
        !fields.contains("pub "),
        "a public field of Verified: {body}"
    );
    let ctor_at = held.find("impl Verified {").expect("impl Verified");
    let ctors = &held[ctor_at..ctor_at + matching_brace(&held[ctor_at..])];
    assert_eq!(
        ctors
            .matches("-> std::result::Result<Verified, String>")
            .count(),
        1,
        "one constructor only"
    );
    let rel_at = held
        .find("pub fn release_predecessor(")
        .expect("release_predecessor");
    let release = &held[rel_at..rel_at + matching_brace(&held[rel_at..])];
    assert!(!release.contains("let _ = verified"), "the proof unused");
    assert!(release.contains("verified.programs()"), "the proof unused");
}

/// Named test (lot 2.4b, lab round 1: the old agent's stop with successors
/// was refused on 5.15 and 6.8 — "the ring BPF_SYSCALL_EVENTS:
/// `bpf_map_get_fd_by_id` failed"): the handover's rings are pinned from
/// the descriptors the load kept (`held::pin_map_fd`), never from a handle
/// taken again by id.
#[test]
fn the_handover_rings_are_pinned_from_the_load_s_descriptors() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let h =
        std::fs::read_to_string(root.join("crates/nn-linux/src/anti_tamper/handover.rs")).unwrap();
    let code: String = h
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code.contains("from_id("), "a handle by id in handover.rs");
    let pin = &code[code.find("pub fn pin_rings(").expect("pin_rings")..];
    let pin = &pin[..pin.find("\n}\n").unwrap()];
    assert!(
        pin.contains("antitamper_bpf::held::pin_map_fd(fd.as_fd(), &path)"),
        "{pin}"
    );
    let d = std::fs::read_to_string(root.join("crates/nn-linux/src/anti_tamper/bpf_defense.rs"))
        .unwrap();
    assert!(d.contains("super::handover::remember_ring(\n                        name,\n                        std::os::fd::AsFd::as_fd(map_data(map).fd()),"));
}

/// Named test (lot 2.4b, lab round 3: the old agent's stop with successors
/// was refused, "writing /var/lib/northnarrow/handover.manifest: Operation
/// not permitted" — the manifest was written after the stand-down, when
/// the agent's roles are vacated and its own hooks refuse it a new entry):
/// the signed manifest is written before the controlled stop, and goes
/// again when the stop is refused.
#[test]
fn the_handover_manifest_is_written_before_the_stand_down() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let w = std::fs::read_to_string(root.join("agent/src/admin/handlers/window.rs")).unwrap();
    let at = |s: &str| w.find(s).unwrap_or_else(|| panic!("no `{s}` in window.rs"));
    let manifest = at("nn_linux::anti_tamper::handover::write_for_stop(");
    let stand_down = at("ov.controlled_stop(member, req.generation, restart)");
    assert!(manifest < stand_down, "the manifest after the stand-down");
    let refusal = &w[stand_down..];
    let refusal = &refusal[..refusal.find("return refused(ov, what, why);").unwrap()];
    assert!(
        refusal.contains("remove_manifest(state_dir);"),
        "a refused stop leaves its manifest"
    );
}

/// Named test (lot 2.4b, lab round 4, H1: every first upgrade of an agent's
/// process was refused at its stop, "writing /var/lib/northnarrow/
/// handover.manifest: Operation not permitted" — the state directory is
/// `chattr +i` from each start on, and only a rolled-back upgrade's restore
/// had lifted it): the manifest is written and removed only inside the
/// state directory's dance — `write_manifest` and `remove_manifest` hold
/// `with_mutable_dir`, the stop's write and every removal go through them
/// with the start's dance, and no plain file call names the manifest.
#[test]
fn the_handover_manifest_changes_only_inside_the_state_dir_s_dance() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let code = |rel: &str| {
        std::fs::read_to_string(root.join(rel))
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let body = |c: &str, f: &str| {
        let b = &c[c.find(f).unwrap_or_else(|| panic!("no `{f}`"))..];
        b[..b.find("\n}\n").unwrap()].to_string()
    };
    let ho = code("crates/nn-linux/src/anti_tamper/handover.rs");
    let ho = &ho[..ho.find("#[cfg(test)]").unwrap()];
    for f in ["pub fn write_manifest(", "pub fn remove_manifest("] {
        assert!(
            body(ho, f).contains("dir.with_mutable_dir(&mut ||"),
            "{f} outside the dance"
        );
    }
    // the manifest's write, and the state's (`/run/northnarrow`, no `+i`)
    assert_eq!(
        ho.matches("atomic_file::replace(").count(),
        2,
        "a second write of the manifest"
    );
    assert!(body(ho, "pub fn write_manifest(").contains("atomic_file::replace("));
    // the fix round of #662 (F4): the state signed before it is written
    assert!(body(ho, "pub fn write_state(").contains("write_state_signed("));
    let signed = body(ho, "pub fn write_state_signed(");
    assert!(
        signed.find("signed_with(").unwrap() < signed.find("atomic_file::replace(").unwrap(),
        "the state written unsigned"
    );
    assert!(body(ho, "pub fn write_for_stop(").contains("write_manifest(path, &text, dir)?;"));
    // the callers: the stop's handler with the start's dance (the admin
    // handles'), the start's finished-manifest removal and the release
    let mods = code("agent/src/admin/handlers/mod.rs");
    assert!(
        mods.contains(".state_dir\n                    .as_deref()"),
        "the stop's dance"
    );
    let boot = code("agent/src/boot/mod.rs");
    assert!(
        boot.contains("state_dir: state_protection"),
        "the admin handles' dance"
    );
    let attach = code("agent/src/boot/attach.rs");
    assert!(body(&attach, "fn run_handover_release(").contains("ho::remove_manifest("));
    assert!(
        body(&attach, "pub(crate) fn remove_finished_manifest(").contains("ho::remove_manifest(")
    );
    // no plain file call names the manifest anywhere in the agent's code
    for rel in [
        "agent/src/admin/handlers/window.rs",
        "agent/src/boot/attach.rs",
        "agent/src/boot/mod.rs",
        "crates/nn-linux/src/anti_tamper/handover.rs",
    ] {
        let c = code(rel);
        for l in c.lines() {
            let plain = [
                "remove_file(",
                "fs::write(",
                "File::create(",
                "atomic_file::replace(",
            ]
            .iter()
            .any(|f| l.contains(f));
            assert!(
                !(plain && (l.contains("MANIFEST_PATH") || l.contains("manifest_path"))),
                "{rel}: a plain file call on the manifest: {l}"
            );
        }
    }
}

/// Lot 2.4b (the coordinator's decision, the unpinned links): the places an
/// LSM program may be attached other than through the set's helpers —
/// `(file, function)`, each one's reason said. Everything else attaches through `reattach_fresh*` (the deny
/// hooks, pinned by hook), `attach_set_lsm` (the observers and guards,
/// pinned by program) or `held` directly (the tree window's): a restart, an
/// upgrade or a crash detached about twenty links that lived with the
/// process (6.7 s on 5.15, 10.2 s on 6.8, measured).
const UNPINNED_LSM_ATTACH: [(&str, &str); 7] = [
    // the helpers: `attach_transient` itself, and the no-pin-root fallback
    ("antitamper-bpf/src/lib.rs", "*"),
    // an observing BPF guard (debug-trigger builds, NN_BPF_DEFENSE_OBSERVE=1)
    // lives with the agent: its type refusals would outlive a stopped lab
    // or test agent; an enforcing one is pinned (reattach_fresh)
    (
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "attach_guard_hook",
    ),
    // no pin root: the history's program for the process's life
    ("crates/nn-linux/src/module_writes.rs", "attach"),
    // no pin root: the tracker for the process's life (pin_fresh pins)
    ("crates/nn-linux/src/cgroup_join.rs", "load_attach"),
    // the tracker's programs with a pin root: attached, then pinned through
    // `held` in the tracker's directory
    ("crates/nn-linux/src/cgroup_join.rs", "pin_fresh"),
    // the sensor-feasibility probe (a diagnostic run, not the agent's set)
    ("crates/nn-linux/src/sensor_feasibility.rs", "load_lsm"),
    // the tree window's programs: attached, then pinned through `held`
    (
        "crates/nn-linux/src/anti_tamper/window_tree.rs",
        "attach_one",
    ),
];

/// The name of the function `at` is in (the last `fn <name>` before it).
fn enclosing_fn(code: &str, at: usize) -> String {
    let before = &code[..at];
    let Some(f) = before.rfind("fn ") else {
        return String::new();
    };
    before[f + 3..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// The functions of `code` that attach an LSM program without a pin of the
/// set: a call of `attach_transient(`, or a function that names the `Lsm`
/// program type and calls `.attach(`.
fn unpinned_lsm_attaches(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("attach_transient(") {
        let at = from + at;
        let f = enclosing_fn(code, at);
        if f != "attach_transient" {
            out.push(f);
        }
        from = at + 1;
    }
    for ty in ["&mut Lsm", "&mut aya::programs::Lsm", "Lsm>::try_from"] {
        let mut from = 0;
        while let Some(at) = code[from..].find(ty) {
            let at = from + at;
            let fstart = code[..at].rfind("fn ").unwrap_or(0);
            let open = fstart + code[fstart..].find('{').unwrap_or(0);
            let body = &code[open..open + matching_brace(&code[open..]).max(1)];
            if body.contains(".attach(") {
                out.push(enclosing_fn(code, at));
            }
            from = at + 1;
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Named ratchet (lot 2.4b): every LSM link the agent makes is pinned under
/// its pin root — no LSM attach outside [`UNPINNED_LSM_ATTACH`]; the lab
/// round's `pinmap` case checks the same on a running agent (every link of
/// ours held by a pin) and its `R0` that a controlled restart keeps every
/// hook at every sample.
#[test]
fn every_lsm_link_of_the_agent_is_pinned() {
    let root = repo_root();
    let mut bad = Vec::new();
    for (rel, code) in product_code(&root) {
        if !makes_pins(&rel) {
            continue;
        }
        for f in unpinned_lsm_attaches(&code) {
            if !UNPINNED_LSM_ATTACH
                .iter()
                .any(|(file, func)| *file == rel && (*func == "*" || *func == f))
            {
                bad.push(format!("{rel}: fn {f}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "an LSM program attached for the process's life only (attach it with \
         antitamper_bpf::attach_set_lsm and list it in SET_PINNED_BY_NAME, or \
         reattach_fresh for a deny hook):\n{}",
        bad.join("\n")
    );
    // the start pins its set before the load, and retires a previous start's
    // set pins it does not run once the FIM observers (the last) attached
    let attach = std::fs::read_to_string(root.join("agent/src/boot/attach.rs")).unwrap();
    let set = attach
        .find("antitamper_bpf::pin_set_in(root);")
        .expect("pin_set_in");
    assert!(set < attach.find("SensorMultiplexer::start_with_net(").unwrap());
    let boot = std::fs::read_to_string(root.join("agent/src/boot/mod.rs")).unwrap();
    let fim = boot.find("let fim_admin_state = fim::start(").unwrap();
    let sweep = boot
        .find("attach::retire_unattached_set();")
        .expect("the sweep");
    assert!(fim < sweep);
    let lib = std::fs::read_to_string(root.join("antitamper-bpf/src/lib.rs")).unwrap();
    let a = lib.find("pub fn attach_set_lsm(").unwrap();
    let open = a + lib[a..].find('{').unwrap();
    let body = &lib[open..open + matching_brace(&lib[open..])];
    for step in [
        "if !SET_PINNED_BY_NAME.contains(&program_name) {",
        "reattach_fresh_as(ebpf, program_name, hook_name, btf, root, program_name)",
    ] {
        assert!(body.contains(step), "attach_set_lsm: {step}");
    }
}

/// The rule, failing on planted violations.
#[test]
fn the_lsm_pin_rule_catches_planted_violations() {
    for planted in [
        "fn arm(ebpf: &mut Ebpf) -> Result<()> {\n    antitamper_bpf::attach_transient(ebpf, P, H, &btf)?;\n    Ok(())\n}",
        "fn attach_lsm(ebpf: &mut Ebpf) -> Result<()> {\n    let prog: &mut Lsm = ebpf.program_mut(P).unwrap().try_into()?;\n    prog.load(\"h\", &btf)?;\n    prog.attach()?;\n    Ok(())\n}",
        "fn x(ebpf: &mut Ebpf) {\n    let p = <&mut Lsm>::try_from(prog).unwrap();\n    p.attach().unwrap();\n}",
    ] {
        assert_eq!(
            unpinned_lsm_attaches(planted).len(),
            1,
            "not caught: {planted}"
        );
    }
    // naming the type to unload, or attaching through the set, is not one
    for quiet in [
        "fn unload_all(ebpf: &mut Ebpf) {\n    if let Some(Ok(p)) = ebpf.program_mut(prog).map(<&mut Lsm>::try_from) {\n        let _ = p.unload();\n    }\n}",
        "fn load_lsm(ebpf: &mut Ebpf) -> Result<(), String> {\n    antitamper_bpf::attach_set_lsm(ebpf, prog, hook, btf).map_err(|e| e.to_string())\n}",
    ] {
        assert!(unpinned_lsm_attaches(quiet).is_empty(), "flagged: {quiet}");
    }
}

/// The functions of `code` that attach a program and retire pins in the
/// same body (a previous start's of what they attach again), each with
/// whether its order holds: the first `.attach(` before the first
/// `purge_stale_pin(`, and every pin through `held` after that purge.
fn reattach_orders(code: &str) -> Vec<(String, bool)> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("fn ") {
        let fstart = from + at;
        let word = fstart == 0 || !(b[fstart - 1].is_ascii_alphanumeric() || b[fstart - 1] == b'_');
        let Some(rel) = code[fstart..].find(['{', ';']) else {
            break;
        };
        let open = fstart + rel;
        if !word || b[open] == b';' {
            from = fstart + 3;
            continue;
        }
        let len = matching_brace(&code[open..]).max(1);
        let body = &code[open..open + len];
        if let (Some(a), Some(p)) = (body.find(".attach("), body.find("purge_stale_pin(")) {
            let pinned_after = body.match_indices("held::pin_").all(|(i, _)| i > p);
            out.push((enclosing_fn(code, open), a < p && pinned_after));
        }
        from = open + len;
    }
    out
}

/// Named ratchet (lot 2.4b, a restart keeps every hook at every instant):
/// a function that attaches a program again and retires a previous start's
/// pins of it attaches FIRST — the old link, held by its pin alone since
/// the old process exited, runs until the new one does (both attached for
/// a moment: overlap, never a gap) — and pins the new one through `held`
/// only after the old pins are gone. `reattach_fresh_as` (the deny hooks
/// and the set pinned by name: the exploit guard's, the FIM observers'),
/// the fexit and fentry variants, the role-exit hook, the tree window's
/// programs and the tracker's all keep it. The lab round's R0 samples the
/// same on a running agent (bpftool's links every 100 ms through a
/// restart).
#[test]
fn a_restart_attaches_before_it_retires_the_previous_pins() {
    let root = repo_root();
    let mut seen = Vec::new();
    let mut bad = Vec::new();
    for (rel, code) in product_code(&root) {
        for (f, ok) in reattach_orders(&code) {
            if !ok {
                bad.push(format!("{rel}: {f}"));
            }
            seen.push(format!("{rel}: {f}"));
        }
    }
    // lot 2.4d (S7): `reattach_fresh_as` is the attach beside
    // (`attach_fresh_beside_as`, the only maker of a `FreshBeside`) and its
    // `retire_and_pin` — the order held by the type: checked below
    for must in [
        "antitamper-bpf/src/lib.rs: reattach_fresh_fexit",
        "antitamper-bpf/src/lib.rs: reattach_fresh_fentry",
    ] {
        assert!(seen.iter().any(|s| s == must), "{must} not found: {seen:?}");
    }
    assert!(
        bad.is_empty(),
        "a previous start's pins retired before the new program is attached (a gap), or \
         the new one pinned before they go:\n{}",
        bad.join("\n")
    );
    // lot 2.4d (S7): the split attach — a `FreshBeside` is made only after
    // its program is attached, and only its `retire_and_pin` retires the
    // previous pins, before it pins the new ones through `held`
    let lib = std::fs::read_to_string(root.join("antitamper-bpf/src/lib.rs")).unwrap();
    let fn_body = |name: &str| -> String {
        let a = lib.find(name).unwrap_or_else(|| panic!("{name}"));
        let open = a + lib[a..].find('{').unwrap();
        lib[open..open + matching_brace(&lib[open..])].to_string()
    };
    let make = fn_body("fn attach_fresh_beside_as(");
    let (attach, made) = (
        make.find("prog.attach()").expect("attached"),
        make.find("Ok(FreshBeside {").expect("made"),
    );
    assert!(
        attach < made && !make.contains("purge_stale_pin("),
        "{make}"
    );
    assert_eq!(lib.matches("impl FreshBeside {\n").count(), 1);
    assert_eq!(
        lib.matches("FreshBeside {\n").count(),
        4,
        "a FreshBeside is made only by the attach (its definition, its impl, the attach, the retirement's destructuring)"
    );
    let retire = fn_body("pub fn retire_and_pin(self");
    let p = retire
        .find("purge_stale_pin(&link_path);")
        .expect("retired");
    assert!(retire.find("purge_stale_pin(&prog_path);").unwrap() > p);
    assert!(
        retire.match_indices("held::pin_").all(|(i, _)| i > p)
            && retire.contains("held::pin_link("),
        "{retire}"
    );
    assert!(
        fn_body("fn reattach_fresh_as(")
            .contains("attach_fresh_beside_as(ebpf, program_name, hook_name, btf, root, pin_name)?.retire_and_pin(ebpf)")
    );
}

/// The order rule, failing on planted violations and quiet on the order.
#[test]
fn the_reattach_order_rule_catches_planted_violations() {
    for planted in [
        // the old pins first: a gap until the attach
        "fn r(ebpf: &mut Ebpf) -> Result<()> {\n    purge_stale_pin(&link_path);\n    purge_stale_pin(&prog_path);\n    let id = prog.attach()?;\n    held::pin_prog(prog.fd()?, &prog_path)?;\n    Ok(())\n}",
        // pinned before the old pins go
        "fn r(ebpf: &mut Ebpf) -> Result<()> {\n    let id = prog.attach()?;\n    held::pin_prog(prog.fd()?, &prog_path)?;\n    purge_stale_pin(&link_path);\n    Ok(())\n}",
    ] {
        assert_eq!(
            reattach_orders(planted),
            vec![("r".to_string(), false)],
            "not caught: {planted}"
        );
    }
    let quiet = "fn r(ebpf: &mut Ebpf) -> Result<()> {\n    let id = prog.attach()?;\n    purge_stale_pin(&link_path);\n    purge_stale_pin(&prog_path);\n    held::pin_prog(prog.fd()?, &prog_path)?;\n    Ok(())\n}\nfn other() { purge_stale_pin(&p); }";
    assert_eq!(reattach_orders(quiet), vec![("r".to_string(), true)]);
}

/// Named ratchet (lot 2.4b, lab round r10): the handover proof's tap
/// (`handover::PROOF_TAP`) is fed only by this start's own denials' ring
/// pump — the `FsProtectDenialRaw` pump of the multiplexer, which reads
/// `FS_PROTECT_EVENTS`, fresh at every start — and armed only by the
/// handover self-test: never by the predecessor's drain, nor anything
/// else, so a refusal it sees is this start's set's.
#[test]
fn the_proof_tap_is_fed_only_by_this_start_s_own_ring_pump() {
    let code = product_code(&repo_root());
    let sites = |what: &str| -> Vec<String> {
        let mut out = Vec::new();
        for (rel, c) in &code {
            for _ in c.matches(what) {
                out.push(rel.clone());
            }
        }
        out
    };
    assert_eq!(
        sites("PROOF_TAP.observe("),
        ["crates/nn-linux/src/sensors/multiplexer.rs"]
    );
    assert_eq!(sites("PROOF_TAP.arm("), ["agent/src/boot/deny_selftest.rs"]);
    let m = &code["crates/nn-linux/src/sensors/multiplexer.rs"];
    let at = m.find("PROOF_TAP.observe(").unwrap();
    let pump = m[..at].rfind("spawn_ring_pump::<").expect("in a ring pump");
    assert!(
        m[pump..].starts_with("spawn_ring_pump::<FsProtectDenialRaw>("),
        "the tap is fed by another pump: {}",
        &m[pump..at]
    );
    // the run's handover self-test arms it, after its signaller is reaped
    let d = &code["agent/src/boot/deny_selftest.rs"];
    let run = d.find("pub fn run_handover(").unwrap();
    let arm = d.find("PROOF_TAP.arm(").unwrap();
    assert!(run < arm && d[run..arm].contains("reap(&mut child"));
    let end = arm + d[arm..].find("outcome\n").expect("the run's outcome");
    assert!(
        d[arm..end].contains("expected.2.store(true"),
        "the run's expectation is marked tapped"
    );
}
