#!/usr/bin/env python3
"""Lot 2.8a — the benign-workload and fault-injection harness's helper.

Standard library only; run it as `python3 -I benign.py …` (nothing is
imported from the current directory or the environment), as the lab user.

  sample --out F --stop F [--interval S] [--max-secs N] [--procs F]
      every S seconds, one line "<monotonic ns> <rss kB> <pid>:<ticks>,…"
      for every process of the agent's unit cgroup (the agent and its
      nn-worker-* children; its cgroup.procs is world-readable, its pidfile
      is not): utime+stime in clock ticks, VmRSS summed.
      Ends when the stop file exists or after N seconds.
  result --scenario S --dir D --run R --guest G --kernel K --agent A --rc N
      one JSON object for a scenario run, from the files benign-lib.sh left
      in D: steps.tsv, report.txt (the corpus report and its TSV lines),
      refusals.tsv, audit.jsonl, status0.json / status1.json (`nn-admin
      status --json` before and after), samples.txt, health.txt, notes.txt,
      extra.json (a scenario's own figures).
  line --results F --run R --scenario S
      that scenario's row of the summary.
  summary --results F --expected E [--run R]
      the one-screen summary of a run (the newest run when R is not given),
      each scenario held against expected.tsv; exit 1 on any deviation.
  --selftest
      the parsers and the verdict, offline.
"""

import json
import math
import os
import re
import sys
import time

HZ = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
# Audit-chain ops that are a refusal, a response or a containment: on
# benign work each is a false positive unless the scenario's expected row
# names it as the fault's own signature.
SUSPECT_OP = re.compile(r"refus|deny|denied|kill|quarantin|isolat|contain|combat|block", re.I)
# Verdict responses that act (anything else only records).
PASSIVE = {"", "None", "none", "null", "Log", "log", "LogOnly", "Record", "Alert", "Notify"}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ── sample ─────────────────────────────────────────────────────────────────
def proc_stat(pid):
    """(comm, ppid, utime+stime) of a process, or None."""
    try:
        with open("/proc/%d/stat" % pid) as fh:
            st = fh.read()
    except OSError:
        return None
    r = st.rfind(")")
    comm = st[st.find("(") + 1 : r]
    f = st[r + 2 :].split()
    try:
        return comm, int(f[1]), int(f[11]) + int(f[12])
    except (IndexError, ValueError):
        return None


def rss_kb(pid):
    try:
        with open("/proc/%d/status" % pid) as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


AGENT_CGROUP = "/sys/fs/cgroup/northnarrow.slice/northnarrow-agent.service/cgroup.procs"


def agent_sample(procs=AGENT_CGROUP):
    """{pid: ticks} and the RSS (kB) summed over every process of the
    agent's unit cgroup (the agent and its nn-worker-* children):
    cgroup.procs is world-readable, the agent's pidfile is not."""
    try:
        with open(procs) as fh:
            pids = [int(x) for x in fh.read().split()]
    except (OSError, ValueError):
        return None
    ticks, rss = {}, 0
    for pid in pids:
        st = proc_stat(pid)
        if st is None:
            continue
        ticks[pid] = st[2]
        rss += rss_kb(pid)
    return (ticks, rss) if ticks else None


def cmd_sample(a):
    end = time.monotonic() + float(a["max-secs"])
    with open(a["out"], "a") as out:
        while time.monotonic() < end and not os.path.exists(a["stop"]):
            s = agent_sample(a.get("procs") or AGENT_CGROUP)
            if s:
                out.write("%d %d %s\n" % (time.monotonic_ns(), s[1], ",".join("%d:%d" % kv for kv in sorted(s[0].items()))))
                out.flush()
            time.sleep(float(a["interval"]))
    return 0


def pct(values, p):
    """Nearest-rank percentile of a list (None when empty)."""
    if not values:
        return None
    v = sorted(values)
    k = max(0, min(len(v) - 1, math.ceil(p / 100.0 * len(v)) - 1))
    return v[k]


def sample_stats(lines, hz=HZ):
    """CPU % (one CPU = 100) per interval and RSS MiB: p50/p95/p99/max.
    A sample line: "<monotonic ns> <rss kB> <pid>:<ticks>,…". The CPU of an
    interval: the ticks each process gained since the sample before (a
    process new in it counts all of its ticks); an agent restart (a new
    main process) is counted in `pid_changes`."""
    cpu, rss, prev, restarts = [], [], None, 0
    for line in lines:
        f = line.split()
        try:
            t, kb = int(f[0]), int(f[1])
            ticks = dict((int(p), int(n)) for p, n in (x.split(":") for x in f[2].split(",")))
        except (ValueError, IndexError):
            continue
        rss.append(kb / 1024.0)
        if prev and t > prev[0]:
            gained = sum(n - prev[1].get(p, 0) for p, n in ticks.items() if n >= prev[1].get(p, 0))
            cpu.append(gained / float(hz) / ((t - prev[0]) / 1e9) * 100.0)
            if min(ticks) not in prev[1]:
                restarts += 1
        prev = (t, ticks)

    def four(v):
        if not v:
            return None
        return {"p50": round(pct(v, 50), 2), "p95": round(pct(v, 95), 2), "p99": round(pct(v, 99), 2), "max": round(max(v), 2)}

    return {"samples": len(rss), "cpu_pct": four(cpu), "rss_mib": four(rss), "pid_changes": restarts}


# ── result ─────────────────────────────────────────────────────────────────
def read(path, default=""):
    try:
        with open(path, errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def load_json(path):
    t = read(path).strip()
    if not t:
        return None
    try:
        return json.loads(t.splitlines()[-1])
    except ValueError:
        return None


def delta_map(before, after):
    """{name: after - before}; a counter that went down (the agent
    restarted: counters are since its boot) counts its after value."""
    out = {}
    for k, v in (after or {}).items():
        if not isinstance(v, (int, float)):
            continue
        b = (before or {}).get(k, 0)
        b = b if isinstance(b, (int, float)) else 0
        d = v - b if v >= b else v
        if d:
            out[k] = d
    return out


def queues(status):
    """{"P0/tamper": dropped, …} from the status' event bus."""
    out = {}
    for q in ((status or {}).get("event_bus") or {}).get("queues") or []:
        out["%s/%s" % (q.get("priority"), q.get("class"))] = q.get("dropped", 0)
    return out


def stages(status):
    out = {}
    for s in ((status or {}).get("event_bus") or {}).get("stages") or []:
        n = s.get("count")
        if isinstance(n, (int, float)):
            out[str(s.get("stage") or s.get("name"))] = n
    return out


def decision(status, field):
    """{"P0": n, …}: one field of each queue's decision latency."""
    out = {}
    for q in ((status or {}).get("event_bus_decision") or {}).get("queues") or []:
        if isinstance(q.get(field), (int, float)):
            out[str(q.get("priority"))] = q[field]
    return out


def denial_counters(status):
    """The deny and would-deny counters of the exec quarantine and policy."""
    out = {}
    for sect in ("execq", "execpol"):
        v = (status or {}).get(sect)
        if isinstance(v, dict):
            for k, n in v.items():
                if isinstance(n, (int, float)) and ("denied" in k or "would" in k):
                    out["%s.%s" % (sect, k)] = n
    v = (status or {}).get("deny_fail_open_total")
    if isinstance(v, (int, float)):
        out["deny_fail_open_total"] = v
    return out


def drops(s0, s1):
    return {
        "ring": delta_map((s0 or {}).get("ringbuf_drops"), (s1 or {}).get("ringbuf_drops")),
        "ring_rejected": delta_map((s0 or {}).get("ringbuf_rejected"), (s1 or {}).get("ringbuf_rejected")),
        "queue": delta_map(queues(s0), queues(s1)),
        "stage": delta_map(stages(s0), stages(s1)),
    }


def tsv_rows(text):
    return [line.split("\t") for line in text.splitlines() if line.startswith("TSV\t")]


def refused(resp):
    """An anti-tamper verdict's response that says the operation was
    refused (`deny=<op>`, "refused …"), not one let through ("not refused:
    … let through": the agent's family, PID 1 in a window)."""
    r = resp.strip()
    return not r.startswith("not refused") and ("deny=" in r or r.startswith("refused") or " refused" in r)


def would_have(action_lines):
    """{(rule, response): n} of the responses the no-enforcement gate
    approved and did not execute (actions chain: an intent, its outcome
    `would_execute`)."""
    intents, out = {}, {}
    for line in action_lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict):
            continue
        if r.get("row") == "intent":
            i = r.get("intent") or {}
            why = i.get("why") or ["?"]
            intents[r.get("action")] = (str(why[0]), str(i.get("response")))
        elif r.get("row") == "outcome" and (r.get("outcome") or {}).get("result") == "would_execute":
            k = intents.get(r.get("action"), ("?", "?"))
            out[k] = out.get(k, 0) + 1
    return out


def false_positives(report, refusals, audit_lines, action_lines=()):
    """Kills, would-have responses, other actions, COMBAT stages, acting or
    Medium+ verdicts, anti-tamper refusals and suspect audit ops: each a
    dict with its kind and rule. Low/Info verdicts that only record are
    counted apart (`records`)."""
    fps, records = [], 0
    for r in tsv_rows(report) + tsv_rows(refusals):
        kind = r[1]
        if kind == "kill":
            fps.append({"kind": "kill", "rule": r[4] if len(r) > 4 else "?", "detail": "\t".join(r[5:9])})
        elif kind == "would":
            pass  # by rule from the actions chain itself (would_have below)
        elif kind == "action":
            fps.append({"kind": "action", "rule": r[4] if len(r) > 4 else "?", "detail": " ".join(r[5:8])})
        elif kind == "combat":
            fps.append({"kind": "combat", "rule": "COMBAT", "detail": r[4] if len(r) > 4 else ""})
        elif kind == "verdict" and len(r) >= 10:
            rule, sev, resp, n = r[4], r[5], r[6], int(r[8]) if r[8].isdigit() else 1
            acting = SEV_RANK.get(sev.lower(), 0) >= 2 or refused(resp) or (resp not in PASSIVE and not resp.startswith("not refused"))
            if acting:
                fps.append({"kind": "verdict", "rule": rule, "severity": sev, "response": resp, "count": n, "who": r[9] if len(r) > 9 else "", "files": r[10] if len(r) > 10 else ""})
            else:
                records += n
        elif kind == "refusal" and len(r) >= 7:
            fps.append({"kind": "refusal", "rule": "NN-L-AT-001", "detail": "%s %s %s" % (r[3], r[4], r[5]), "count": int(r[6]) if r[6].isdigit() else 1})
    for (rule, resp), n in sorted(would_have(action_lines).items()):
        fps.append({"kind": "would", "rule": rule, "detail": resp, "count": n})
    ops = {}
    for line in audit_lines:
        try:
            o = json.loads(line).get("op")
        except (ValueError, AttributeError):
            continue
        if isinstance(o, str):
            ops[o] = ops.get(o, 0) + 1
    for o, n in sorted(ops.items()):
        if SUSPECT_OP.search(o):
            fps.append({"kind": "audit", "rule": o, "count": n})
    return fps, records, ops


def kv(text):
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def health_of(h, s1):
    """The health verdict: both units active, our LSM programs loaded,
    not detect-only, every chain verifying, no failed unit."""
    why = []
    if h.get("agent") != "active":
        why.append("agent %s" % h.get("agent"))
    if h.get("watchdog") != "active":
        why.append("watchdog %s" % h.get("watchdog"))
    n = h.get("pins", "unknown")
    if not n.isdigit() or int(n) == 0:
        why.append("pins: %s" % n)
    if h.get("cap_missing") not in (None, "", "[]"):
        why.append("capabilities missing: %s" % h.get("cap_missing"))
    do = h.get("detect_only")
    if do in ("true", "false"):
        if do == "true":
            why.append("detect-only")
    elif s1 is None:
        why.append("no status")
    elif s1.get("detect_only") is True:
        why.append("detect-only")
    if h.get("chain_verify_rc") != "0":
        why.append("chain verify rc=%s" % h.get("chain_verify_rc"))
    if h.get("failed_units"):
        why.append("failed units: %s" % h.get("failed_units"))
    return {"ok": not why, "why": why, "pins": n, "degradations": h.get("degradations", ""), "posture": (s1 or {}).get("posture"), "failed_units": h.get("failed_units", ""), "label": h.get("label", "")}


def cmd_result(a):
    d = a["dir"]
    steps = []
    for line in read(os.path.join(d, "steps.tsv")).splitlines():
        f = line.split("\t")
        if len(f) >= 7:
            try:
                steps.append({"name": f[0], "rc": int(f[5]), "secs": round((int(f[4]) - int(f[3])) / 1e9, 1), "posture": f[6]})
            except ValueError:
                pass
    s0, s1 = load_json(os.path.join(d, "status0.json")), load_json(os.path.join(d, "status1.json"))
    fps, records, ops = false_positives(read(os.path.join(d, "report.txt")), read(os.path.join(d, "refusals.tsv")), read(os.path.join(d, "audit.jsonl")).splitlines(), read(os.path.join(d, "actions.jsonl")).splitlines())
    h = kv(read(os.path.join(d, "health.txt")))
    health = health_of(h, s1)
    mids = [health_of(kv(b), None) for b in read(os.path.join(d, "mid-health.txt")).split("--\n") if b.strip()]
    for m in mids:
        if not m["ok"]:
            health["ok"] = False
            health["why"].append("%s: %s" % (m["label"], "; ".join(m["why"])))
    health["mid"] = mids
    extra = load_json(os.path.join(d, "extra.json")) or {}
    res = {
        "format": 1,
        "run": a["run"],
        "scenario": a["scenario"],
        "guest": a["guest"],
        "kernel": a["kernel"],
        "agent": a["agent"],
        "rc": int(a["rc"]),
        "secs": round(sum(s["secs"] for s in steps), 1),
        "steps": steps,
        "false_positives": fps,
        "records_low": records,
        "audit_ops": ops,
        "drops": drops(s0, s1),
        "decision_over_budget": delta_map(decision(s0, "over_budget"), decision(s1, "over_budget")),
        "decision_delay_p99_us": decision(s1, "delay_p99_us"),
        "denial_counters": delta_map(denial_counters(s0), denial_counters(s1)),
        "resources": sample_stats(read(os.path.join(d, "samples.txt")).splitlines()),
        "health": health,
        "health_raw": h,
        "profile": (s1 or {}).get("profile"),
        "notes": [n for n in read(os.path.join(d, "notes.txt")).splitlines() if n.strip()],
        "extra": extra,
    }
    print(json.dumps(res, sort_keys=True))
    return 0


# ── the summary ────────────────────────────────────────────────────────────
def load_results(path, run=None):
    rows = []
    for line in read(path).splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    if not rows:
        return [], None
    run = run or rows[-1].get("run")
    latest = {}
    for r in rows:
        if r.get("run") == run:
            latest[r.get("scenario")] = r  # a scenario run again: its last row
    return list(latest.values()), run


def load_expected(path):
    exp = {}
    for line in read(path).splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) >= 5:
            exp[f[0]] = {"kind": f[1], "fp_max": int(f[2]), "drops": f[3], "allow": f[4], "note": f[5] if len(f) > 5 else ""}
    return exp


def total_drops(r):
    d = r.get("drops") or {}
    return sum((d.get("ring") or {}).values()), sum((d.get("queue") or {}).values())


def verdict(r, e):
    """(PASS|FAIL|NEW, why, the unexpected false positives)."""
    if e is None:
        return "NEW", ["no row in expected.tsv"], r.get("false_positives") or []
    why = []
    allow = re.compile(e["allow"]) if e["allow"] not in ("", "-") else None
    unexpected = [f for f in r.get("false_positives") or [] if not (allow and allow.search(str(f.get("rule", "")) + " " + str(f.get("detail", ""))))]
    if len(unexpected) > e["fp_max"]:
        why.append("%d false positive(s)" % len(unexpected))
    ring, queue = total_drops(r)
    if e["drops"] == "0" and ring + queue:
        why.append("drops %d/%d" % (ring, queue))
    h = r.get("health") or {}
    if not h.get("ok"):
        why.append("health: " + "; ".join(h.get("why") or ["?"]))
    if r.get("rc") not in (0, None):
        why.append("rc=%s" % r.get("rc"))
    failed_steps = [s["name"] for s in r.get("steps") or [] if s.get("rc") and s["name"] != "cleanup" and not s["name"].endswith("(may fail)")]
    if failed_steps:
        why.append("step(s) failed: " + ", ".join(failed_steps[:3]))
    return ("FAIL" if why else "PASS"), why, unexpected


def fmt3(v, key):
    x = (v or {}).get(key) if v else None
    if not x:
        return "-"
    return "%s/%s/%s" % (fmt(x["p50"]), fmt(x["p95"]), fmt(x["p99"]))


def fmt(x):
    return ("%.0f" % x) if x >= 10 else ("%.1f" % x)


def row_line(r, e):
    v, why, unexp = verdict(r, e)
    ring, queue = total_drops(r)
    res = r.get("resources") or {}
    h = r.get("health") or {}
    return "%-20s %4s %5.0f %3d %5s %-14s %-17s %-5s %s%s" % (
        r.get("scenario", "?")[:20],
        r.get("rc"),
        r.get("secs") or 0,
        len(unexp),
        "%d/%d" % (ring, queue),
        fmt3(res, "cpu_pct"),
        fmt3(res, "rss_mib"),
        "ok" if h.get("ok") else "BAD",
        v,
        (" — " + "; ".join(why)) if why and v != "PASS" else "",
    )


HEADER = "%-20s %4s %5s %3s %5s %-14s %-17s %-5s %s" % ("scenario", "rc", "secs", "FP", "drops", "cpu% 50/95/99", "rss MiB 50/95/99", "hlth", "verdict")


def cmd_line(a):
    rows, _ = load_results(a["results"], a["run"])
    exp = load_expected(os.path.join(os.path.dirname(os.path.abspath(__file__)), "expected.tsv"))
    for r in rows:
        if r.get("scenario") == a["scenario"]:
            print("  " + HEADER)
            print("  " + row_line(r, exp.get(r["scenario"])))
            for f in r.get("false_positives") or []:
                print("    FP %s" % json.dumps(f, sort_keys=True)[:220])
    return 0


def cmd_summary(a):
    rows, run = load_results(a["results"], a.get("run"))
    exp = load_expected(a["expected"])
    if not rows:
        print("no results for run %s in %s" % (run, a["results"]))
        return 1
    order = {k: i for i, k in enumerate(exp)}
    rows.sort(key=lambda r: (order.get(r.get("scenario"), 999), r.get("scenario")))
    first = rows[0]
    print("== benign + fault harness — %s (%s), agent %s, run %s" % (first.get("guest"), first.get("kernel"), first.get("agent"), run))
    print(HEADER)
    bad, fp_lines = 0, []
    for r in rows:
        e = exp.get(r.get("scenario"))
        v, why, unexp = verdict(r, e)
        bad += v != "PASS"
        print(row_line(r, e))
        grouped = {}
        for f in unexp:
            k = (f.get("kind"), str(f.get("rule")), str(f.get("who") or f.get("detail") or "")[:70], str(f.get("response") or "")[:60])
            grouped[k] = grouped.get(k, 0) + (f.get("count") or 1)
        for (kind, rule, who, resp), n in sorted(grouped.items(), key=lambda x: -x[1]):
            fp_lines.append("  %-18s %-7s %s ×%d %s%s" % (r["scenario"][:18], kind, rule, n, who, (" [%s]" % resp) if resp and resp != "none" else ""))
    missing = [k for k in exp if k not in {r.get("scenario") for r in rows}]
    if fp_lines:
        print("false positives (each a bug for its owning lot, or a known limitation):")
        print("\n".join(fp_lines[:25]) + ("\n  … %d more" % (len(fp_lines) - 25) if len(fp_lines) > 25 else ""))
    for r in rows:
        b = (r.get("extra") or {}).get("bench")
        if b:
            print("syscall micro-benchmark (ns/op, agent off → on, overhead): " + ", ".join("%s %s→%s (%+.1f%%)" % (k, fmt(v["off_ns"]), fmt(v["on_ns"]), v["overhead_pct"]) for k, v in sorted(b.items())))
    if missing:
        print("not run: " + ", ".join(missing))
    print("verdict: %d of %d as expected%s" % (len(rows) - bad, len(rows), "" if not missing else ", %d not run" % len(missing)))
    return 1 if bad or missing else 0


# ── selftest ───────────────────────────────────────────────────────────────
def selftest():
    fails = []

    def check(cond, what):
        if not cond:
            fails.append(what)

    st = sample_stats(["1000000000 10240 7:100,8:10", "2000000000 20480 7:140,8:20", "3000000000 20480 7:140,8:20", "4000000000 1024 9:5", "5000000000 1024 9:30", "junk"], hz=100)
    check(st["cpu_pct"]["max"] == 50.0 and st["cpu_pct"]["p50"] == 5.0 and st["cpu_pct"]["p95"] == 50.0, "cpu percentiles %s" % st)
    check(st["pid_changes"] == 1 and st["rss_mib"]["max"] == 20.0 and st["samples"] == 5, "restart and rss %s" % st)
    check(pct([], 50) is None and pct([3], 99) == 3, "pct edges")
    check(delta_map({"a": 5, "b": 2}, {"a": 7, "b": 1, "c": 0}) == {"a": 2, "b": 1}, "delta with a restart")
    s0 = {"ringbuf_drops": {"events": 3}, "event_bus": {"queues": [{"priority": "P2", "class": "file", "dropped": 1}]}}
    s1 = {"ringbuf_drops": {"events": 10}, "event_bus": {"queues": [{"priority": "P2", "class": "file", "dropped": 4}]}}
    check(drops(s0, s1)["ring"] == {"events": 7} and drops(s0, s1)["queue"] == {"P2/file": 3}, "drops")
    rep = "\n".join(
        [
            "TSV\tverdict\tx\tstep a\tR009_RootExecFromUserPath\tHigh\tKillProcessTree\tObserving\t2\tfoo\t",
            "TSV\tverdict\tx\tstep a\tNN-L-PROC-001\tLow\tLog\tObserving\t5\tbar\t",
            "TSV\tverdict\tx\tstep a\tNN-L-AT-001_AntiTamperDenial\tLow\tnot refused: signal 9 to protected pid 5 let through (the agent's family)\tObserving\t1\ttokio-rt-worker\t",
            "TSV\twould\tx\tKillProcessTree\t3",
            "TSV\tkill\tx\tstep b\tR009\t1\tfoo\tObserving\tkilled",
        ]
    )
    acts = ['{"row":"intent","action":"a1","intent":{"why":["R009_RootExecFromUserPath"],"response":"KillProcessTree"}}', '{"row":"outcome","action":"a1","outcome":{"result":"would_execute"}}', "[]"]
    fps, rec, ops = false_positives(rep, "TSV\trefusal\tx\t`apt`\twrite\t/etc/northnarrow/x\t2\n", ['{"op":"tamper_refused"}', '{"op":"agent_boot"}', "nonsense"], acts)
    check([f["rule"] for f in fps if f["kind"] == "would"] == ["R009_RootExecFromUserPath"], "would by rule %s" % fps)
    kinds = sorted(f["kind"] for f in fps)
    check(kinds == ["audit", "kill", "refusal", "verdict", "would"], "fp kinds %s" % kinds)
    check(rec == 6 and ops == {"tamper_refused": 1, "agent_boot": 1}, "records and ops %s %s" % (rec, ops))
    h = health_of({"agent": "active", "watchdog": "active", "pins": "153", "cap_missing": "[]", "chain_verify_rc": "0", "failed_units": ""}, {"detect_only": False})
    check(h["ok"], "healthy %s" % h)
    h = health_of({"agent": "failed", "watchdog": "active", "pins": "0", "cap_missing": '["deny_hooks"]', "chain_verify_rc": "1", "failed_units": "x.service"}, {"detect_only": True})
    check(not h["ok"] and len(h["why"]) == 6, "unhealthy %s" % h)
    check(not refused("not refused: signal 9 to protected pid 5 let through") and refused("deny=write") and refused("refused: kill"), "refused()")
    e = {"kind": "fault", "fp_max": 0, "drops": "any", "allow": "^agent_", "note": ""}
    r = {"rc": 0, "false_positives": [{"kind": "audit", "rule": "agent_killed"}], "drops": {"ring": {"a": 9}}, "health": {"ok": True}, "steps": [{"name": "x", "rc": 0}]}
    check(verdict(r, e)[0] == "PASS", "allowed signature %s" % (verdict(r, e),))
    e2 = dict(e, allow="-", drops="0")
    check(verdict(r, e2)[0] == "FAIL" and len(verdict(r, e2)[1]) == 2, "fp and drops fail %s" % (verdict(r, e2),))
    check(verdict(r, None)[0] == "NEW", "no expectation")
    if fails:
        print("selftest: FAIL\n  " + "\n  ".join(fails))
        return 1
    print("selftest: ok")
    return 0


def parse(argv):
    a, k = {}, None
    for x in argv:
        if x.startswith("--"):
            k = x[2:]
            a[k] = True
        elif k:
            a[k] = x
            k = None
    return a


def main(argv):
    if argv[:1] == ["--selftest"]:
        return selftest()
    if not argv:
        print(__doc__)
        return 2
    cmd, a = argv[0], parse(argv[1:])
    defaults = {"sample": {"interval": "1", "max-secs": "7200"}}
    for k, v in defaults.get(cmd, {}).items():
        a.setdefault(k, v)
    need = {
        "sample": ("out", "stop"),
        "result": ("scenario", "dir", "run", "guest", "kernel", "agent", "rc"),
        "line": ("results", "run", "scenario"),
        "summary": ("results", "expected"),
    }
    if cmd not in need or any(not isinstance(a.get(k), str) for k in need[cmd]):
        print("usage: benign.py %s" % " | ".join("%s %s" % (c, " ".join("--" + k for k in ks)) for c, ks in need.items()), file=sys.stderr)
        return 2
    return {"sample": cmd_sample, "result": cmd_result, "line": cmd_line, "summary": cmd_summary}[cmd](a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
