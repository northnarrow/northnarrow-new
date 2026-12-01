# Feedback reports

NorthNarrow is young, and the only way to learn which alarms are false on
real systems is to hear from the people who run it. `nn-admin
feedback-report` writes a short, anonymous report about how NorthNarrow
behaves on your host. **You read it, and you decide whether to send it.**

- **Nothing is ever sent automatically.** The command writes a file and
  stops. It opens no network connection and no socket at all; it runs no
  other program.
- **No personal data.** The report is built from a fixed list of fields
  (below). A value is either one of those fields, made of numbers or of
  words from fixed lists compiled into NorthNarrow, or it is not in the
  report. Nothing is "cleaned" out of free text: free text is never copied.
- **You can check everything.** The file is plain text (or JSON with
  `--json`, the same fields). Read every line before you share it.

## Writing a report

```
sudo nn-admin feedback-report
```

It writes `northnarrow-feedback-<date>.txt` in the current directory (it
never overwrites a file: use `--out` to choose another name) and prints the
path. Options:

| Option | What it does |
|---|---|
| `--days N` | the last N days, 1 to 30 (default 7) |
| `--out FILE` | the file to write (a new file only) |
| `--json` | write JSON instead of text, with the same fields |
| `--show` | also print the report on the screen |
| `--stop-asking` | stop the weekly invitation under `nn-admin status` |
| `--ask-again` | show the invitation again |

Run it with `sudo`: the agent's records are readable by root only. Without
it the report still works, with fewer numbers: every value that could not
be read says `unknown` (never `0` or `(none)`, which mean "read, and
nothing there").

The command samples NorthNarrow's own processes for about three seconds, to
measure its CPU and memory use; the agent keeps no history of them yet.

## Every field

The report holds these fields and nothing else. A test holds the code to
this table: adding a field fails until this page lists it.

<!-- fields -->
| Field | What it is |
|---|---|
| `schema` | the report's format, `northnarrow-feedback/1` |
| `generated_on` | the day the report was written (a date, no time) |
| `days` | how many days the report covers |
| `northnarrow.version` | the NorthNarrow version of `nn-admin` |
| `northnarrow.agent_version` | whether the running agent has the same version: `same`, `different`, `unknown` |
| `northnarrow.response_mode` | `enforce`, or `detect-only` (responses only recorded) |
| `northnarrow.posture` | `observing`, `alerted`, `engaged` or `combat` |
| `northnarrow.deny_hooks_attached` | how many deny hooks attached at the agent's start |
| `northnarrow.deny_hooks_expected` | how many it expected |
| `northnarrow.deny_self_test` | the deny hooks' self-test: `denied` (working), `not_denied`, `inconclusive` |
| `northnarrow.rule_modes[].rule` | a rule whose mode the rule policy sets (the rule's id) |
| `northnarrow.rule_modes[].mode` | its mode: `off`, `audit`, `alert`, `enforce` (never the policy's exemptions) |
| `host.distro` | the distribution's id from a fixed list (`ubuntu`, `debian`, `rhel`, …), else `other` |
| `host.distro_version` | its version when it is only numbers (`24.04`) |
| `host.kernel` | the kernel's version numbers and, from a fixed list, its flavour (`6.8.0-45-generic`); any other text of the release is dropped |
| `host.arch` | the CPU architecture (`x86_64`, `aarch64`, …) |
| `host.cpus` | how many CPUs are online |
| `host.ram` | a size class (`8-16 GiB`) |
| `host.lsms[]` | the active Linux security modules, each from a fixed list, else `other` |
| `host.btf` | whether the kernel exposes BTF |
| `host.bpf_lsm` | whether the BPF LSM is active |
| `activity[].rule` | a rule's id (from NorthNarrow's catalogue, else `other`) |
| `activity[].actor_class` | the kind of program that triggered it: `system_service`, `package_manager`, `shell`, `interpreter`, `container_runtime`, `other` |
| `activity[].actor` | the program's name, only for a well-known distribution program (from a fixed list, e.g. `dpkg`, `systemd-journald`) in a standard system directory (`/usr/bin`, …); otherwise empty |
| `activity[].user` | `root` or `non-root` (never which user) |
| `activity[].would_deny` | how many times the rule would have acted (shadow, detect-only or audit) |
| `activity[].denied` | how many times NorthNarrow refused or acted (or tried to: its record says how it went) |
| `activity[].alerted` | how many times it let the operation through and recorded it, or only recorded an alert |
| `health.samples` | how many samples of NorthNarrow's processes were taken now |
| `health.cpu_percent_p50` | their CPU use, median (% of one CPU) |
| `health.cpu_percent_p99` | their CPU use, 99th percentile |
| `health.rss_mib_p50` | their memory (RSS), median, MiB |
| `health.rss_mib_p99` | their memory, 99th percentile |
| `health.event_drops[].stage` | a stage of the events' path (`kernel ring`, `bus queue`, …) |
| `health.event_drops[].count` | events lost there in the agent's runs of the window |
| `health.degradations[].code` | a degradation's code: the part of the agent (`bpf_lsm`, `exec_sensor`, …), from a fixed list, else `other`; never its detail |
| `health.degradations[].runs` | in how many of the agent's runs it was seen |
| `health.attach_errors[].code` | `deny_hook_missing`, `observe_hook_missing`, `source_on_fallback`, `source_missing` |
| `health.attach_errors[].count` | how many, at the agent's last start |
| `health.restarts` | how many times the agent started in the window (of the days its heartbeat chain still holds) |
| `health.uptime` | the agent's uptime as a bucket (`1 to 7 days`) |
| `chains.checked` | whether the signed record chains could be verified (needs root) |
| `chains.verify_failures[].chain` | a chain with lines that did not verify (`audit`, `detections`, …) |
| `chains.verify_failures[].count` | how many (a count only) |
<!-- /fields -->

Each count is read by what the record says was done, never by which part of
NorthNarrow wrote it: a self-protection record that let an operation through
(`not refused: …`, such as a signal to a protected process at shutdown) is
counted in `alerted`, not `denied`.

The detections are read from the newest back to the first day of the
window. The health numbers come from the agent's heartbeat chain, which
keeps about a week of beats (20 MiB, a beat of about 1 KiB every 30 s):
with a longer `--days`, the health part covers the days the chain still
holds, while the activity covers the whole window.

## What is never in a report

User names or uids (only "root" or "non-root"), host names, the machine id,
the boot id or the agent id, IP or MAC addresses, domain names, file paths
other than the fixed standard system directories, file names, command lines,
environment variables, hashes of your files, timestamps more precise than a
day, container or pod names, keys or signatures. A test plants all of these
in a host's records (and random ones, many times over) and checks that none
of them reaches the report.

## An example

```
==========================================================================
  ⚠  PLEASE READ BEFORE SHARING

  This report contains NO personal data: no user names, no host names,
  no IP addresses, none of your file paths and no command lines. It holds
  only numbers, and words from fixed lists, about how NorthNarrow itself
  behaves on this kind of system: the kind of system, NorthNarrow's
  settings, and which well-known system programs set off its rules.

  Please read every line below before you send it. Nothing has been sent,
  and nothing will ever be sent automatically: you decide.

  If you choose to share it, you help a small open-source project catch
  false alarms on real systems. Thank you!

  To share it (only after you have read it), paste it in
    https://github.com/northnarrow/northnarrow-new/discussions/645
  or open an issue with the "Feedback report" template:
    https://github.com/northnarrow/northnarrow-new/issues/new?template=feedback-report.yml
==========================================================================

schema: northnarrow-feedback/1
generated_on: 2026-11-30
days: 7

[northnarrow]
version: 0.1.1-alpha
agent_version: same
response_mode: detect-only
posture: observing
deny_hooks_attached: 9
deny_hooks_expected: 9
deny_self_test: denied

[northnarrow.rule_modes]
rule              mode
R001_ExecFromTmp  alert

[host]
distro: ubuntu
distro_version: 24.04
kernel: 6.8.0-45-generic
arch: x86_64
cpus: 4
ram: 8-16 GiB
lsms: lockdown, capability, bpf
btf: true
bpf_lsm: active

[activity]
rule              actor_class      actor  user  would_deny  denied  alerted
R001_ExecFromTmp  package_manager  dpkg   root  1           0       0

[health]
samples: 10
cpu_percent_p50: 2.0
cpu_percent_p99: 2.0
rss_mib_p50: 40
rss_mib_p99: 40
restarts: 1
uptime: under 1 hour

[health.event_drops]
stage                  count
kernel ring            1
kernel budget          0
decode                 0
bus queue              0
decision delay         0
response queue         0
evidence writer queue  0
export                 0

[health.degradations]
code     runs
bpf_lsm  1

[health.attach_errors]
code                  count
deny_hook_missing     0
observe_hook_missing  0
source_on_fallback    0
source_missing        0

[chains]
checked: true
verify_failures: (none)
```

## How to share

Read the report first. Then, if you are happy with it, paste it in the
[feedback discussion](https://github.com/northnarrow/northnarrow-new/discussions/645)
or open an issue with the
[Feedback report template](https://github.com/northnarrow/northnarrow-new/issues/new?template=feedback-report.yml).
Both ask you again to paste only what you have read. Every report helps,
including one that says "nothing fired".

## The invitation

`nn-admin status` shows one friendly line inviting you to send a report: at
most once a week, only when its output is a terminal (never in a script or
a pipe), and never with `--json` or with `NO_COLOR` set. The line names the
command that switches it off; after `sudo nn-admin status`, the usual way,
that is:

```
sudo nn-admin feedback-report --stop-asking
```

The setting is the user's who runs the command: with `sudo`, root's. It
writes `feedback_invite = off` to that user's
`~/.config/nn-admin/nn-admin.conf` (root's is
`/root/.config/nn-admin/nn-admin.conf`; `--ask-again` writes `on`), and it
is that file the next `sudo nn-admin status` reads.

An administrator can switch it off for every user of a host:

```
sudo mkdir -p /etc/xdg/nn-admin
echo 'feedback_invite = off' | sudo tee /etc/xdg/nn-admin/nn-admin.conf
```

A user's own file wins. The file lies outside NorthNarrow's own
directories on purpose: `/etc/northnarrow` belongs to the agent, whose
self-protection refuses a new file there (and records the attempt) outside
a trusted-installer window. This setting belongs to `nn-admin` alone: the
agent never reads it and nothing it does changes, so it is not a signed
operator setting. When the invitation was last shown is kept in
`~/.local/state/nn-admin/feedback-invite`; if that cannot be written, the
invitation is not shown.

## Privacy (GDPR)

The report is designed to contain no personal data, so sending one shares
no personal data with the project. Posting it on GitHub, in the discussion
or an issue, links it to your GitHub account, as anything you post there:
GitHub's privacy statement applies to that. If you paste something personal
by mistake (in the report or around it), tell us in the same thread or
through [SECURITY.md](../SECURITY.md)'s private contact and we will delete
it.
