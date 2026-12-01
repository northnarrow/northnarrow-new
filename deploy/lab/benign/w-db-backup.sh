#!/usr/bin/env bash
# Lot 2.8a — workload: database and backup I/O. An SQLite database of
# 300 000 rows written in transactions, indexed, vacuumed, backed up online
# and checked; then root's backups as a backup job runs them — tar of /etc
# and of the agent's state (its signed chains read, never written), rsync of
# /usr/share into a mirror and again after a change, and a restore into a
# scratch tree (never over the original). Lab guests only; see benign-lib.sh.
# usage: w-db-backup.sh
set -u
here=${BASH_SOURCE[0]%/*}
[[ $here == "${BASH_SOURCE[0]}" ]] && here=.
# shellcheck source=benign-lib.sh
. "$here/benign-lib.sh"
bn_cleanup() { :; }
bn_init w-db-backup
SQL='
import sqlite3, sys, random
db, bak = sys.argv[1], sys.argv[2]
c = sqlite3.connect(db)
c.execute("PRAGMA journal_mode=WAL")
c.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, k TEXT, v INTEGER, pad TEXT)")
r = random.Random(7)
for b in range(30):
    with c:
        c.executemany("INSERT INTO t (k, v, pad) VALUES (?, ?, ?)", [("k%d" % r.randrange(10**6), r.randrange(10**9), "x" * 200) for _ in range(10000)])
c.execute("CREATE INDEX IF NOT EXISTS t_k ON t (k)")
with c:
    c.execute("UPDATE t SET v = v + 1 WHERE id % 7 = 0")
    c.execute("DELETE FROM t WHERE id % 11 = 0")
c.execute("VACUUM")
d = sqlite3.connect(bak)
c.backup(d)
assert d.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
print(c.execute("SELECT count(*) FROM t").fetchone()[0], "rows")
'
bn_step "sqlite: 300k rows, index, update, vacuum, online backup" 900 -- python3 -I -c "$SQL" "$W/db.sqlite" "$W/db-backup.sqlite"
sudo install -d -m 0700 "$W/bk"
bn_step "root: tar czf /etc" 600 -- sudo tar -czf "$W/bk/etc.tgz" -C / etc
bn_step "root: tar czf the agent's state (read only)" 600 -- sudo tar -czf "$W/bk/state.tgz" -C / var/lib/northnarrow etc/northnarrow
bn_step "root: rsync -a /usr/share to a mirror" 900 -- sudo rsync -a /usr/share/ "$W/bk/share/"
bn_step "root: change 200 files, rsync --delete again" 900 -- sudo bash -c "find '$W/bk/share' -type f -name '*.gz' | head -200 | xargs -r touch && rsync -a --delete /usr/share/ '$W/bk/share/'"
bn_step "root: restore the backups into a scratch tree" 600 -- sudo bash -c "mkdir -p '$W/bk/restore' && tar -xzf '$W/bk/etc.tgz' -C '$W/bk/restore' && tar -xzf '$W/bk/state.tgz' -C '$W/bk/restore'"
bn_step "root: sha256sum of the restored /etc" 300 -- sudo bash -c "cd '$W/bk/restore' && find etc -type f -print0 | xargs -0 sha256sum >/dev/null"
bn_finish
