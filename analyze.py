"""Reproduce the portfolio evidence offline using Python's standard library."""
import csv
import hashlib
import json
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES = {
    "host_events.csv": "d1e4fbbbb3de8ac973190eb7b4734a738316c0af7e07ba0b1e368eca2180f4b5",
    "directory_events.csv": "f85964aa75a73479b025aa36576e0098c37282c3dc5ff8eebe53b5c4f4a4859f",
}

def load(name):
    p = ROOT / name
    if hashlib.sha256(p.read_bytes()).hexdigest() != SOURCES[name]:
        raise ValueError(f"Checksum mismatch: {name}")
    with p.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError(f"Duplicate source event IDs: {name}")
    return rows

def main():
    hosts, directory = load("host_events.csv"), load("directory_events.csv")
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript("""
        CREATE TABLE host(id INTEGER, hostname TEXT, event_code INTEGER,
          logged_at TEXT, account_id TEXT, logon_type INTEGER, source_ip TEXT,
          failure_reason TEXT);
        CREATE TABLE directory(id INTEGER, hostname TEXT, event_code INTEGER,
          logged_at TEXT, account_id TEXT, client_ip TEXT);
        CREATE VIEW auth AS SELECT *, CAST(strftime('%s',logged_at) AS INTEGER) AS seconds
          FROM host WHERE event_code IN (4624,4625);
    """)
    con.executemany("INSERT INTO host VALUES(?,?,?,?,?,?,?,?)", [
        (r["id"], r["hostname"], r["event_code"], r["logged_at"], r["account_id"],
         r["logon_type"] or None, r["source_ip"], r["failure_reason"]) for r in hosts
    ])
    con.executemany("INSERT INTO directory VALUES(?,?,?,?,?,?)", [
        (r["id"], r["hostname"], r["event_code"], r["logged_at"],
         r["account_id"], r["client_ip"]) for r in directory
    ])
    get = lambda sql, params=(): [dict(r) for r in con.execute(sql, params)]
    counts = get("SELECT event_code, COUNT(*) AS events FROM auth GROUP BY event_code")
    failures = get("""SELECT failure_reason, COUNT(*) AS failures FROM auth
        WHERE event_code=4625 GROUP BY failure_reason ORDER BY failures DESC""")
    repeated = get("""SELECT account_id, hostname, COUNT(*) AS failures FROM auth
        WHERE event_code=4625 AND account_id <> '' GROUP BY account_id, hostname
        HAVING COUNT(*) >= 2 ORDER BY failures DESC, account_id, hostname""")
    pairs = get("""
      SELECT f.id AS failure_id, s.id AS success_id, f.account_id, f.hostname,
        f.logged_at AS failure_time, s.logged_at AS success_time,
        s.seconds-f.seconds AS seconds_elapsed,
        f.source_ip AS failure_source, s.source_ip AS success_source,
        f.logon_type AS failure_type, s.logon_type AS success_type,
        f.failure_reason
      FROM auth f JOIN auth s ON f.account_id=s.account_id AND f.hostname=s.hostname
      WHERE f.event_code=4625 AND s.event_code=4624 AND f.account_id<>''
        AND s.seconds-f.seconds BETWEEN 1 AND 7200
      ORDER BY seconds_elapsed, f.id, s.id""")
    strict = sum(p["seconds_elapsed"] <= 1800 for p in pairs)
    same_source = sum(p["failure_source"] != "" and
                      p["failure_source"] == p["success_source"] for p in pairs)
    account = "62"
    timeline = get("""SELECT id AS source_row_id, logged_at, hostname, account_id,
          event_code, logon_type, source_ip, failure_reason
        FROM auth WHERE account_id=? ORDER BY logged_at, id""", (account,))
    directory_account = get("""SELECT id, event_code, logged_at, hostname, client_ip
        FROM directory WHERE account_id=? ORDER BY logged_at, id""", (account,))
    assert len(hosts) == 443 and len(directory) == 180
    assert counts == [{"event_code": 4624, "events": 135}, {"event_code": 4625, "events": 44}]
    assert len(repeated) == 1 and repeated[0]["failures"] == 2
    assert strict == 0 and same_source == 0 and len(pairs) == 1
    assert (pairs[0]["failure_id"], pairs[0]["success_id"], pairs[0]["seconds_elapsed"]) == (238, 333, 5706)
    assert len(timeline) == 5 and not directory_account
    with (ROOT / "timeline.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=timeline[0].keys())
        w.writeheader()
        w.writerows(timeline)
    result = {
        "host_rows": len(hosts), "directory_rows": len(directory),
        "host_time_coverage": [min(r["logged_at"] for r in hosts), max(r["logged_at"] for r in hosts)],
        "directory_time_coverage": [min(r["logged_at"] for r in directory), max(r["logged_at"] for r in directory)],
        "host_authentication_counts": counts, "failure_reasons": failures,
        "failed_logon_account_host_groups_ge_2": repeated,
        "same_account_host_pairs_30_minutes": strict,
        "same_account_host_pairs_120_minutes": pairs,
        "same_account_host_source_pairs_120_minutes": same_source,
        "directory_rows_for_account_62": directory_account
    }
    (ROOT / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Verified dataset checksums and reproduced case evidence.")

if __name__ == "__main__":
    main()
