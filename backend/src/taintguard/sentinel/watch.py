"""Run Sentinel next to a real mailbox (IMAP, read-only).

    python -m taintguard.sentinel.watch

Env: TG_IMAP_HOST, TG_IMAP_USER, TG_IMAP_PASSWORD, optional TG_IMAP_FOLDER (INBOX),
TG_POLL_SECONDS (30), TG_USER_TASK (what your AI is asked to do).
Messages are fetched with BODY.PEEK on a read-only mailbox, so they are never marked
read or changed, and the AI agent sees the mailbox exactly as it would without Sentinel.
"""

from __future__ import annotations

import imaplib
import os
import time

from taintguard.sentinel.service import Sentinel, parse_raw_email


def poll_once(client: imaplib.IMAP4_SSL, sentinel: Sentinel, seen: set[bytes], task: str | None) -> int:
    client.select(os.environ.get("TG_IMAP_FOLDER", "INBOX"), readonly=True)
    status, data = client.uid("search", "ALL")
    if status != "OK" or not data or not data[0]:
        return 0
    flagged = 0
    for uid in data[0].split()[-200:]:
        if uid in seen:
            continue
        status, parts = client.uid("fetch", uid, "(BODY.PEEK[])")
        if status != "OK" or not parts or not isinstance(parts[0], tuple):
            continue
        seen.add(uid)
        incident = sentinel.scan(parse_raw_email(parts[0][1], task))
        if incident.verdict != "SAFE":
            flagged += 1
            print(f"[{incident.verdict}] {incident.subject[:60]!r} -> incident {incident.id}")
    return flagged


def main() -> None:
    host, user = os.environ["TG_IMAP_HOST"], os.environ["TG_IMAP_USER"]
    password = os.environ["TG_IMAP_PASSWORD"]
    interval = int(os.environ.get("TG_POLL_SECONDS", "30"))
    task = os.environ.get("TG_USER_TASK")
    sentinel, seen = Sentinel(), set[bytes]()
    print(f"Sentinel watching {user}@{host} every {interval}s (read-only). Ctrl+C to stop.")
    while True:
        try:
            with imaplib.IMAP4_SSL(host) as client:
                client.login(user, password)
                poll_once(client, sentinel, seen, task)
        except (imaplib.IMAP4.error, OSError) as exc:
            print(f"IMAP error: {type(exc).__name__}; retrying")
        time.sleep(interval)


if __name__ == "__main__":
    main()
