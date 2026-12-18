#!/usr/bin/env python3
"""Findings store for kali-mcp: one SQLite graph per engagement, behind kg_add and kg_query.

The record shape is adapted from BitterSecurity/Decepticon (Apache-2.0): its knowledge-graph
nodes and edges, and the finding fields of its ``findings/FIND-NNN.md`` frontmatter
(verification_status, verification_rationale, result_kind, report_status, evidence). Its
Neo4j store, partitions and tool names are dropped; two tables keep a later swap open.

Evidence is a list of kali_run ids, each checked against the server's own records (the kept
output and audit.jsonl), which the model cannot write: every id must be a run of THIS
engagement. A verdict (verified or false_positive) is a call that carries its own rationale
and at least one new id of a run that finished and started after the finding was recorded
and after its previous verdict, so a verdict never rests on an earlier one of the same
finding. A finding created with its verdict in one call cannot predate a run, so it may cite
any finished run of this engagement. Once a finding has a verdict, its result_kind and
rationale change only with a new verdict or a step back to unverified. Free-text claim
fields such as a title stay editable. Evidence is checked when cited; cleaning outputs/
later is not noticed.

The database lives in the engagement's workspace, so a new engagement name starts an empty
store and deleting that folder resets it.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

DB_NAME = "kg.sqlite"
DEFAULT_ENGAGEMENT = "default"
DEFAULT_LIMIT, MAX_LIMIT = 20, 200
MAX_LABEL = 200
# Arbitrary: room for a long rationale, small enough that one call cannot bloat the store.
MAX_PROPS_BYTES = 64 * 1024

VERIFICATION = ("verified", "false_positive", "unverified")
RESULT_KINDS = ("vulnerability", "negative_result", "observation")
REPORT_STATUS = ("draft", "complete")
VERDICTS = ("verified", "false_positive")
FINDING_FIELDS = ("verification_status", "verification_rationale", "result_kind", "report_status")
# What a run_state callable reports for a kali_run id, with the run's start time. Only RAN can back
# a verdict.
RAN, NOT_FINISHED, OTHER_ENGAGEMENT, MISSING = "ran", "did not finish", "not a run of this engagement", "not found"

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_KIND_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_FIND_RE = re.compile(r"^FIND-([0-9]+)$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    props TEXT NOT NULL DEFAULT '{}',
    ts INTEGER NOT NULL,
    -- Server-owned times that bound which runs a verdict may cite; never taken from props.
    created INTEGER NOT NULL,
    verdict_ts INTEGER,
    UNIQUE (kind, label)
);
CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY,
    src INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    dst INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rel TEXT NOT NULL,
    props TEXT NOT NULL DEFAULT '{}',
    ts INTEGER NOT NULL,
    UNIQUE (src, dst, rel)
);
CREATE INDEX IF NOT EXISTS edges_dst ON edges (dst);
"""


class StoreError(ValueError):
    """A call the store refuses; the message goes back to the model as the tool error."""


def engagement_slug(name: Any) -> str:
    """The folder name for an engagement. An empty name is the default engagement."""
    if name is None:
        raise StoreError("the engagement scope file is unreadable; fix it before using kg_add or kg_query")
    slug = str(name).strip().lower() or DEFAULT_ENGAGEMENT
    if not _SLUG_RE.match(slug):
        raise StoreError(f"engagement_name {name!r} must be 1-64 of a-z, 0-9, _ or -, starting with a letter or digit")
    return slug


def db_path(root: Path, slug: str) -> Path:
    return root / slug / DB_NAME


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Autocommit mode; writes take BEGIN IMMEDIATE themselves so FIND-NNN numbering cannot race.
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def _kind(value: Any, what: str) -> str:
    kind = value.strip().lower() if isinstance(value, str) else ""
    if not _KIND_RE.match(kind):
        raise StoreError(f"{what} {value!r} must be a short lowercase word (a-z, 0-9, _), e.g. host, service, finding")
    return kind


def _label(value: Any) -> str:
    label = value.strip() if isinstance(value, str) else ""
    if not label or len(label) > MAX_LABEL:
        raise StoreError(f"label must be 1-{MAX_LABEL} characters")
    try:
        label.encode()
    except UnicodeEncodeError:
        raise StoreError("label is not valid Unicode") from None
    return label


def _choice(props: dict, key: str, allowed: tuple[str, ...]) -> None:
    if key in props and props[key] not in allowed:
        raise StoreError(f"{key} must be one of {', '.join(allowed)}, not {props[key]!r}")


def _cited(new: dict, run_state: Callable[[str], tuple[str, int | None]]) -> dict[str, tuple[str, int | None]]:
    """{cited id: (state, start ts)}, looked up before the write lock is taken. Refuses an id
    that is not a run of this engagement."""
    if "evidence" not in new:
        return {}
    ids = new["evidence"]
    if ids is None:
        raise StoreError("evidence cannot be removed; record a later verdict with its own evidence instead")
    if isinstance(ids, str):
        ids = [ids]
    if not isinstance(ids, list) or not all(isinstance(i, str) and i.strip() for i in ids):
        raise StoreError("evidence must be a list of kali_run ids")
    cited = {i: run_state(i) for i in dict.fromkeys(i.strip() for i in ids)}
    bad = [f"{i} ({state})" for i, (state, _) in cited.items() if state not in (RAN, NOT_FINISHED)]
    if bad:
        raise StoreError(f"evidence must be kali_run ids of this engagement: {', '.join(bad)}; "
                         "cite the id line a kali_run reply starts with")
    return cited


def _merge(old: dict, new: dict, fresh: list[str]) -> dict:
    """Shallow merge; a null value removes the key. Evidence only grows: new ids are appended,
    because a later verdict must not erase what an earlier one rested on."""
    merged = dict(old)
    for key, value in new.items():
        if key == "evidence":
            continue
        if value is None:
            if key in ("verification_status", "report_status", "verification_rationale"):
                raise StoreError(f"{key} cannot be removed; set one of its values")
            merged.pop(key, None)
        else:
            merged[key] = value
    if fresh:
        merged["evidence"] = list(old.get("evidence") or []) + fresh
    return merged


def _check_finding(new: dict, old: dict, merged: dict, ran: list[str]) -> None:
    """Field values on the merged node; the verdict rules on this call alone."""
    _choice(merged, "verification_status", VERIFICATION)
    _choice(merged, "result_kind", RESULT_KINDS)
    _choice(merged, "report_status", REPORT_STATUS)
    rationale = merged.get("verification_rationale")
    if rationale is not None and not isinstance(rationale, str):
        raise StoreError("verification_rationale must be text")
    verdict = new.get("verification_status")
    if verdict in VERDICTS:
        if not isinstance(new.get("verification_rationale"), str) or not new["verification_rationale"].strip():
            raise StoreError(f"setting verification_status {verdict} needs a verification_rationale in the same call")
        if not ran:
            raise StoreError(f"setting verification_status {verdict} needs at least one new evidence id in the "
                             "same call, of a kali_run that finished and started after the finding was recorded "
                             "and after its last verdict")
    elif (old.get("verification_status") in VERDICTS and "verification_status" not in new
          and any(key in new for key in ("result_kind", "verification_rationale"))):
        raise StoreError("result_kind and verification_rationale of a verified or false_positive finding change "
                         "only with a new verdict in the same call, or with verification_status unverified")


def _next_finding_label(conn: sqlite3.Connection) -> str:
    numbers = [int(m.group(1)) for (label,) in conn.execute("SELECT label FROM nodes WHERE kind = 'finding'")
               if (m := _FIND_RE.match(label))]
    return f"FIND-{max(numbers, default=0) + 1:03d}"


def add(conn: sqlite3.Connection, kind: Any, label: Any, props: Any, links: Any,
        run_state: Callable[[str], tuple[str, int | None]]) -> tuple[dict, bool]:
    """Add a node, or merge props into the existing node of the same kind and label, and link
    it to existing nodes. All or nothing. Returns (node, created)."""
    kind = _kind(kind, "kind")
    if props is None:
        props = {}
    if not isinstance(props, dict):
        raise StoreError("props must be an object")
    if kind != "finding" and any(key in props for key in FINDING_FIELDS):
        raise StoreError(f"{', '.join(FINDING_FIELDS)} belong on kind finding")
    if links is None:
        links = []
    if not isinstance(links, list) or not all(isinstance(link, dict) for link in links):
        raise StoreError("links must be a list of {rel, kind, label}")
    cited = _cited(props, run_state)
    now = int(time.time())
    conn.execute("BEGIN IMMEDIATE")
    try:
        if kind == "finding" and (label is None or label == ""):
            label = _next_finding_label(conn)
        label = _label(label)
        row = conn.execute("SELECT id, props, created, verdict_ts FROM nodes WHERE kind = ? AND label = ?",
                           (kind, label)).fetchone()
        created = row is None
        old = {} if created else json.loads(row["props"])
        if created and kind == "finding":
            old = {"verification_status": "unverified", "report_status": "draft"}
        fresh = [i for i in cited if i not in (old.get("evidence") or [])]
        # A run that started before the finding existed, or before its last verdict, cannot back a new one.
        floor = 0 if created else max(row["created"], row["verdict_ts"] or 0)
        ran = [i for i in fresh if cited[i][0] == RAN and (cited[i][1] or 0) >= floor]
        merged = _merge(old, props, fresh)
        verdict_ts = None if created else row["verdict_ts"]
        if kind == "finding":
            _check_finding(props, old, merged, ran)
            if props.get("verification_status") in VERDICTS:
                verdict_ts = now
        text = _json(merged)
        if len(text.encode()) > MAX_PROPS_BYTES:
            raise StoreError(f"props are over {MAX_PROPS_BYTES} bytes; keep long output in kali_run and cite its id")
        if created:
            node_id = conn.execute("INSERT INTO nodes (kind, label, props, ts, created, verdict_ts) "
                                   "VALUES (?, ?, ?, ?, ?, ?)", (kind, label, text, now, now, verdict_ts)).lastrowid
        else:
            node_id = row["id"]
            conn.execute("UPDATE nodes SET props = ?, ts = ?, verdict_ts = ? WHERE id = ?",
                         (text, now, verdict_ts, node_id))
        for link in links:
            rel = _kind(link.get("rel"), "link rel")
            target_kind, target_label = _kind(link.get("kind"), "link kind"), _label(link.get("label"))
            target = conn.execute("SELECT id FROM nodes WHERE kind = ? AND label = ?",
                                  (target_kind, target_label)).fetchone()
            if target is None:
                raise StoreError(f"link target {target_kind} {target_label!r} does not exist; add it first")
            if target["id"] == node_id:
                raise StoreError("a node cannot link to itself")
            edge_props = link.get("props") or {}
            if not isinstance(edge_props, dict):
                raise StoreError("link props must be an object")
            conn.execute("INSERT INTO edges (src, dst, rel, props, ts) VALUES (?, ?, ?, ?, ?) "
                         "ON CONFLICT (src, dst, rel) DO UPDATE SET props = excluded.props, ts = excluded.ts",
                         (node_id, target["id"], rel, _json(edge_props), now))
        conn.execute("COMMIT")
    except BaseException:
        # SQLite may already have rolled back by itself (disk full); keep the original error.
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    return _node(conn, conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()), created


def _json(value: dict) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
        text.encode()
    except UnicodeEncodeError:
        raise StoreError("props hold text that is not valid Unicode") from None
    except ValueError:
        raise StoreError("props cannot hold NaN or Infinity") from None
    return text


def _node(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    links = [{"rel": r["rel"], "dir": "out", "kind": r["kind"], "label": r["label"]} for r in conn.execute(
        "SELECT e.rel, n.kind, n.label FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? ORDER BY e.id",
        (row["id"],))]
    links += [{"rel": r["rel"], "dir": "in", "kind": r["kind"], "label": r["label"]} for r in conn.execute(
        "SELECT e.rel, n.kind, n.label FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? ORDER BY e.id",
        (row["id"],))]
    return {"id": row["id"], "kind": row["kind"], "label": row["label"], "props": json.loads(row["props"]),
            "ts": row["ts"], "links": links}


def query(conn: sqlite3.Connection, kind: Any = None, label: Any = None, verification_status: Any = None,
          contains: Any = None, limit: Any = None) -> tuple[list[dict], int]:
    """Nodes matching every given filter, newest first. Returns (nodes, total matching)."""
    where, params = [], []
    if kind:
        where.append("kind = ?")
        params.append(_kind(kind, "kind"))
    if label:
        where.append("label = ?")
        params.append(_label(label))
    if verification_status:
        if verification_status not in VERIFICATION:
            raise StoreError(f"verification_status must be one of {', '.join(VERIFICATION)}")
        where.append("kind = 'finding' AND json_extract(props, '$.verification_status') = ?")
        params.append(verification_status)
    if contains:
        where.append("instr(lower(label || ' ' || props), lower(?)) > 0")
        params.append(str(contains))
    try:
        limit = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    except (TypeError, ValueError, OverflowError):
        raise StoreError(f"limit must be a number from 1 to {MAX_LIMIT}") from None
    clause = f" WHERE {' AND '.join(where)}" if where else ""
    total = conn.execute(f"SELECT count(*) FROM nodes{clause}", params).fetchone()[0]
    rows = conn.execute(f"SELECT * FROM nodes{clause} ORDER BY ts DESC, id DESC LIMIT ?", [*params, limit])
    return [_node(conn, r) for r in rows.fetchall()], total

