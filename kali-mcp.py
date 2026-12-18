#!/usr/bin/env python3
"""MCP server (streamable HTTP, JSON replies) that runs commands in the Kali VM over SSH.

The one door from a model into the VM, shared by Open WebUI and goose. The SSH key stays on the
host, so a client can run commands but cannot take the key. Every call is logged, and full output
is kept on disk so a long result cannot fill the model's context.
"""

import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# scope_gate.py and findings_store.py sit beside this file; guarantee their directory is importable
# even when this module is loaded by path (as the tests do) rather than run as __main__.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_store  # noqa: E402
import scope_gate  # noqa: E402

# 8090 is also in create-webui, setup-webui.py, kali-vm, labcheck and labenv.py (goose's config); see .claude/FILEMAP.md.
HOST, PORT = "127.0.0.1", 8090
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"169.254.1.1:{PORT}"}
# engage mirrors CONFIG/DATA/ENGAGEMENTS/SCOPE_FILE below; keep them in step (see .claude/FILEMAP.md).
CONFIG = Path.home() / ".config/labtools"
DATA = Path.home() / ".local/share/kali-vm"
OUTPUTS = DATA / "outputs"
AUDIT = DATA / "audit.jsonl"
# One workspace per engagement, named by the scope file's engagement_name; holds the findings store.
ENGAGEMENTS = DATA / "engagements"
# Engagement scope. Absent => the scope gate is off (see scope_gate.load_scope). Read per call.
SCOPE_FILE = CONFIG / "engagement-scope.json"
SSH = ["ssh", "-p", "2222", "-i", str(CONFIG / "kali_ed25519"),
       "-o", f"UserKnownHostsFile={CONFIG / 'kali_known_hosts'}", "-o", "StrictHostKeyChecking=yes",
       "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "kali@127.0.0.1"]
# Derived: about 2,000 tokens at 3 chars per token, so 10 calls still fit a 32k context.
RESULT_CHARS = 6000
MAX_TIMEOUT = 900
# Arbitrary: far more than a model can read, small enough that a runaway command cannot fill the disk fast.
MAX_OUTPUT_BYTES = 50 * 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
SSH_FAILED = 255

# These tool "name" values are the lab's goose tool set. The role recipes in
# goose-profiles/*.yaml instruct the model to call them, and goose-profiles/
# check-profiles.py ALLOWED mirrors this set: rename a tool here and both go
# stale (see .claude/FILEMAP.md).
TOOLS = [
    {
        "name": "kali_run",
        "description": "Run a bash command in the Kali VM as user kali (passwordless sudo). By default the VM is online "
                       "with LAN reach, so commands can touch real systems. Check its network and adapters with ip "
                       "and iw. Returns exit code and output; long output is cut, read the rest with kali_output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Bash command to run"},
                "timeout_s": {"type": "integer", "description": f"Time limit in seconds, default 120, max {MAX_TIMEOUT}"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "kali_output",
        "description": "Read part of the full output of an earlier kali_run by its id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "The id kali_run returned"},
                "offset": {"type": "integer", "description": "Character position to start at, default 0"},
            },
            "required": ["id"],
        },
    },
    {
        "name": "kg_add",
        "description": "Record a host, service, credential, finding or other fact in this engagement's findings "
                       "store, or update the one with the same kind and label (props merge; null removes a key). "
                       "A finding gets the next FIND-NNN label when none is given and starts unverified unless the "
                       "call sets a verdict. Its props may set verification_status (verified, false_positive, "
                       "unverified), verification_rationale, result_kind (vulnerability, negative_result, "
                       "observation), report_status (draft, complete) and evidence: a list of kali_run ids of this "
                       "engagement, which only grows. A call that sets verified or false_positive must carry its own "
                       "rationale and at least one new evidence id of a kali_run that finished and started after the "
                       "finding was recorded and after its last verdict (a finding created in the same call may cite "
                       "any finished run). After a verdict, result_kind and the rationale change only with a new "
                       "verdict or verification_status unverified. Those fields belong only on kind finding.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string",
                         "description": "Lowercase word: host, service, endpoint, credential, finding, note"},
                "label": {"type": "string", "description": "Name unique within the kind, e.g. juice-shop or FIND-001"},
                "props": {"type": "object", "description": "Facts about it; for a finding the fields above"},
                "links": {"type": "array", "description": "Edges from this node to nodes that already exist",
                          "items": {"type": "object", "properties": {
                              "rel": {"type": "string", "description": "e.g. affects, runs_on, found_on"},
                              "kind": {"type": "string"}, "label": {"type": "string"},
                              "props": {"type": "object", "description": "Facts about the edge"}},
                              "required": ["rel", "kind", "label"]}},
            },
            "required": ["kind"],
        },
    },
    {
        "name": "kg_query",
        "description": "Read nodes from this engagement's findings store with their links, newest first. Every "
                       "filter is optional and they combine.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "label": {"type": "string", "description": "Exact label"},
                "verification_status": {"type": "string", "enum": list(findings_store.VERIFICATION)},
                "contains": {"type": "string", "description": "Text to find in the label or props"},
                "limit": {"type": "integer", "description": f"Default {findings_store.DEFAULT_LIMIT}, "
                                                           f"max {findings_store.MAX_LIMIT}"},
            },
        },
    },
]


# The record format is parsed by `kali-vm log` (tool == "kali_run" with "exit") and read by _run_state
# for evidence; see .claude/FILEMAP.md.
def audit(entry):
    line = json.dumps({"ts": int(time.time()), **entry})
    # A model can send 1e999 or NaN; keep every line strict JSON by writing them as strings.
    line = json.dumps(json.loads(line, parse_constant=str))
    with AUDIT.open("a") as f:
        f.write(line + "\n")


def clip(text):
    if len(text) <= RESULT_CHARS:
        return text, False
    half = RESULT_CHARS // 2
    return f"{text[:half]}\n[... {len(text) - RESULT_CHARS} chars cut ...]\n{text[-half:]}", True


def kali_run(args):
    command = args["command"]
    timeout = max(1, min(int(args.get("timeout_s") or 120), MAX_TIMEOUT))
    run_id = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    # Scope gate: refuse an off-scope target BEFORE any ssh dispatch, as a distinct audited
    # result (never a start+run). Defense-in-depth over the VM network isolation, not a sandbox.
    scope = scope_gate.load_scope(SCOPE_FILE)
    try:
        engagement = _engagement(scope)
    except findings_store.StoreError:
        engagement = None
    decision = scope_gate.check_command(command, scope)
    if not decision.allow:
        audit({"id": run_id, "tool": "kali_run", "engagement": engagement, "event": "refused", "command": command,
               "reason_code": decision.reason_code, "reason_detail": decision.reason_detail,
               "matched": list(decision.matched_targets)})
        head = (f"id: {run_id}\nREFUSED ({decision.reason_code}): {decision.reason_detail}\n"
                f"Target outside the engagement scope. Edit {SCOPE_FILE} or pick an in-scope "
                f"target. Nothing ran.\n---\n")
        return head, True
    started = time.time()
    # Logged before it runs, so a command that takes the server down is still on record.
    # The engagement on the start record is what lets kg_add accept this run as evidence.
    audit({"id": run_id, "tool": "kali_run", "engagement": engagement, "event": "start", "command": command})
    OUTPUTS.mkdir(parents=True, exist_ok=True)
    path = OUTPUTS / f"{run_id}.txt"
    timed_out = over_limit = False
    # Output goes straight to disk: a command printing without end must not fill the host's memory.
    # stdin closed so a command waiting for input fails instead of hanging until the limit.
    with path.open("wb") as sink:
        proc = subprocess.Popen(SSH + ["--", "bash", "-lc", _quote(command)], stdin=subprocess.DEVNULL,
                                stdout=sink, stderr=subprocess.STDOUT)
        while proc.poll() is None:
            timed_out = time.time() - started > timeout
            over_limit = path.stat().st_size > MAX_OUTPUT_BYTES
            if timed_out or over_limit:
                proc.kill()
                break
            time.sleep(0.05)
        proc.wait()
    code = None if timed_out or over_limit else proc.returncode
    output = path.read_text(errors="replace")
    audit({"id": run_id, "tool": "kali_run", "engagement": engagement, "command": command, "exit": code,
           "timed_out": timed_out,
           "output_limit": over_limit, "seconds": round(time.time() - started, 1), "chars": len(output)})
    shown, cut = clip(output)
    if over_limit:
        status = f"OUTPUT LIMIT: stopped at {MAX_OUTPUT_BYTES} bytes; the command may still be running in the VM"
    elif timed_out:
        status = f"TIMED OUT after {timeout} s; the command may still be running in the VM"
    elif code == SSH_FAILED:
        status = "VM UNREACHABLE or command exited 255: the command may not have run"
    else:
        status = f"exit code {code}"
    head = f"id: {run_id}\n{status}\ntotal chars: {len(output)}{' (cut, use kali_output)' if cut else ''}\n---\n"
    return head + shown, code != 0


def _run_kept(run_id):
    return "/" not in run_id and (OUTPUTS / f"{run_id}.txt").is_file()


def kali_output(args):
    run_id = str(args["id"])
    if not _run_kept(run_id):
        return f"no output with id {run_id}", True
    text = (OUTPUTS / f"{run_id}.txt").read_text(errors="replace")
    offset = max(0, int(args.get("offset") or 0))
    part = text[offset:offset + RESULT_CHARS]
    audit({"id": run_id, "tool": "kali_output", "offset": offset})
    return f"chars {offset}-{offset + len(part)} of {len(text)}\n---\n{part}", False


def _engagement(scope):
    """The slug of the engagement the scope file names; no file is the default engagement."""
    return findings_store.engagement_slug("" if scope is None else scope.engagement_name)


def _store():
    """(engagement slug, connection) for the engagement the scope file names, read per call."""
    slug = _engagement(scope_gate.load_scope(SCOPE_FILE))
    return slug, closing(findings_store.connect(findings_store.db_path(ENGAGEMENTS, slug)))


def _run_state(run_id, slug):
    """(state, start ts) that audit.jsonl gives a kali_run id cited as evidence (findings_store.RAN etc.)."""
    if not _run_kept(run_id):
        return findings_store.MISSING, None
    start = end = None
    with AUDIT.open() as f:
        for line in f:
            if run_id not in line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:  # a line another thread is still writing
                continue
            if entry.get("id") != run_id or entry.get("tool") != "kali_run":
                continue
            if entry.get("event") == "start":
                start = entry
            elif "exit" in entry:
                end = entry
    if start is None or start.get("engagement") != slug:
        return findings_store.OTHER_ENGAGEMENT, None
    if end is None or end["exit"] in (None, SSH_FAILED):
        return findings_store.NOT_FINISHED, start["ts"]
    return findings_store.RAN, start["ts"]


def kg_add(args):
    entry = {"tool": "kg_add", "kind": args.get("kind"), "label": args.get("label"), "props": args.get("props"),
             "links": args.get("links")}
    try:
        slug, store = _store()
        entry["engagement"] = slug
        with store as conn:
            node, created = findings_store.add(conn, args.get("kind"), args.get("label"), args.get("props"),
                                               args.get("links"), lambda run_id: _run_state(run_id, slug))
    except findings_store.StoreError as e:
        audit({**entry, "error": str(e)})
        return f"not recorded: {e}", True
    except Exception as e:
        audit({**entry, "error": f"{type(e).__name__}: {e}"})
        raise
    audit({**entry, "node": node["id"], "label": node["label"], "created": created})
    head = f"{'added' if created else 'updated'} {node['kind']} {node['label']} in engagement {slug}\n---\n"
    return head + json.dumps(node, indent=1, ensure_ascii=False), False


def kg_query(args):
    filters = {k: args.get(k) for k in ("kind", "label", "verification_status", "contains", "limit") if args.get(k)}
    try:
        slug, store = _store()
        with store as conn:
            nodes, total = findings_store.query(conn, **filters)
    except findings_store.StoreError as e:
        audit({"tool": "kg_query", "filters": filters, "error": str(e)})
        return f"query failed: {e}", True
    except Exception as e:
        audit({"tool": "kg_query", "filters": filters, "error": f"{type(e).__name__}: {e}"})
        raise
    audit({"tool": "kg_query", "engagement": slug, "filters": filters, "count": len(nodes)})
    shown, cut = clip(json.dumps(nodes, indent=1, ensure_ascii=False))
    head = (f"engagement {slug}: {total} matching, showing {len(nodes)}"
            f"{' (cut, narrow with kind, label or limit)' if cut else ''}\n---\n")
    return head + shown, False


def _quote(command):
    return "'" + command.replace("'", "'\\''") + "'"


HANDLERS = {"kali_run": kali_run, "kali_output": kali_output, "kg_add": kg_add, "kg_query": kg_query}


def rpc(method, params):
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}}, "serverInfo": {"name": "kali", "version": "1.0.0"}}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        handler = HANDLERS.get(params.get("name"))
        if not handler:
            raise LookupError(f"unknown tool {params.get('name')}")
        try:
            text, is_error = handler(params.get("arguments") or {})
        except Exception as e:
            text, is_error = f"tool failed: {type(e).__name__}: {e}", True
        return {"content": [{"type": "text", "text": text}], "isError": is_error}
    raise LookupError(f"unknown method {method}")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30
    token = ""

    def log_message(self, *args):
        pass

    def reply(self, code, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        # Host and Origin stop a web page in the owner's browser reaching this server by DNS rebinding.
        if self.headers.get("Host") not in ALLOWED_HOSTS or self.headers.get("Origin"):
            self.close_connection = True
            self.reply(403, {"error": "forbidden"})
            return False
        sent = self.headers.get("Authorization", "").encode()
        if not hmac.compare_digest(sent, f"Bearer {self.token}".encode()):
            self.close_connection = True
            self.reply(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        if self.allowed():
            self.reply(405, {"error": "this server sends no event stream"})

    def do_DELETE(self):
        if self.allowed():
            self.reply(405, {"error": "sessions are not used"})

    def do_POST(self):
        # Checked before the body is read, so an unauthorized client cannot make the server hold anything.
        if not self.allowed():
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_REQUEST_BYTES:
            self.close_connection = True
            self.reply(413, {"error": "bad length"})
            return
        raw = self.rfile.read(length)
        if self.path != "/mcp":
            self.reply(404, {"error": "not found"})
            return
        try:
            message = json.loads(raw)
        except ValueError:
            self.reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            return
        if not isinstance(message, dict) or not isinstance(message.get("params") or {}, dict):
            self.reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
            return
        if "id" not in message:
            self.reply(202)
            return
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        try:
            reply["result"] = rpc(message.get("method"), message.get("params") or {})
        except (LookupError, TypeError) as e:
            reply["error"] = {"code": -32601, "message": str(e)}
        self.reply(200, reply)


def main():
    Handler.token = (CONFIG / "kali-mcp-token").read_text().strip()
    if not Handler.token:
        raise SystemExit("empty token file")
    DATA.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
