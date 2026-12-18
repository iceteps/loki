#!/usr/bin/env python3
"""Tests kali-mcp over real HTTP against a fake ssh, no VM. Run: python3 test_kali_mcp.py"""

import http.client
import importlib.util
import json
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

spec = importlib.util.spec_from_file_location("kali_mcp", Path(__file__).with_name("kali-mcp.py"))
mcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mcp)

tmp = Path(tempfile.mkdtemp())
fake = tmp / "fake-ssh"
fake.write_text('#!/bin/sh\nshift\nexec sh -c "$*"\n')
fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
mcp.SSH = [str(fake)]
mcp.DATA, mcp.OUTPUTS, mcp.AUDIT = tmp, tmp / "outputs", tmp / "audit.jsonl"
# Point the scope gate at a temp path that does not exist, so the gate is OFF for the server
# tests below (a real ~/.config/labtools/engagement-scope.json must not leak in). Scope tests
# set their own file.
mcp.SCOPE_FILE = tmp / "engagement-scope.json"
mcp.ENGAGEMENTS = tmp / "engagements"
mcp.Handler.token = "secret"

import findings_store  # noqa: E402  the modules kali-mcp imports; tested directly here too
import scope_gate  # noqa: E402


class HttpBase:
    """HTTP fixture + helpers; mixed into each concrete TestCase so each gets its own server."""

    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), mcp.Handler)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def post(self, payload, host="127.0.0.1:8090", token="secret", origin=None, path="/mcp"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"Host": host, "Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        if origin:
            headers["Origin"] = origin
        c.request("POST", path, json.dumps(payload), headers)
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, json.loads(body) if body else None

    def call(self, name, **arguments):
        _, reply = self.post({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": name, "arguments": arguments}})
        return reply["result"]["content"][0]["text"], reply["result"]["isError"]


class Server(HttpBase, unittest.TestCase):
    def test_refuses_wrong_token_host_and_any_origin(self):
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        self.assertEqual(self.post(msg, token="wrong")[0], 401)
        self.assertEqual(self.post(msg, host="evil.example:8090")[0], 403)
        self.assertEqual(self.post(msg, origin="http://localhost:3000")[0], 403)
        self.assertEqual(self.post(msg)[0], 200)

    def test_handshake_and_notification(self):
        _, reply = self.post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                   "params": {"protocolVersion": "2025-03-26"}})
        self.assertEqual(reply["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})[0], 202)

    def test_success_failure_and_unreachable_are_distinct(self):
        text, err = self.call("kali_run", command="echo hi")
        self.assertIn("exit code 0", text)
        self.assertIn("hi", text)
        self.assertFalse(err)
        text, err = self.call("kali_run", command="exit 3")
        self.assertIn("exit code 3", text)
        self.assertTrue(err)
        text, err = self.call("kali_run", command="exit 255")
        self.assertIn("UNREACHABLE", text)
        self.assertTrue(err)

    def test_quotes_survive(self):
        text, _ = self.call("kali_run", command="echo 'a b'; echo \"$((1+1))\"")
        self.assertIn("a b\n2", text)

    def test_timeout_is_reported_as_failure(self):
        text, err = self.call("kali_run", command="sleep 20", timeout_s=1)
        self.assertIn("TIMED OUT", text)
        self.assertTrue(err)

    def test_long_output_is_cut_and_fully_readable(self):
        text, _ = self.call("kali_run", command="python3 -c \"print('x'*20000, end='')\"")
        self.assertIn("chars cut", text)
        self.assertLess(len(text), mcp.RESULT_CHARS + 200)
        run_id = text.split("\n")[0].split(" ")[1]
        part, err = self.call("kali_output", id=run_id, offset=19990)
        self.assertFalse(err)
        self.assertTrue(part.endswith("x" * 10))

    def test_output_id_cannot_leave_the_folder(self):
        (tmp / "secret.txt").write_text("top secret")
        text, err = self.call("kali_output", id="../secret")
        self.assertTrue(err)
        self.assertNotIn("top secret", text)

    def test_runaway_output_is_stopped_and_audited(self):
        old, mcp.MAX_OUTPUT_BYTES = mcp.MAX_OUTPUT_BYTES, 100000
        try:
            text, err = self.call("kali_run", command="yes", timeout_s=20)
        finally:
            mcp.MAX_OUTPUT_BYTES = old
        self.assertIn("OUTPUT LIMIT", text)
        self.assertTrue(err)
        entries = [json.loads(x) for x in mcp.AUDIT.read_text().splitlines()]
        self.assertTrue(any(e.get("command") == "yes" and e.get("event") == "start" for e in entries))
        self.assertTrue(any(e.get("command") == "yes" and e.get("output_limit") for e in entries))

    def test_stdin_is_closed(self):
        text, err = self.call("kali_run", command="cat; echo finished", timeout_s=5)
        self.assertIn("finished", text)
        self.assertFalse(err)

    def test_non_ascii_token_is_refused_not_crashed(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest("POST", "/mcp", skip_host=True)
        c.putheader("Host", "127.0.0.1:8090")
        c.putheader("Authorization", "Bearer \u00e9".encode("latin-1"))
        c.putheader("Content-Length", "0")
        c.endheaders()
        self.assertEqual(c.getresponse().status, 401)
        c.close()

    def test_bad_length_and_shapes_get_a_reply(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest("POST", "/mcp", skip_host=True)
        c.putheader("Host", "127.0.0.1:8090")
        c.putheader("Authorization", "Bearer secret")
        c.putheader("Content-Length", "99999999999")
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)
        c.close()
        for shape in (5, None, "id", [], {"id": 1, "method": "tools/call", "params": [1]}):
            self.assertEqual(self.post(shape)[0], 400, shape)
        status, reply = self.post({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": ["x"]}})
        self.assertEqual(status, 200)
        self.assertIn("error", reply)
        text, err = self.call("kali_run", command=5)
        self.assertTrue(err)

    def test_missing_argument_is_a_tool_error(self):
        text, err = self.call("kali_run")
        self.assertTrue(err)
        self.assertIn("KeyError", text)

    def test_every_run_is_audited(self):
        self.call("kali_run", command="echo audited-marker")
        entries = [json.loads(x) for x in mcp.AUDIT.read_text().splitlines()]
        self.assertTrue(any(e.get("command") == "echo audited-marker" and e.get("exit") == 0 for e in entries))


class ScopeNormalize(unittest.TestCase):
    """Single-target normalization, from Decepticon's shared roe-target-vectors.json subset."""

    def test_normalization_vectors(self):
        cases = {
            "elice.io": "elice.io",
            "https://elice.io/login?x=1": "elice.io",
            "//elice.io/path": "elice.io",
            "10.0.0.5/24": "10.0.0.0/24",
            "git@github.com:org/repo.git": "github.com",
            "elice.io:8443": "elice.io",
            "[2001:db8::1]:8443": "2001:db8::1",
            "2001:db8::1": "2001:db8::1",
            "ELICE.io.": "elice.io",
            "App.ELICE.io": "app.elice.io",
            "*.elice.io": "*.elice.io",
        }
        for raw, expected in cases.items():
            self.assertEqual(scope_gate.normalize_scope_target(raw), expected, raw)

    def test_embedded_lists_split(self):
        self.assertEqual(
            [scope_gate.normalize_scope_target(x)
             for x in scope_gate.split_scope_targets(["elice.io, api.elice.io",
                                                       "lms.elice.io redash.elice.io"])],
            ["elice.io", "api.elice.io", "lms.elice.io", "redash.elice.io"])


class ScopeExtract(unittest.TestCase):
    def test_extracts_network_targets(self):
        self.assertEqual(scope_gate.extract_targets("curl https://evil.com/x"), ["evil.com"])
        self.assertEqual(scope_gate.extract_targets("nmap -p80 10.0.1.0/24"), ["10.0.1.0/24"])
        self.assertEqual(scope_gate.extract_targets("nc 10.0.0.5 4444"), ["10.0.0.5"])
        self.assertEqual(scope_gate.extract_targets("ssh op@host.example:2222"), ["host.example"])
        self.assertIn("app.acme.com", scope_gate.extract_targets("curl --url=https://app.acme.com"))

    def test_bare_host_only_for_network_tools(self):
        # A network tool reaches for a bare hostname; an ordinary command's dotted arg does not.
        self.assertEqual(scope_gate.extract_targets("nmap juice-shop.local"), ["juice-shop.local"])
        self.assertEqual(scope_gate.extract_targets("cat report.txt"), [])
        self.assertEqual(scope_gate.extract_targets("ls foo.bar"), [])
        # Literal IPs/URLs are caught regardless of the program.
        self.assertEqual(scope_gate.extract_targets("cat http://10.0.0.9/a"), ["10.0.0.9"])

    def test_wrappers_unwrapped(self):
        self.assertEqual(scope_gate.extract_targets("sudo nmap target.example"), ["target.example"])
        self.assertEqual(scope_gate.extract_targets("timeout 60 curl http://a.example"), ["a.example"])

    def test_no_target_commands(self):
        for cmd in ("whoami", "id", "uname -a", "ip a", "ls -la /tmp"):
            self.assertEqual(scope_gate.extract_targets(cmd), [], cmd)

    def test_schemeless_host_with_path_is_caught(self):
        # Review blocker 1: `curl evil.com/admin` is the most ordinary schemeless use and must
        # not evade the gate. IP-literal-with-path is caught tool-independently.
        self.assertEqual(scope_gate.extract_targets("curl evil.com/admin"), ["evil.com"])
        self.assertEqual(scope_gate.extract_targets("wget evil.com/payload.sh"), ["evil.com"])
        self.assertEqual(scope_gate.extract_targets("curl evil.com/"), ["evil.com"])
        self.assertEqual(scope_gate.extract_targets("curl evil.com:80/path"), ["evil.com"])
        self.assertEqual(scope_gate.extract_targets("curl 10.0.0.9/admin"), ["10.0.0.9"])
        self.assertEqual(scope_gate.extract_targets("curl 10.0.0.9:8080/x"), ["10.0.0.9"])

    def test_filename_args_are_not_hosts(self):
        # Review should 2: a dotted filename argument must not be refused as an off-scope host.
        self.assertEqual(scope_gate.extract_targets("curl -o out.html http://juice-shop/"),
                         ["juice-shop"])
        self.assertEqual(scope_gate.extract_targets("nmap -iL targets.txt 10.0.1.5"), ["10.0.1.5"])
        self.assertEqual(
            scope_gate.extract_targets("wget --output-document=report.html http://juice-shop/"),
            ["juice-shop"])
        self.assertEqual(scope_gate.extract_targets("ffuf -w wordlist.txt -u http://juice-shop/FUZZ"),
                         ["juice-shop"])
        self.assertEqual(scope_gate.extract_targets("sqlmap -r request.txt --batch"), [])

    def test_tld_hosts_not_dropped_by_ext_filter(self):
        # Re-review blocker: an off-scope host whose TLD doubles as a file extension must still
        # be extracted (fails open otherwise). The ext set must stay TLD-free.
        self.assertEqual(scope_gate.extract_targets("curl evil.pl"), ["evil.pl"])
        self.assertEqual(scope_gate.extract_targets("curl evil.py"), ["evil.py"])
        self.assertEqual(scope_gate.extract_targets("wget evil.zip/x"), ["evil.zip"])
        self.assertEqual(scope_gate.extract_targets("curl target.sh"), ["target.sh"])
        self.assertEqual(scope_gate.extract_targets("curl victim.md"), ["victim.md"])
        # Known public TLDs must stay OUT of the file-extension set (fails open otherwise).
        for tld in ("md", "sh", "py", "pl", "so", "pub", "zip", "io", "dev", "app", "mov", "box"):
            self.assertNotIn(tld, scope_gate._NON_HOST_EXTS, f".{tld} is a TLD, not a file ext")

    def test_word_colon_number_is_not_host_port(self):
        # Review should 3: "word:number" text must not be mistaken for host:port.
        self.assertEqual(scope_gate.extract_targets("grep ERROR:500 app.log"), [])
        self.assertEqual(scope_gate.extract_targets("echo 12:30"), [])
        # Real endpoints still extracted.
        self.assertEqual(scope_gate.extract_targets("nc 10.0.0.5:4444"), ["10.0.0.5"])
        self.assertEqual(scope_gate.extract_targets("curl host.example:8080/x"), ["host.example"])

    def test_nested_shell_is_a_documented_gap(self):
        # Review should 4: a nested shell wrapper is NOT unwrapped (documented limitation). This
        # pins the known behavior so a future change that closes it updates this test knowingly.
        self.assertEqual(scope_gate.extract_targets("bash -lc 'curl http://evil.com'"), [])


class ScopeEvaluate(unittest.TestCase):
    def scope(self, **d):
        return scope_gate.Scope.from_dict(d)

    def test_in_scope_allowlist_and_refusal(self):
        s = self.scope(in_scope=[{"target": "juice-shop"}, {"target": "172.19.0.5"}])
        self.assertTrue(scope_gate.evaluate_target("juice-shop", s).allow)
        self.assertTrue(scope_gate.evaluate_target("172.19.0.5", s).allow)
        d = scope_gate.evaluate_target("evil.com", s)
        self.assertFalse(d.allow)
        self.assertEqual(d.reason_code, "NOT_IN_SCOPE")

    def test_out_of_scope_denylist_wins(self):
        s = self.scope(in_scope=["*.acme.com"], out_of_scope=["mail.acme.com"])
        self.assertTrue(scope_gate.evaluate_target("app.acme.com", s).allow)
        d = scope_gate.evaluate_target("mail.acme.com", s)
        self.assertFalse(d.allow)
        self.assertEqual(d.reason_code, "OUT_OF_SCOPE")

    def test_wildcard_does_not_grant_apex_or_descendant(self):
        s = self.scope(in_scope=["*.acme.com"])
        self.assertTrue(scope_gate.evaluate_target("app.acme.com", s).allow)
        self.assertFalse(scope_gate.evaluate_target("acme.com", s).allow)
        self.assertFalse(scope_gate.evaluate_target("a.b.acme.com", s).allow)

    def test_cidr_target_must_be_subnet_of_in_scope(self):
        s = self.scope(in_scope=["10.0.1.0/24"])
        self.assertTrue(scope_gate.evaluate_target("10.0.1.0/24", s).allow)
        self.assertTrue(scope_gate.evaluate_target("10.0.1.128/25", s).allow)
        self.assertTrue(scope_gate.evaluate_target("10.0.1.5", s).allow)
        self.assertFalse(scope_gate.evaluate_target("10.0.0.0/16", s).allow)  # wider than allowed

    def test_cidr_target_refused_when_it_overlaps_out_of_scope(self):
        s = self.scope(in_scope=["10.0.0.0/16"], out_of_scope=["10.0.2.0/24"])
        d = scope_gate.evaluate_target("10.0.2.0/25", s)
        self.assertFalse(d.allow)
        self.assertEqual(d.reason_code, "OUT_OF_SCOPE")

    def test_forbidden_cloud_metadata_default_and_trailing_dot(self):
        s = self.scope(in_scope=["0.0.0.0/0"])  # would otherwise allow everything v4
        self.assertFalse(scope_gate.evaluate_target("169.254.169.254", s).allow)
        # Trailing-dot FQDN form must not slip past the deny check.
        self.assertFalse(scope_gate.evaluate_target("169.254.169.254.", s).allow)
        # A range covering the metadata IP is refused too (overlap).
        self.assertFalse(scope_gate.evaluate_target("169.254.0.0/16", s).allow)

    def test_sensitive_tld_default_deny_and_optout(self):
        s = self.scope(in_scope=["*.example.gov"])
        d = scope_gate.evaluate_target("agency.example.gov", s)
        self.assertFalse(d.allow)
        self.assertEqual(d.reason_code, "SENSITIVE_TLD")
        s2 = self.scope(in_scope=["*.example.gov"], allow_sensitive_tlds=True)
        self.assertTrue(scope_gate.evaluate_target("agency.example.gov", s2).allow)

    def test_empty_in_scope_allows_but_deny_checks_still_apply(self):
        s = self.scope(out_of_scope=["blocked.example"])
        self.assertTrue(scope_gate.evaluate_target("anything.example", s).allow)
        self.assertFalse(scope_gate.evaluate_target("blocked.example", s).allow)
        self.assertFalse(scope_gate.evaluate_target("169.254.169.254", s).allow)


class ScopeLoadAndCheck(unittest.TestCase):
    def write(self, obj):
        p = tmp / "scope-test.json"
        p.write_text(json.dumps(obj) if not isinstance(obj, str) else obj)
        return p

    def test_absent_file_is_gate_off(self):
        self.assertIsNone(scope_gate.load_scope(tmp / "does-not-exist.json"))
        self.assertTrue(scope_gate.check_command("curl https://anything.example",
                                                 scope_gate.load_scope(tmp / "nope.json")).allow)

    def test_malformed_file_is_fail_closed(self):
        s = scope_gate.load_scope(self.write("{ not json"))
        self.assertIsNotNone(s)
        d = scope_gate.check_command("curl https://anything.example", s)
        self.assertFalse(d.allow)  # deny-all, not silently default-allow

    def test_check_command_allows_commands_with_no_target(self):
        s = scope_gate.load_scope(self.write({"in_scope": [{"target": "juice-shop"}]}))
        self.assertTrue(scope_gate.check_command("whoami", s).allow)
        self.assertTrue(scope_gate.check_command("nmap juice-shop", s).allow)
        self.assertFalse(scope_gate.check_command("nmap evil.com", s).allow)

    def test_any_off_scope_target_refuses_whole_command(self):
        s = scope_gate.load_scope(self.write({"in_scope": [{"target": "juice-shop"}]}))
        d = scope_gate.check_command("curl http://juice-shop && curl http://evil.com", s)
        self.assertFalse(d.allow)


class ScopeGateOverHttp(HttpBase, unittest.TestCase):
    """The gate seen through the real kali_run path, with the fake ssh."""

    def setUp(self):
        self.scope_path = tmp / "engagement-scope.json"
        mcp.SCOPE_FILE = self.scope_path

    def tearDown(self):
        if self.scope_path.exists():
            self.scope_path.unlink()
        mcp.SCOPE_FILE = tmp / "engagement-scope.json"

    def test_in_scope_runs_off_scope_refused_and_audited(self):
        self.scope_path.write_text(json.dumps({"in_scope": [{"target": "juice-shop"}]}))
        # In scope: runs through the fake ssh.
        text, err = self.call("kali_run", command="echo via juice-shop; true # juice-shop")
        self.assertIn("exit code 0", text)
        self.assertFalse(err)
        # Off scope: refused, distinct result, nothing run.
        text, err = self.call("kali_run", command="curl http://evil.invalid")
        self.assertTrue(err)
        self.assertIn("REFUSED", text)
        self.assertIn("NOT_IN_SCOPE", text)
        self.assertIn("Nothing ran", text)
        entries = [json.loads(x) for x in mcp.AUDIT.read_text().splitlines()]
        self.assertTrue(any(e.get("event") == "refused" and e.get("reason_code") == "NOT_IN_SCOPE"
                            and e.get("command") == "curl http://evil.invalid" for e in entries))
        # A refused command writes no start/exit record for itself.
        self.assertFalse(any(e.get("command") == "curl http://evil.invalid" and "exit" in e
                             for e in entries))

    def test_gate_off_when_no_scope_file(self):
        self.assertFalse(self.scope_path.exists())
        # echo, not a network tool: the fake ssh runs commands on this host. The URL is still parsed.
        text, err = self.call("kali_run", command="echo http://anything.example; echo ok")
        self.assertIn("ok", text)


class FindingsStore(unittest.TestCase):
    """The store module alone, against a fresh database per test."""

    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / "eng" / findings_store.DB_NAME
        self.conn = findings_store.connect(self.path)
        # Start times far in the future pass any time floor; run-old started before everything.
        later = 2 ** 40
        self.runs = {"run-1": (findings_store.RAN, later), "run-2": (findings_store.RAN, later),
                     "run-3": (findings_store.RAN, later), "run-old": (findings_store.RAN, 0),
                     "run-cut": (findings_store.NOT_FINISHED, later),
                     "run-other": (findings_store.OTHER_ENGAGEMENT, None)}

    def tearDown(self):
        self.conn.close()

    def add(self, kind, label=None, props=None, links=None, conn=None):
        return findings_store.add(conn or self.conn, kind, label, props, links,
                                  lambda run_id: self.runs.get(run_id, (findings_store.MISSING, None)))

    def count(self, table):
        return self.conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]

    def test_finding_gets_next_label_and_unverified_draft_defaults(self):
        first, created = self.add("finding", props={"title": "SQLi in login"})
        self.assertTrue(created)
        self.assertEqual(first["label"], "FIND-001")
        self.assertEqual(first["props"]["verification_status"], "unverified")
        self.assertEqual(first["props"]["report_status"], "draft")
        self.add("finding", "FIND-007")
        self.assertEqual(self.add("finding")[0]["label"], "FIND-008")

    def test_same_kind_and_label_merges_and_null_removes(self):
        self.add("host", "juice-shop", {"ip": "172.19.0.5", "os": "linux"})
        node, created = self.add("host", "juice-shop", {"os": None, "ports": [3000]})
        self.assertFalse(created)
        self.assertEqual(node["props"], {"ip": "172.19.0.5", "ports": [3000]})
        self.assertEqual(self.count("nodes"), 1)

    def test_verdict_needs_rationale_and_kept_evidence(self):
        self.add("finding", "FIND-001")
        with self.assertRaisesRegex(findings_store.StoreError, "rationale"):
            self.add("finding", "FIND-001", {"verification_status": "verified", "evidence": ["run-1"]})
        with self.assertRaisesRegex(findings_store.StoreError, "evidence"):
            self.add("finding", "FIND-001", {"verification_status": "false_positive",
                                             "verification_rationale": "control matched"})
        with self.assertRaisesRegex(findings_store.StoreError, r"run-9 \(not found\)"):
            self.add("finding", "FIND-001", {"verification_status": "verified", "verification_rationale": "x",
                                             "evidence": ["run-1", "run-9"]})
        node, _ = self.add("finding", "FIND-001", {"verification_status": "verified",
                                                   "verification_rationale": "payload and control differ",
                                                   "evidence": ["run-1"]})
        self.assertEqual(node["props"]["verification_status"], "verified")

    def test_refused_write_changes_nothing(self):
        self.add("host", "juice-shop")
        with self.assertRaises(findings_store.StoreError):
            self.add("finding", props={"evidence": ["run-9"]})
        with self.assertRaises(findings_store.StoreError):
            self.add("service", "http", links=[{"rel": "runs_on", "kind": "host", "label": "missing"}])
        self.assertEqual(self.count("nodes"), 1)
        self.assertEqual(self.count("edges"), 0)

    def test_evidence_only_grows(self):
        self.add("finding", "FIND-001", {"evidence": ["run-1"]})
        node, _ = self.add("finding", "FIND-001", {"evidence": ["run-2", "run-1", " run-2"]})
        self.assertEqual(node["props"]["evidence"], ["run-1", "run-2"])
        with self.assertRaisesRegex(findings_store.StoreError, "cannot be removed"):
            self.add("finding", "FIND-001", {"evidence": None})

    def test_verdict_fields_only_on_findings(self):
        with self.assertRaisesRegex(findings_store.StoreError, "belong on kind finding"):
            self.add("vulnerability", "sqli-login", {"verification_status": "verified", "title": "SQLi"})
        # Even a row written around the store is not returned as a finding verdict.
        self.conn.execute("INSERT INTO nodes (kind, label, props, ts, created) VALUES "
                          "('vulnerability', 'v', '{\"verification_status\": \"verified\"}', 0, 0)")
        self.assertEqual(findings_store.query(self.conn, verification_status="verified"), ([], 0))

    def test_each_verdict_carries_its_own_rationale_and_new_finished_run(self):
        self.add("finding", "FIND-001", {"verification_status": "verified",
                                         "verification_rationale": "payload and control differ",
                                         "evidence": ["run-1"]})
        flips = ({"verification_status": "false_positive"},
                 {"verification_status": "false_positive", "evidence": ["run-2"]},
                 {"verification_status": "false_positive", "verification_rationale": "control also fires",
                  "evidence": ["run-1"]},
                 {"verification_status": "false_positive", "verification_rationale": "control also fires",
                  "evidence": ["run-cut"]})
        for props in flips:
            with self.subTest(props=props), self.assertRaises(findings_store.StoreError):
                self.add("finding", "FIND-001", props)
        node, _ = self.add("finding", "FIND-001", {"verification_status": "false_positive",
                                                   "verification_rationale": "control also fires",
                                                   "evidence": ["run-2"]})
        self.assertEqual(node["props"]["verification_rationale"], "control also fires")
        self.assertEqual(node["props"]["evidence"], ["run-1", "run-2"])
        # Unfinished runs are still recordable as evidence, just never a verdict's only support.
        node, _ = self.add("finding", "FIND-001", {"evidence": ["run-cut"]})
        self.assertIn("run-cut", node["props"]["evidence"])

    def test_verdict_rests_on_runs_newer_than_the_finding_and_last_verdict(self):
        # A new finding may cite any finished run; an existing one only runs started since it was recorded.
        self.add("finding", "FIND-001", {"verification_status": "verified", "verification_rationale": "r",
                                         "evidence": ["run-old"]})
        self.add("finding", "FIND-002")
        with self.assertRaisesRegex(findings_store.StoreError, "started after"):
            self.add("finding", "FIND-002", {"verification_status": "verified", "verification_rationale": "r",
                                             "evidence": ["run-old"]})
        self.add("finding", "FIND-002", {"verification_status": "verified", "verification_rationale": "r",
                                         "evidence": ["run-1"]})
        # run-mid started after the finding was recorded but before its verdict.
        self.conn.execute("UPDATE nodes SET created = 0 WHERE label = 'FIND-002'")
        verdict_ts = self.conn.execute("SELECT verdict_ts FROM nodes WHERE label = 'FIND-002'").fetchone()[0]
        self.runs["run-mid"] = (findings_store.RAN, verdict_ts - 1)
        with self.assertRaisesRegex(findings_store.StoreError, "last verdict"):
            self.add("finding", "FIND-002", {"verification_status": "false_positive",
                                             "verification_rationale": "overturn", "evidence": ["run-mid"]})
        # Stepping back to unverified does not lower the floor.
        self.add("finding", "FIND-002", {"verification_status": "unverified"})
        with self.assertRaisesRegex(findings_store.StoreError, "last verdict"):
            self.add("finding", "FIND-002", {"verification_status": "false_positive",
                                             "verification_rationale": "overturn", "evidence": ["run-mid"]})

    def test_verdicted_claim_is_frozen_until_a_new_verdict(self):
        self.add("finding", "FIND-001", {"result_kind": "negative_result"})
        self.add("finding", "FIND-001", {"verification_status": "verified", "evidence": ["run-1"],
                                         "verification_rationale": "no injection, control matched"})
        for props in ({"result_kind": "vulnerability"}, {"verification_rationale": "confirmed RCE"},
                      {"verification_rationale": None}):
            with self.subTest(props=props), self.assertRaises(findings_store.StoreError):
                self.add("finding", "FIND-001", props)
        node, _ = self.add("finding", "FIND-001", {"title": "SQLi probe", "report_status": "complete"})
        self.assertEqual(node["props"]["result_kind"], "negative_result")
        node, _ = self.add("finding", "FIND-001", {"verification_status": "unverified",
                                                   "result_kind": "vulnerability"})
        self.assertEqual(node["props"]["verification_status"], "unverified")

    def test_status_fields_cannot_be_nulled(self):
        self.add("finding", "FIND-001")
        for key in ("verification_status", "report_status", "verification_rationale"):
            with self.subTest(key=key), self.assertRaisesRegex(findings_store.StoreError, "cannot be removed"):
                self.add("finding", "FIND-001", {key: None})

    def test_other_engagement_runs_are_refused(self):
        with self.assertRaisesRegex(findings_store.StoreError, "not a run of this engagement"):
            self.add("finding", props={"evidence": ["run-other"]})

    def test_concurrent_auto_labels_are_unique(self):
        labels, errors = [], []

        def worker():
            conn = findings_store.connect(self.path)
            try:
                for _ in range(10):
                    labels.append(self.add("finding", conn=conn)[0]["label"])
            except Exception as e:
                errors.append(e)
            finally:
                conn.close()

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(set(labels)), 160)

    def test_enums_and_shapes_are_checked(self):
        for props in ({"verification_status": "confirmed"}, {"result_kind": "bug"}, {"report_status": "done"},
                      {"verification_rationale": 3}, {"evidence": "../etc"}, {"evidence": [1]}):
            with self.subTest(props=props), self.assertRaises(findings_store.StoreError):
                self.add("finding", props=props)
        for kind, label in (("Host!", "x"), ("host", ""), ("host", "x" * 201), ("host", 5), ("finding", 0),
                            ("finding", ["x"]), (["host"], "x")):
            with self.subTest(kind=kind), self.assertRaises(findings_store.StoreError):
                self.add(kind, label)
        with self.assertRaises(findings_store.StoreError):
            self.add("note", "big", {"text": "x" * findings_store.MAX_PROPS_BYTES})
        with self.assertRaises(findings_store.StoreError):
            self.add("host", "a", links=[{"rel": "self", "kind": "host", "label": "a"}])
        for props in ({"x": float("nan")}, {"x": float("inf")}, {"x": "\ud800"}):
            with self.subTest(props=props), self.assertRaises(findings_store.StoreError):
                self.add("note", "n", props)
        with self.assertRaisesRegex(findings_store.StoreError, "Unicode"):
            self.add("host", "a\ud800")
        with self.assertRaises(findings_store.StoreError):
            findings_store.query(self.conn, limit=float("inf"))
        self.add("finding", "FIND-\u0661\u0662")  # Arabic-Indic digits are not a FIND number
        self.assertEqual(self.add("finding")[0]["label"], "FIND-001")

    def test_links_and_query_filters(self):
        self.add("host", "juice-shop")
        self.add("finding", props={"title": "XSS in search", "verification_status": "unverified"},
                 links=[{"rel": "affects", "kind": "host", "label": "juice-shop"}])
        self.add("finding", props={"title": "SQLi", "verification_rationale": "r", "evidence": ["run-1"],
                                   "verification_status": "verified"})
        nodes, total = findings_store.query(self.conn, kind="finding")
        self.assertEqual(total, 2)
        nodes, _ = findings_store.query(self.conn, verification_status="verified")
        self.assertEqual([n["label"] for n in nodes], ["FIND-002"])
        nodes, _ = findings_store.query(self.conn, contains="xss")
        self.assertEqual(nodes[0]["links"], [{"rel": "affects", "dir": "out", "kind": "host", "label": "juice-shop"}])
        host, _ = findings_store.query(self.conn, kind="host", label="juice-shop")
        self.assertEqual(host[0]["links"], [{"rel": "affects", "dir": "in", "kind": "finding", "label": "FIND-001"}])
        nodes, total = findings_store.query(self.conn, limit=1)
        self.assertEqual((len(nodes), total), (1, 3))
        with self.assertRaises(findings_store.StoreError):
            findings_store.query(self.conn, verification_status="maybe")
        with self.assertRaises(findings_store.StoreError):
            findings_store.query(self.conn, limit="all")

    def test_engagement_slug(self):
        self.assertEqual(findings_store.engagement_slug(""), "default")
        self.assertEqual(findings_store.engagement_slug("Juice-Lab"), "juice-lab")
        for bad in ("../x", "a/b", ".hidden", "x" * 65, None):
            with self.subTest(bad=bad), self.assertRaises(findings_store.StoreError):
                findings_store.engagement_slug(bad)


class FindingsOverHttp(HttpBase, unittest.TestCase):
    """kg_add and kg_query through the real server, with evidence from real kali_run calls."""

    def setUp(self):
        self.scope_path = tmp / "engagement-scope.json"
        mcp.SCOPE_FILE = self.scope_path

    def tearDown(self):
        if self.scope_path.exists():
            self.scope_path.unlink()

    def engage(self, name):
        self.scope_path.write_text(json.dumps({"engagement_name": name, "in_scope": []}))

    def run_id(self, command="echo evidence"):
        return self.call("kali_run", command=command)[0].split("\n")[0].split(" ")[1]

    def test_tools_are_listed(self):
        _, reply = self.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertLessEqual({"kg_add", "kg_query"}, {t["name"] for t in reply["result"]["tools"]})

    def test_finding_added_verified_against_real_run_and_queried_back(self):
        self.engage("http-lab")
        text, err = self.call("kg_add", kind="finding", props={"title": "reflected XSS"})
        self.assertFalse(err, text)
        self.assertIn("added finding FIND-001 in engagement http-lab", text)
        run = self.run_id()  # after the finding: a verdict on it may only cite runs started since
        text, err = self.call("kg_add", kind="finding", label="FIND-001",
                              props={"verification_status": "verified", "verification_rationale": "r",
                                     "evidence": ["20990101-000000-ffffff"]})
        self.assertTrue(err)
        self.assertIn("not recorded", text)
        text, err = self.call("kg_add", kind="finding", label="FIND-001",
                              props={"verification_status": "verified", "verification_rationale": "r",
                                     "evidence": [run]})
        self.assertFalse(err, text)
        text, err = self.call("kg_query", verification_status="verified")
        self.assertFalse(err)
        self.assertIn("1 matching", text)
        self.assertIn(run, text)
        entries = [json.loads(x) for x in mcp.AUDIT.read_text().splitlines()]
        self.assertTrue(any(e.get("tool") == "kg_add" and e.get("error") for e in entries))
        self.assertTrue(any(e.get("tool") == "kg_add" and e.get("created") is False and e.get("label") == "FIND-001"
                            for e in entries))

    def test_unfinished_or_other_engagement_run_cannot_back_a_verdict(self):
        self.engage("lab-x")
        unreachable = self.run_id("exit 255")
        verdict = {"verification_status": "verified", "verification_rationale": "r"}
        text, err = self.call("kg_add", kind="finding", props={**verdict, "evidence": [unreachable]})
        self.assertTrue(err)
        self.assertIn("finished", text)
        self.engage("lab-y")
        text, err = self.call("kg_add", kind="finding", props={**verdict, "evidence": [self.run_id_in("lab-x")]})
        self.assertTrue(err)
        self.assertIn("not a run of this engagement", text)
        entries = [json.loads(x) for x in mcp.AUDIT.read_text().splitlines()]
        self.assertTrue(any(e.get("id") == unreachable and e.get("event") == "start"
                            and e.get("engagement") == "lab-x" for e in entries))

    def test_timed_out_or_running_command_cannot_back_a_verdict(self):
        self.engage("lab-t")
        cut = self.call("kali_run", command="sleep 3", timeout_s=1)[0].split("\n")[0].split(" ")[1]
        text, err = self.call("kg_add", kind="finding", props={"verification_status": "verified",
                                                               "verification_rationale": "r", "evidence": [cut]})
        self.assertTrue(err)
        self.assertIn("finished", text)
        (mcp.OUTPUTS / "20990101-000000-aaaaaa.txt").write_text("")
        mcp.audit({"id": "20990101-000000-aaaaaa", "tool": "kali_run", "engagement": "lab-t", "event": "start"})
        self.assertEqual(mcp._run_state("20990101-000000-aaaaaa", "lab-t")[0], findings_store.NOT_FINISHED)

    def test_run_older_than_the_finding_cannot_verify_it(self):
        self.engage("lab-f")
        old = self.run_id()
        time.sleep(1.1)
        self.call("kg_add", kind="finding", label="FIND-001", props={"title": "t"})
        verdict = {"verification_status": "verified", "verification_rationale": "r"}
        text, err = self.call("kg_add", kind="finding", label="FIND-001", props={**verdict, "evidence": [old]})
        self.assertTrue(err)
        self.assertIn("started after", text)
        text, err = self.call("kg_add", kind="finding", label="FIND-001",
                              props={**verdict, "evidence": [self.run_id()]})
        self.assertFalse(err, text)

    def test_run_started_before_the_finding_cannot_verify_it_even_if_it_ended_after(self):
        self.engage("lab-s")
        reply = []
        runner = threading.Thread(target=lambda: reply.append(self.call("kali_run", command="sleep 3; echo done")))
        runner.start()
        time.sleep(1.2)
        self.call("kg_add", kind="finding", label="FIND-001", props={"title": "t"})
        runner.join()
        run = reply[0][0].split("\n")[0].split(" ")[1]
        text, err = self.call("kg_add", kind="finding", label="FIND-001", props={
            "verification_status": "verified", "verification_rationale": "r", "evidence": [run]})
        self.assertTrue(err)
        self.assertIn("started after", text)

    def test_run_whose_output_was_deleted_is_not_evidence(self):
        self.engage("lab-d")
        run = self.run_id()
        (mcp.OUTPUTS / f"{run}.txt").unlink()
        text, err = self.call("kg_add", kind="finding", props={
            "verification_status": "verified", "verification_rationale": "r", "evidence": [run]})
        self.assertTrue(err)
        self.assertIn("not found", text)

    def test_audit_stays_strict_json(self):
        self.call("kg_query", limit=1e999)
        self.call("kg_add", kind="note", label="n", props={"x": 1e999})

        def strict(constant):
            raise ValueError(constant)

        for line in mcp.AUDIT.read_text().splitlines()[-2:]:
            json.loads(line, parse_constant=strict)

    def run_id_in(self, name):
        self.engage(name)
        run = self.run_id()
        self.engage("lab-y")
        return run

    def test_unexpected_failure_is_audited(self):
        old, mcp.ENGAGEMENTS = mcp.ENGAGEMENTS, tmp / "not-a-dir"
        mcp.ENGAGEMENTS.write_text("")
        try:
            text, err = self.call("kg_add", kind="host", label="x")
        finally:
            mcp.ENGAGEMENTS.unlink()
            mcp.ENGAGEMENTS = old
        self.assertTrue(err)
        self.assertIn("tool failed", text)
        last = json.loads(mcp.AUDIT.read_text().splitlines()[-1])
        self.assertEqual((last["tool"], last["label"]), ("kg_add", "x"))
        self.assertIn("Error", last["error"])

    def test_refused_run_is_not_evidence(self):
        self.scope_path.write_text(json.dumps({"engagement_name": "refused-lab", "in_scope": ["juice-shop"]}))
        refused = self.call("kali_run", command="curl http://evil.invalid")[0].split("\n")[0].split(" ")[1]
        text, err = self.call("kg_add", kind="note", label="n", props={"evidence": [refused]})
        self.assertTrue(err)
        self.assertIn(refused, text)

    def test_store_survives_restart_and_is_per_engagement(self):
        self.engage("lab-a")
        self.call("kg_add", kind="host", label="juice-shop", props={"ip": "172.19.0.5"})
        # A second server reads the same file: the store outlives the session that wrote it.
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), mcp.Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        old_port, self.port = self.port, httpd.server_address[1]
        try:
            text, _ = self.call("kg_query", kind="host")
            self.assertIn("172.19.0.5", text)
        finally:
            self.port = old_port
            httpd.shutdown()
            httpd.server_close()
        self.engage("lab-b")
        text, _ = self.call("kg_query")
        self.assertIn("engagement lab-b: 0 matching", text)
        self.engage("lab-a")
        self.assertIn("1 matching", self.call("kg_query")[0])
        self.assertTrue((mcp.ENGAGEMENTS / "lab-a" / findings_store.DB_NAME).is_file())

    def test_no_scope_file_uses_default_engagement(self):
        text, err = self.call("kg_query")
        self.assertFalse(err)
        self.assertIn("engagement default", text)

    def test_unreadable_scope_or_bad_name_refuses(self):
        self.scope_path.write_text("{ not json")
        text, err = self.call("kg_add", kind="host", label="x")
        self.assertTrue(err)
        self.assertIn("unreadable", text)
        self.engage("../escape")
        text, err = self.call("kg_query")
        self.assertTrue(err)
        self.assertFalse((tmp / "escape").exists())


# --- engage: the thin orchestrator. Loaded by path (extensionless), driven against a fake goose. ---
import importlib.machinery  # noqa: E402
import os  # noqa: E402

_eloader = importlib.machinery.SourceFileLoader("engage", str(Path(__file__).with_name("engage")))
_espec = importlib.util.spec_from_loader("engage", _eloader)
engage = importlib.util.module_from_spec(_espec)
_eloader.exec_module(engage)
# Capture the module defaults before any setUp overrides them (N2: the auto prefix wiring).
ENGAGE_DEFAULT_AUTO = engage.GOOSE_AUTO


class EngageBase(unittest.TestCase):
    """Each test gets its own temp HOME-equivalent and a fake goose that records argv."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        engage.CONFIG = self.tmp / ".config/labtools"
        engage.CONFIG.mkdir(parents=True)
        engage.SCOPE_FILE = engage.CONFIG / "engagement-scope.json"
        engage.DATA = self.tmp / "data"
        engage.ENGAGEMENTS = engage.DATA / "engagements"
        engage.WORKSPACE = self.tmp / "ws"
        shim = self.tmp / "fakegoose.py"
        shim.write_text("import json, os, sys\n"
                        "open(os.environ['FAKE_LOG'],'a').write(json.dumps(sys.argv[1:])+'\\n')\n"
                        "sys.stdout.write(os.environ.get('FAKE_STDOUT',''))\n"
                        "sys.exit(int(os.environ.get('FAKE_EXIT','0')))\n")
        self.falog = self.tmp / "args.jsonl"
        os.environ["FAKE_LOG"] = str(self.falog)
        os.environ["FAKE_EXIT"] = "0"
        engage.GOOSE = f"{sys.executable} {shim} APPROVE"
        engage.GOOSE_AUTO = f"{sys.executable} {shim} AUTO"
        engage.GOOSE_SESSION = f"{sys.executable} {shim} SESSION"
        # LITELLM_KEY is bound at module load from the real CONFIG; repoint it at the temp
        # one so a venice test reads a fake key, never the operator's real proxy key.
        engage.LITELLM_KEY = engage.CONFIG / "litellm-key"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)
        for k in ("FAKE_LOG", "FAKE_EXIT", "FAKE_STDOUT"):
            os.environ.pop(k, None)

    def scope(self, name="juice-lab", targets=("juice-shop", "172.19.0.5")):
        engage.SCOPE_FILE.write_text(json.dumps(
            {"engagement_name": name, "in_scope": [{"target": t} for t in targets]}))

    def dispatches(self):
        if not self.falog.exists():
            return []
        return [json.loads(x) for x in self.falog.read_text().splitlines()]

    def handoff_of(self, argv):
        # goose 1.47.0 forbids --recipe with --text; the per-run handoff rides as
        # the recipe's `objective` parameter, one argv element after --params.
        self.assertNotIn("--text", argv)
        val = argv[argv.index("--params") + 1]
        self.assertTrue(val.startswith("objective="), val)
        return val[len("objective="):]


class EngageQueue(EngageBase):
    def test_add_assigns_sequential_ids_under_the_scope_slug(self):
        self.scope()
        engage.main(["add", "--role", "recon", "fingerprint the target"])
        engage.main(["add", "--role", "exploit", "prove the sqli"])
        objs = engage.load_objectives("juice-lab")
        self.assertEqual([o["id"] for o in objs], ["OBJ-001", "OBJ-002"])
        self.assertEqual(objs[0]["status"], "ready")

    def test_unknown_role_refused(self):
        self.scope()
        with self.assertRaises(SystemExit):
            engage.main(["add", "--role", "nope", "x"])

    def test_no_scope_file_uses_default_engagement(self):
        engage.main(["add", "--role", "recon", "x"])
        self.assertEqual([o["id"] for o in engage.load_objectives("default")], ["OBJ-001"])

    def test_unreadable_scope_is_refused(self):
        engage.SCOPE_FILE.write_text("{ not json")
        with self.assertRaises(SystemExit):
            engage.main(["list"])


class EngageDispatch(EngageBase):
    def test_dispatch_marks_done_and_passes_recipe_and_handoff(self):
        self.scope()
        engage.main(["add", "--role", "recon", "fingerprint http://juice-shop:3000"])
        engage.main(["run"])
        obj = engage.load_objectives("juice-lab")[0]
        self.assertEqual(obj["status"], "done")
        self.assertEqual(obj["exit"], 0)
        argv = self.dispatches()[0]
        self.assertEqual(argv[0], "APPROVE")  # inherited (non-auto) prefix
        self.assertIn("--recipe", argv)
        self.assertEqual(argv[argv.index("--recipe") + 1], "recon")
        self.assertIn("--no-session", argv)
        self.assertIn("--max-turns", argv)
        handoff = self.handoff_of(argv)
        self.assertIn("juice-shop", handoff)
        self.assertIn("fingerprint http://juice-shop:3000", handoff)
        self.assertIn("kg_query", handoff)
        # the transcript log exists in the engagement workspace
        self.assertTrue((engage.WORKSPACE / obj["log"]).is_file())

    def test_dispatch_uses_params_not_text(self):
        # Regression: goose 1.47.0 rejects `--recipe X --text Y` (the error the first
        # live 4a hit); the handoff must ride as the `objective` recipe parameter.
        self.scope()
        engage.main(["add", "--role", "recon", "fingerprint http://juice-shop:3000"])
        engage.main(["run"])
        argv = self.dispatches()[0]
        self.assertIn("--recipe", argv)
        self.assertNotIn("--text", argv)
        self.assertIn("--params", argv)
        self.assertTrue(argv[argv.index("--params") + 1].startswith("objective="))
        self.assertIn("fingerprint http://juice-shop:3000", self.handoff_of(argv))

    def test_nonzero_exit_marks_blocked(self):
        self.scope()
        engage.main(["add", "--role", "exploit", "x"])
        os.environ["FAKE_EXIT"] = "3"
        engage.main(["run"])
        obj = engage.load_objectives("juice-lab")[0]
        self.assertEqual(obj["status"], "blocked")
        self.assertEqual(obj["exit"], 3)
        self.assertIn("3", obj["note"])

    def test_max_turns_stop_marks_truncated_not_done(self):
        # goose exits 0 when it hits --max-turns AND when it finishes; a transcript carrying
        # the max-turns mark is a PAUSE, not success, and must not be rounded up to `done`.
        self.scope()
        engage.main(["add", "--role", "recon", "x"])
        os.environ["FAKE_STDOUT"] = ("...\nI've reached the maximum number of actions I can do "
                                     "without user input. Would you like me to continue?\n")
        engage.main(["run"])
        obj = engage.load_objectives("juice-lab")[0]
        self.assertEqual(obj["status"], "truncated")   # NOT "done", despite exit 0
        self.assertEqual(obj["exit"], 0)
        self.assertIn("max-turns", obj["note"])
        self.assertIn("truncated", engage.STATUSES)

    def test_clean_exit_without_the_mark_is_done(self):
        # The truncation verdict is tied to the mark, not to any exit-0 run: a clean
        # transcript (no mark) stays `done`.
        self.scope()
        engage.main(["add", "--role", "recon", "x"])
        os.environ["FAKE_STDOUT"] = "RECON_OBSERVATIONS: finished cleanly.\n"
        engage.main(["run"])
        self.assertEqual(engage.load_objectives("juice-lab")[0]["status"], "done")

    def test_truncation_mark_pins_real_goose_wording(self):
        # Ground truth from a real goose 1.47.0 max-turns stop (bridge-test transcript). If
        # goose changes this sentence, detection silently reverts to `done`; this makes that
        # a RED test instead. Keep the literal in sync with goose, not with our constant.
        real = ("I've reached the maximum number of actions I can do without user input. "
                "Would you like me to continue?")
        self.assertIn(engage.GOOSE_MAXTURNS_MARK, real)

    def test_auto_requires_scope_file(self):
        engage.main(["add", "--role", "recon", "x"])  # default engagement, no scope file
        with self.assertRaises(SystemExit):
            engage.main(["run", "--auto"])
        self.assertEqual(self.dispatches(), [])  # nothing dispatched

    def test_auto_uses_the_auto_prefix_when_scoped(self):
        self.scope()
        engage.main(["add", "--role", "recon", "x"])
        engage.main(["run", "--auto"])
        self.assertEqual(self.dispatches()[0][0], "AUTO")

    def test_run_all_runs_ready_in_order_with_prior_context(self):
        self.scope()
        engage.main(["add", "--role", "recon", "a"])
        engage.main(["add", "--role", "exploit", "b"])
        engage.main(["run", "--all"])
        objs = engage.load_objectives("juice-lab")
        self.assertEqual([o["status"] for o in objs], ["done", "done"])
        second = self.handoff_of(self.dispatches()[1])
        self.assertIn("Earlier objectives", second)
        self.assertIn("OBJ-001 recon done", second)

    def test_truncated_prior_is_carried_into_the_next_handoff(self):
        # Regression: correctly marking a run `truncated` (not `done`) must NOT drop it from
        # the next objective's prior-context summary — the next role has to know recon ran and
        # is INCOMPLETE. (Before the truncation fix, recon was mis-marked done and was included.)
        self.scope()
        engage.main(["add", "--role", "recon", "a"])
        engage.main(["add", "--role", "exploit", "b"])
        os.environ["FAKE_STDOUT"] = ("I've reached the maximum number of actions I can do "
                                     "without user input. Would you like me to continue?\n")
        engage.main(["run", "--all"])
        self.assertEqual(engage.load_objectives("juice-lab")[0]["status"], "truncated")
        second = self.handoff_of(self.dispatches()[1])
        self.assertIn("OBJ-001 recon truncated", second)   # named AND flagged incomplete

    def test_run_default_takes_only_the_next_ready(self):
        self.scope()
        engage.main(["add", "--role", "recon", "a"])
        engage.main(["add", "--role", "exploit", "b"])
        engage.main(["run"])
        self.assertEqual(len(self.dispatches()), 1)
        statuses = [o["status"] for o in engage.load_objectives("juice-lab")]
        self.assertEqual(statuses, ["done", "ready"])

    def test_run_id_rejects_a_non_ready_objective(self):
        self.scope()
        engage.main(["add", "--role", "recon", "a"])
        engage.main(["run", "--id", "OBJ-001"])
        with self.assertRaises(SystemExit):  # already done
            engage.main(["run", "--id", "OBJ-001"])


class EngageResilience(EngageBase):
    def test_handoff_distinguishes_empty_allowlist_from_no_file(self):
        engage.SCOPE_FILE.write_text(json.dumps({"engagement_name": "juice-lab"}))  # no in_scope
        engage.main(["add", "--role", "recon", "x"])
        engage.main(["run"])  # approve mode is allowed with an empty allowlist
        handoff = self.handoff_of(self.dispatches()[0])
        self.assertIn("no in-scope allowlist", handoff)
        self.assertNotIn("gate is OFF", handoff)  # the gate is on-but-permissive, not off

    def test_auto_refused_when_allowlist_empty(self):
        engage.SCOPE_FILE.write_text(json.dumps({"engagement_name": "juice-lab"}))  # configured, no targets
        engage.main(["add", "--role", "recon", "x"])
        with self.assertRaises(SystemExit):
            engage.main(["run", "--auto"])
        self.assertEqual(self.dispatches(), [])

    def test_launch_failure_marks_blocked_not_stranded(self):
        self.scope()
        engage.GOOSE = "/nonexistent/goose-binary-xyz"
        engage.main(["add", "--role", "recon", "x"])
        engage.main(["run"])  # must not raise a traceback
        obj = engage.load_objectives("juice-lab")[0]
        self.assertEqual(obj["status"], "blocked")
        self.assertIn("dispatch failed", obj["note"])
        self.assertEqual(self.dispatches(), [])  # the shim never ran

    def test_requeue_recovers_a_blocked_objective(self):
        self.scope()
        engage.main(["add", "--role", "recon", "x"])
        os.environ["FAKE_EXIT"] = "3"
        engage.main(["run"])
        self.assertEqual(engage.load_objectives("juice-lab")[0]["status"], "blocked")
        engage.main(["requeue", "--id", "OBJ-001"])
        o = engage.load_objectives("juice-lab")[0]
        self.assertEqual(o["status"], "ready")
        self.assertNotIn("exit", o)  # verdict fields cleared
        os.environ["FAKE_EXIT"] = "0"
        engage.main(["run"])  # now dispatchable again
        self.assertEqual(engage.load_objectives("juice-lab")[0]["status"], "done")

    def test_corrupt_queue_reports_cleanly(self):
        self.scope()
        engage.objectives_path("juice-lab").parent.mkdir(parents=True, exist_ok=True)
        engage.objectives_path("juice-lab").write_text("{ not json\n")
        with self.assertRaises(SystemExit):  # not a raw JSONDecodeError traceback
            engage.main(["list"])

    def test_auto_default_prefix_sets_goose_mode(self):
        self.assertIn("-e GOOSE_MODE=auto", ENGAGE_DEFAULT_AUTO)


class EngageSession(EngageBase):
    """`engage session` opens an INTERACTIVE agent (not the headless objective runner)."""

    def test_open_ended_runs_goose_session_not_a_recipe(self):
        self.scope()
        engage.main(["session"])
        argv = self.dispatches()[0]
        self.assertEqual(argv[0], "SESSION")      # the interactive prefix, not APPROVE/AUTO
        self.assertIn("session", argv)
        self.assertNotIn("--recipe", argv)        # open-ended: no role recipe
        self.assertNotIn("--text", argv)
        self.assertNotIn("--params", argv)

    def test_role_uses_run_interactive_and_keeps_a_session(self):
        self.scope()
        engage.main(["session", "--role", "recon"])
        argv = self.dispatches()[0]
        self.assertIn("run", argv)
        self.assertEqual(argv[argv.index("--recipe") + 1], "recon")
        self.assertIn("--interactive", argv)      # drops into interactive after the recipe
        self.assertNotIn("--no-session", argv)    # interactive keeps a resumable session

    def test_unknown_role_refused_and_nothing_launched(self):
        self.scope()
        with self.assertRaises(SystemExit):
            engage.main(["session", "--role", "nope"])
        self.assertEqual(self.dispatches(), [])

    def test_mode_defaults_to_smart_approve(self):
        self.scope()
        _, overrides = engage.session_argv(engage.DEFAULT_MODEL, None, engage.DEFAULT_SESSION_MODE)
        self.assertEqual(engage.DEFAULT_SESSION_MODE, "smart_approve")
        self.assertEqual(overrides["GOOSE_MODE"], "smart_approve")

    def test_mode_auto_requires_a_scope_file(self):
        with self.assertRaises(SystemExit):           # no scope file at all
            engage.main(["session", "--mode", "auto"])
        self.assertEqual(self.dispatches(), [])
        engage.SCOPE_FILE.write_text(json.dumps({"engagement_name": "x"}))  # configured, empty allowlist
        with self.assertRaises(SystemExit):
            engage.main(["session", "--mode", "auto"])
        self.assertEqual(self.dispatches(), [])

    def test_mode_auto_allowed_when_scoped(self):
        self.scope()
        engage.main(["session", "--mode", "auto"])
        self.assertEqual(self.dispatches()[0][0], "SESSION")

    def test_venice_ferries_the_proxy_key_by_name_never_argv(self):
        self.scope()
        engage.LITELLM_KEY.write_text("super-secret-proxy-key\n")
        engage.GOOSE_SESSION = "podman exec -it ai-agent goose"  # real-shape base: ferry inserts -e
        argv, overrides = engage.session_argv("venice-tee", None, "smart_approve")
        self.assertIn("OPENAI_API_KEY", argv)                 # the NAME is passed
        self.assertNotIn("super-secret-proxy-key", argv)      # the VALUE never is
        self.assertEqual(overrides["OPENAI_API_KEY"], "super-secret-proxy-key")
        self.assertEqual(overrides["GOOSE_MODEL"], "venice-tee")
        self.assertLess(argv.index("-e"), argv.index("session"))  # -e lands after exec, before cmd

    def test_max_turns_and_name_pass_through(self):
        self.scope()
        argv, _ = engage.session_argv(engage.DEFAULT_MODEL, None, "approve", max_turns=5, name="web")
        self.assertEqual(argv[argv.index("--max-turns") + 1], "5")
        self.assertEqual(argv[argv.index("--name") + 1], "web")

    def test_resume_adds_the_flag_to_an_open_ended_session(self):
        self.scope()
        argv, _ = engage.session_argv(engage.DEFAULT_MODEL, None, "approve", name="web", resume=True)
        self.assertIn("session", argv)
        self.assertIn("--resume", argv)
        self.assertEqual(argv[argv.index("--name") + 1], "web")

    def test_resume_is_absent_by_default(self):
        self.scope()
        argv, _ = engage.session_argv(engage.DEFAULT_MODEL, None, "approve")
        self.assertNotIn("--resume", argv)

    def test_resume_with_role_is_refused_and_nothing_launched(self):
        self.scope()
        with self.assertRaises(SystemExit):
            engage.main(["session", "--role", "recon", "--resume"])
        self.assertEqual(self.dispatches(), [])   # refused before any launch

    def test_resume_role_argv_shape_never_carries_resume(self):
        # Defense in depth: even if the refusal were bypassed, session_argv must not emit
        # --resume for a role (goose `run` resume semantics differ and are unverified here).
        self.scope()
        argv, _ = engage.session_argv(engage.DEFAULT_MODEL, "recon", "approve", resume=True)
        self.assertNotIn("--resume", argv)


class EngageReset(EngageBase):
    def test_reset_needs_confirmation(self):
        self.scope()
        engage.main(["add", "--role", "recon", "a"])
        with self.assertRaises(SystemExit):
            engage.main(["reset"])
        self.assertTrue(engage.objectives_path("juice-lab").is_file())

    def test_reset_yes_clears_queue_but_not_the_store_path(self):
        self.scope()
        engage.main(["add", "--role", "recon", "a"])
        engage.main(["run"])
        engage.main(["reset", "--yes"])
        self.assertFalse(engage.objectives_path("juice-lab").is_file())
        self.assertEqual(engage.load_objectives("juice-lab"), [])


class EngageVeniceModel(EngageBase):
    """--model venice-tee routes a session through the Venice proxy; the key never lands in argv."""

    def setUp(self):
        super().setUp()
        # A shim that records argv AND the model-selection env it was handed by env=run_env.
        self.envshim = self.tmp / "fakegoose_env.py"
        self.envshim.write_text(
            "import json, os, sys\n"
            "env = {k: os.environ.get(k) for k in ('OPENAI_HOST', 'GOOSE_MODEL', 'OPENAI_API_KEY')}\n"
            "open(os.environ['FAKE_LOG'], 'a').write(json.dumps({'argv': sys.argv[1:], 'env': env}) + '\\n')\n"
            "sys.exit(int(os.environ.get('FAKE_EXIT', '0')))\n")
        engage.GOOSE = f"{sys.executable} {self.envshim} APPROVE"
        self.key = "sk-" + "a" * 64
        (engage.CONFIG / "litellm-key").write_text(self.key + "\n")
        engage.LITELLM_KEY = engage.CONFIG / "litellm-key"

    def records(self):
        return [json.loads(x) for x in self.falog.read_text().splitlines()]

    def test_venice_sets_proxy_env_and_keeps_key_out_of_argv(self):
        self.scope()
        engage.main(["add", "--role", "recon", "x"])
        engage.main(["run", "--model", "venice-tee"])
        rec = self.records()[0]
        self.assertEqual(rec["env"]["OPENAI_HOST"], engage.PROXY_IN_CONTAINER)
        self.assertEqual(rec["env"]["GOOSE_MODEL"], "venice-tee")
        self.assertEqual(rec["env"]["OPENAI_API_KEY"], self.key)
        self.assertNotIn(self.key, rec["argv"])  # the secret is never a command-line argument
        obj = engage.load_objectives("juice-lab")[0]
        self.assertEqual(obj["model"], "venice-tee")
        self.assertEqual(obj["status"], "done")

    def test_default_model_adds_no_venice_env_and_no_model_field(self):
        self.scope()
        engage.main(["add", "--role", "recon", "x"])
        engage.main(["run"])  # default model (lab.env MODEL_NAME)
        rec = self.records()[0]
        self.assertIsNone(rec["env"]["GOOSE_MODEL"])
        self.assertNotIn("model", engage.load_objectives("juice-lab")[0])

    def test_podman_exec_ferries_env_by_name_only(self):
        self.scope()
        engage.GOOSE = f"{sys.executable} {self.envshim} exec CONTAINER"  # real shape has an 'exec' token
        engage.main(["add", "--role", "recon", "x"])
        engage.main(["run", "--model", "venice-tee"])
        rec = self.records()[0]
        self.assertIn("-e", rec["argv"])
        self.assertIn("OPENAI_API_KEY", rec["argv"])  # name only is passed...
        self.assertNotIn(self.key, rec["argv"])        # ...the value never is
        self.assertEqual(rec["env"]["OPENAI_API_KEY"], self.key)  # it travels via the environment

    def test_venice_without_key_refused_and_nothing_dispatched(self):
        self.scope()
        (engage.CONFIG / "litellm-key").unlink()
        engage.main(["add", "--role", "recon", "x"])
        with self.assertRaises(SystemExit):
            engage.main(["run", "--model", "venice-tee"])
        self.assertFalse(self.falog.exists())  # the objective was never dispatched
        self.assertEqual(engage.load_objectives("juice-lab")[0]["status"], "ready")


class LitellmConfig(unittest.TestCase):
    """The proxy config carries the exact Venice model and the system-prompt strip the handoff requires."""

    def setUp(self):
        self.text = Path(__file__).with_name("litellm-config.yaml").read_text()
        try:
            import yaml  # PyYAML may be absent; fall back to assertions on the raw text
            self.data = yaml.safe_load(self.text)
        except Exception:
            self.data = None

    def test_model_is_the_tee_model_via_venice(self):
        if self.data is None:
            self.assertIn("e2ee-deepseek-v4-1-flash-1017-abliterated", self.text)
            self.assertIn("api.venice.ai/api/v1", self.text)
            return
        m = self.data["model_list"][0]
        self.assertEqual(m["model_name"], "venice-tee")
        self.assertEqual(m["litellm_params"]["model"], "openai/e2ee-deepseek-v4-1-flash-1017-abliterated")
        self.assertEqual(m["litellm_params"]["api_base"], "https://api.venice.ai/api/v1")

    def test_system_prompt_strip_is_set(self):
        if self.data is None:
            self.assertIn("include_venice_system_prompt", self.text)
            self.assertRegex(self.text, r"include_venice_system_prompt\s*:\s*false")
            return
        vp = self.data["model_list"][0]["litellm_params"]["extra_body"]["venice_parameters"]
        self.assertIs(vp["include_venice_system_prompt"], False)

    def test_keys_come_from_env_not_the_file(self):
        self.assertIn("os.environ/VENICE_API_KEY", self.text)
        self.assertIn("os.environ/LITELLM_MASTER_KEY", self.text)
        # No raw sk- / vk- style secret pasted into the committed config.
        self.assertNotRegex(self.text, r"(?m)^\s*api_key:\s*['\"]?(sk-|vk-)")


if __name__ == "__main__":
    unittest.main()
