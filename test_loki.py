#!/usr/bin/env python3
"""Tests for the setup layer: lab.env (both loaders), the leak gate, labcheck and onboard --dry-run.

No lab is needed: commands that would touch podman or systemd are stubs, and git runs in temp repos.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import labenv  # noqa: E402


def load_script(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


leakgate = load_script("leak_gate", HERE / "tools/leak-gate")
labcheck = load_script("labcheck", HERE / "labcheck")


def bash_env(repo):
    """The settings as lib/labenv.sh sees them, for a repo copy at `repo`."""
    out = subprocess.run(["bash", "-c", 'source "$1/lib/labenv.sh"; for k in MODEL_URL MODEL_KEY MODEL_NAME '
                          'MODEL_CONTEXT MODEL_SWITCHER MODEL_UNIT CTXKEEP_DIR; do printf "%s=%s\\n" "$k" "${!k}"; done; '
                          'printf "PORT=%s\\n" "$(model_loopback_port)"; printf "DIR=%s\\n" "$LOKI_DIR"', "_", str(repo)],
                         capture_output=True, text=True, check=True)
    return dict(line.split("=", 1) for line in out.stdout.splitlines())


class LabEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "lib").mkdir()
        shutil.copy(HERE / "lib/labenv.sh", self.tmp / "lib/labenv.sh")

    def test_defaults_without_a_file(self):
        env = labenv.load(self.tmp / "lab.env")
        self.assertEqual(env["MODEL_URL"], "http://127.0.0.1:8080/v1")
        self.assertEqual(env["MODEL_NAME"], "local-big")
        self.assertEqual((env["MODEL_SWITCHER"], env["MODEL_UNIT"]), ("none", "none"))

    def test_both_loaders_read_the_file_the_same_way(self):
        (self.tmp / "lab.env").write_text("# comment\n\nMODEL_URL=https://api.example.com/v1\nMODEL_NAME=big=one\n"
                                          "BOGUS=1\nCTXKEEP_DIR=none\nMODEL_SWITCHER=~/bin/p\nMODEL_UNIT=m.service\n")
        py = labenv.load(self.tmp / "lab.env")
        sh = bash_env(self.tmp)
        for key in labenv.DEFAULTS:
            self.assertEqual(py[key], sh[key], key)
        self.assertEqual(py["MODEL_NAME"], "big=one")
        self.assertEqual(py["MODEL_SWITCHER"], str(Path.home() / "bin/p"))
        self.assertNotIn("BOGUS", py)

    def test_loaders_agree_on_awkward_lines(self):
        (self.tmp / "lab.env").write_text("MODEL_URL\r\nMODEL_KEY = k1 \r\n  MODEL_NAME=n1\t\r\nMODEL_CONTEXT=\r\n")
        py = labenv.load(self.tmp / "lab.env")
        sh = bash_env(self.tmp)
        for key in labenv.DEFAULTS:
            self.assertEqual(py[key], sh[key], key)
        (self.tmp / "lab.env").write_text("MODEL_URL=HTTP://LOCALHOST:8080/v1\n")
        self.assertEqual(bash_env(self.tmp)["PORT"], "8080")
        self.assertEqual(labenv.for_container("HTTP://LOCALHOST:8080/v1"), "http://169.254.1.1:8080/v1")
        self.assertEqual((py["MODEL_URL"], py["MODEL_KEY"], py["MODEL_NAME"]), (labenv.DEFAULTS["MODEL_URL"], "k1", "n1"))

    def test_ctxkeep_only_with_a_model_on_this_host(self):
        ctx = self.tmp / "ctx"
        ctx.mkdir()
        (ctx / "webui_filter.py").write_text("")
        for url, used in [("http://127.0.0.1:8080/v1", True), ("https://api.example.com/v1", False)]:
            env = dict(labenv.DEFAULTS, MODEL_URL=url, CTXKEEP_DIR=str(ctx))
            self.assertEqual(labenv.ctxkeep_filter(env) is not None, used, url)
            (self.tmp / "lab.env").write_text(f"MODEL_URL={url}\nCTXKEEP_DIR={ctx}\n")
            out = subprocess.run(["bash", "-c", 'source "$1/lib/labenv.sh"; ctxkeep_dir', "_", str(self.tmp)],
                                 capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(bool(out), used, url)
        self.assertIsNone(labenv.ctxkeep_filter(dict(labenv.DEFAULTS, CTXKEEP_DIR="none")))

    def test_goose_config_quotes_any_model_id(self):
        text = labenv.goose_config({"MODEL_NAME": "@cf/meta/llama: 1.5"}, "t")
        self.assertIn('GOOSE_MODEL: "@cf/meta/llama: 1.5"', text)

    def test_unit_path_survives_systemd_quoting(self):
        weird = self.tmp / 'My %h $HOME "q" b\\s'
        (weird / "units").mkdir(parents=True)
        shutil.copy(HERE / "units/kali-mcp.service.in", weird / "units")
        old = labenv.LOKI_DIR
        labenv.LOKI_DIR = weird
        self.addCleanup(setattr, labenv, "LOKI_DIR", old)
        line = next(l for l in labenv.kali_mcp_unit().splitlines() if l.startswith("ExecStart="))
        expected = str(weird / "kali-mcp.py").replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
        self.assertEqual(line, f'ExecStart=/usr/bin/env python3 "{expected}"')

    def test_example_file_matches_the_defaults(self):
        self.assertEqual(labenv.load(HERE / "lab.env.example"), labenv.load(self.tmp / "absent"))

    def test_loopback_port_only_for_this_host(self):
        for url, port in [("http://127.0.0.1:8080/v1", "8080"), ("http://localhost/v1", "80"),
                          ("https://localhost/v1", "443"), ("https://api.example.com/v1", ""),
                          ("http://192.0.2.7:8080/v1", ""), ("http://localhost.lan:8000/v1", ""),
                          ("http://127.0.0.1.nip.io/v1", ""), ("http://[::1]:8000/v1", "8000")]:
            (self.tmp / "lab.env").write_text(f"MODEL_URL={url}\n")
            self.assertEqual(bash_env(self.tmp)["PORT"], port, url)

    def test_repo_is_found_through_a_symlink(self):
        link_dir = self.tmp / "bin"
        link_dir.mkdir()
        (link_dir / "labenv.sh").symlink_to(HERE / "lib/labenv.sh")
        out = subprocess.run(["bash", "-c", f'source "{link_dir}/labenv.sh"; echo "$LOKI_DIR"'],
                             capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.strip(), str(HERE))

    def test_container_view_of_the_model(self):
        self.assertEqual(labenv.goose_endpoint("http://127.0.0.1:8080/v1"), ("http://169.254.1.1:8080", "v1/chat/completions"))
        self.assertEqual(labenv.goose_endpoint("https://api.example.com/api/v1/"),
                         ("https://api.example.com", "api/v1/chat/completions"))
        self.assertEqual(labenv.goose_endpoint("http://localhost:9000"), ("http://169.254.1.1:9000", "chat/completions"))

    def test_goose_config_carries_token_model_and_tool_server(self):
        text = labenv.goose_config({"MODEL_NAME": "m1"}, "tok123")
        self.assertIn("Authorization: Bearer tok123", text)
        self.assertIn('GOOSE_MODEL: "m1"', text)
        self.assertIn("uri: http://169.254.1.1:8090/mcp", text)
        self.assertIn("envs: {}", text)

    def test_no_tool_names_an_install_path(self):
        # Gate for "paths come from the script's location": nothing may point into a fixed checkout.
        hits = subprocess.run(["git", "grep", "-nI", "-e", ".local/src/labtools", "-e", "Projects/loki",
                               "--", ":!test_loki.py"], cwd=HERE, capture_output=True, text=True)
        untracked = subprocess.run(["grep", "-rnI", "--exclude-dir=.git", "--exclude=test_loki.py",
                                    "-e", ".local/src/labtools", "-e", "Projects/loki", "."],
                                   cwd=HERE, capture_output=True, text=True)
        self.assertEqual(hits.stdout + untracked.stdout, "")


class LeakGateText(unittest.TestCase):
    def scan(self, text, denylist=(), secrets=()):
        return leakgate.scan_text("f", text, list(denylist), list(secrets))

    def test_token_shapes_are_refused(self):
        fakes = ["-----BEGIN OPENSSH " + "PRIVATE KEY-----", "sk-" + "Ab1" * 8, "AKIA" + "A" * 16,
                 "ghp_" + "a" * 36, "Authorization: Bearer " + "x" * 30, "token=" + "ab" * 32]
        for fake in fakes:
            self.assertTrue(self.scan(fake), fake)

    def test_checksums_are_not_tokens(self):
        hexes = "0f" * 32
        self.assertEqual(self.scan(f"image=ghcr.io/x@sha256:{hexes}\nsha={hexes}\n"), [])
        self.assertEqual(self.scan("Bearer {token}\nAuthorization: Bearer $token\n"), [])

    def test_denylist_substring_and_regex_case_insensitive(self):
        path = Path(tempfile.mkdtemp()) / "deny.txt"
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_text("# c\nAlice\nre:\\b10\\.9\\.\\d+\\.\\d+\\b\n")
        rules = leakgate.load_denylist(path)
        self.assertTrue(self.scan("by ALICE", rules))
        self.assertTrue(self.scan("host 10.9.1.2", rules))
        self.assertEqual(self.scan("host 10.99.1.2 by bob", rules), [])
        self.assertNotIn("Alice", self.scan("by alice", rules)[0].split("rule")[0])

    def test_more_token_shapes_and_digest_context(self):
        hexes = "ab" * 32
        self.assertTrue(self.scan(f"SHARED_TOKEN={hexes}"))
        self.assertTrue(self.scan(f"marshal {hexes}"))
        self.assertTrue(self.scan(f"TOKEN_SHA={hexes}"))
        self.assertTrue(self.scan(f"export SHA={hexes}"))
        self.assertEqual(self.scan(f"x@sha256:{hexes} sha512: {hexes}"), [])
        self.assertEqual(self.scan(f"sha={hexes}"), [])
        self.assertTrue(self.scan("MODEL_KEY=gsk_" + "a1" * 15))

    def test_known_secret_values_are_refused(self):
        self.assertTrue(self.scan("x = supersecretvalue1234", secrets=["supersecretvalue1234"]))


class LeakGateRepo(unittest.TestCase):
    """The gate end to end in a temp repo, as the hooks run it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "public"
        (self.repo / "tools").mkdir(parents=True)
        shutil.copy(HERE / "tools/leak-gate", self.repo / "tools/leak-gate")
        self.deny = self.tmp / "deny.txt"
        self.deny.write_text("personalname\n")
        # A HOME with no secret files and no denylist, so only what the test sets up is found.
        self.env = dict(os.environ, HOME=str(self.tmp / "home"), LOKI_DENYLIST=str(self.deny))
        self.git("init", "-q")
        self.git("config", "user.name", "Tester")
        self.git("config", "user.email", "tester@example.invalid")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True)

    def gate(self, *args, env=None):
        return subprocess.run([sys.executable, "tools/leak-gate", *args], cwd=self.repo,
                              env=env or self.env, capture_output=True, text=True)

    def stage(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        self.git("add", name)

    def test_clean_commit_passes(self):
        self.stage("ok.txt", "hello\n")
        result = self.gate("--staged", "--public")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_leak_is_refused(self):
        self.stage("key.txt", "k=sk-" + "Zz9" * 8)
        self.stage("big.bin", b"a" * (1024 * 1024 + 1))
        self.stage("notes.txt", "written by PersonalName\n")
        self.stage("conf/lab.env", "MODEL_KEY=x\n")
        result = self.gate("--staged", "--public")
        self.assertEqual(result.returncode, 1)
        for expected in ("key.txt:1", "big.bin", "notes.txt:1", "conf/lab.env"):
            self.assertIn(expected, result.stderr)
        self.assertNotIn("PersonalName", result.stderr)

    def test_identity_is_checked_in_public_only(self):
        self.git("config", "user.email", "personalname@example.invalid")
        self.stage("ok.txt", "hello\n")
        self.assertIn("GIT_AUTHOR_IDENT", self.gate("--staged", "--public").stderr)
        self.assertEqual(self.gate("--staged").returncode, 0)

    def test_identity_ok_and_require_utc_directives(self):
        self.deny.write_text("personalname\nidentity-ok:^personalname <1\\+personalname@users\\.noreply\\.github\\.com>$\nrequire-utc\n")
        self.git("config", "user.name", "personalname")
        self.git("config", "user.email", "1+personalname@users.noreply.github.com")
        self.stage("ok.txt", "hello\n")
        env = dict(self.env, TZ="UTC0")
        self.assertEqual(self.gate("--staged", "--public", env=env).returncode, 0)
        late = self.gate("--staged", "--public", env=dict(self.env, TZ="EET-2"))
        self.assertIn("date offset +0200", late.stderr)
        self.stage("notes.txt", "by personalname\n")
        self.assertIn("notes.txt:1", self.gate("--staged", "--public", env=env).stderr)
        self.git("config", "user.email", "personalname@example.invalid")
        self.git("rm", "-q", "--cached", "notes.txt")
        self.assertIn("GIT_AUTHOR_IDENT", self.gate("--staged", "--public", env=env).stderr)
        tag = self.tmp / "tag"
        tag.write_text("object 0\ntype commit\ntag v1\ntagger personalname <1+personalname@users.noreply.github.com> 1 +0200\n\nclean\n")
        result = self.gate("--tag", str(tag), "--public", env=env)
        self.assertIn("tagger: date offset +0200", result.stderr)
        self.assertNotIn("personal string", result.stderr)
        # A "tagger " line inside the message is text, never an identity to exempt.
        tag.write_text("object 0\ntype commit\ntag v1\ntagger x <y@example.invalid> 1 +0000\n\nrelease\n\n"
                       "tagger me personalname sk-" + "a" * 26 + " +0000\n")
        result = self.gate("--tag", str(tag), "--public", env=env)
        self.assertIn("tag message:3: looks like a sk- API key", result.stderr)
        self.assertIn("tag message:3: personal string", result.stderr)

    def test_denylist_file_is_private_only(self):
        self.stage("leak-denylist.txt", "nothing\n")
        self.assertEqual(self.gate("--staged").returncode, 0)
        self.assertEqual(self.gate("--staged", "--public").returncode, 1)

    def test_public_without_a_denylist_fails_closed(self):
        env = dict(self.env)
        del env["LOKI_DENYLIST"]
        result = self.gate("--all", "--public", env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no denylist", result.stderr)

    def test_commit_message_is_checked(self):
        msg = self.tmp / "msg"
        msg.write_text("fix the personalname thing\n")
        self.assertEqual(self.gate("--msg", str(msg), "--public").returncode, 1)
        msg.write_text("fix the thing\n")
        self.assertEqual(self.gate("--msg", str(msg), "--public").returncode, 0)

    def test_file_shapes_that_hid_from_the_scan(self):
        self.stage("u16.txt", ("personalname sk-" + "A" * 28).encode("utf-16"))
        self.stage("nul.txt", b"x\0\npersonalname")
        self.stage("late-nul.txt", ("\u4e4e" * 5000 + "personalname").encode("utf-16-le"))
        for name in ("Lab.env", "lab.env.local", "sub/.env.local"):
            self.stage(name, "MODEL_KEY=x\n")
        self.stage("lab.env.example", "MODEL_KEY=local\n")
        result = self.gate("--staged", "--public")
        self.assertEqual(result.returncode, 1)
        for expected in ("u16.txt: a binary file", "nul.txt: a binary file", "late-nul.txt: a binary file", "Lab.env:", "lab.env.local:", "sub/.env.local:"):
            self.assertIn(expected, result.stderr)
        self.assertNotIn("lab.env.example", result.stderr)
        # Private mode has no binary ban, but still finds the key inside the UTF-16 file.
        self.git("rm", "-q", "--cached", "Lab.env", "lab.env.local", "sub/.env.local", "nul.txt", "late-nul.txt")
        self.assertIn("u16.txt", self.gate("--staged").stderr)

    def test_symlinks_are_scanned(self):
        self.stage("t.txt", "fine\n")
        self.git("commit", "-qm", "base", "--no-verify")
        (self.repo / "t.txt").unlink()
        (self.repo / "t.txt").symlink_to("/home/personalname/secret")
        self.git("add", "t.txt")
        self.assertIn("t.txt:1", self.gate("--staged", "--public").stderr)
        (self.repo / "dl").symlink_to("/nowhere/personalname")
        self.assertIn("dl:1", self.gate("--all", "--public").stderr)

    def test_lab_env_model_key_is_a_known_secret(self):
        (self.repo / "lab.env").write_text("MODEL_KEY=  keyvalue-0123456789abcdef  \n")
        self.stage("notes.txt", "pasted keyvalue-0123456789abcdef\n")
        self.assertIn("secret files", self.gate("--staged").stderr)

    def test_merge_and_push_paths_are_gated(self):
        shutil.copytree(HERE / ".githooks", self.repo / ".githooks")
        self.git("config", "core.hooksPath", ".githooks")
        self.stage("base.txt", "base\n")
        self.git("commit", "-qm", "base")
        self.git("checkout", "-qb", "side")
        self.stage("leak.txt", "personalname\n")
        self.git("commit", "-qm", "side", "--no-verify")
        self.git("checkout", "-q", "-")
        merge = subprocess.run(["git", "merge", "--no-ff", "-m", "merge", "side"], cwd=self.repo, env=self.env,
                               capture_output=True, text=True)
        self.assertNotEqual(merge.returncode, 0, "a merge bringing a leak passed")
        subprocess.run(["git", "merge", "--abort"], cwd=self.repo, capture_output=True)
        self.git("cherry-pick", "side")  # the commit hooks do not run here: pre-push is the backstop
        remote = self.tmp / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
        self.git("remote", "add", "origin", str(remote))
        push = subprocess.run(["git", "push", "-q", "origin", "HEAD"], cwd=self.repo, env=self.env,
                              capture_output=True, text=True)
        self.assertNotEqual(push.returncode, 0, "a push carrying a leak passed")
        self.assertIn("leak.txt", push.stderr)
        # A force-push over a remote tip this clone never fetched must still be checked.
        other = self.tmp / "other"
        subprocess.run(["git", "push", "-q", "--no-verify", str(remote), "HEAD~1:refs/heads/main"], cwd=self.repo,
                       env=self.env, check=True, capture_output=True)
        subprocess.run(["git", "clone", "-q", "-b", "main", str(remote), str(other)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(other), "-c", "user.name=O", "-c", "user.email=o@example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "z"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(other), "push", "-q", "--no-verify", "origin", "HEAD:main"],
                       check=True, capture_output=True)
        force = subprocess.run(["git", "push", "-q", "--force", "origin", "HEAD:main"], cwd=self.repo, env=self.env,
                               capture_output=True, text=True)
        self.assertNotEqual(force.returncode, 0, "a force-push over an unfetched tip passed")
        # An annotated tag's own message is checked, not only the commit it points at.
        subprocess.run(["git", "reset", "-q", "--hard", "HEAD~1"], cwd=self.repo, check=True)
        self.git("tag", "-a", "v1", "-m", "personalname tag")
        tag = subprocess.run(["git", "push", "-q", "origin", "v1"], cwd=self.repo, env=self.env,
                             capture_output=True, text=True)
        self.assertNotEqual(tag.returncode, 0, "an annotated tag with a leak in its message was pushed")
        # A ref NAME is published too: a lightweight tag or branch named with a denied string.
        self.git("tag", "personalname-x")
        light = subprocess.run(["git", "push", "-q", "origin", "personalname-x"], cwd=self.repo, env=self.env,
                               capture_output=True, text=True)
        self.assertNotEqual(light.returncode, 0, "a ref named with a denied string was pushed")
        branch = subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/personalname-notes"], cwd=self.repo,
                                env=self.env, capture_output=True, text=True)
        self.assertNotEqual(branch.returncode, 0, "a branch named with a denied string was pushed")

    def test_lab_secret_file_values_are_refused(self):
        secret = Path(self.env["HOME"]) / ".config/labtools/kali-mcp-token"
        secret.parent.mkdir(parents=True)
        secret.write_text("Q" * 40 + "\n")
        self.stage("notes.txt", "token " + "Q" * 40 + "\n")
        result = self.gate("--staged")
        self.assertEqual(result.returncode, 1)
        self.assertIn("secret files", result.stderr)

    def test_hooks_run_the_gate(self):
        hooks = self.repo / ".githooks"
        shutil.copytree(HERE / ".githooks", hooks)
        self.git("config", "core.hooksPath", ".githooks")
        self.stage("notes.txt", "personalname\n")
        result = subprocess.run(["git", "commit", "-qm", "x"], cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("leak-gate: refused", result.stderr)
        self.stage("notes.txt", "fine\n")
        result = subprocess.run(["git", "commit", "-qm", "personalname"], cwd=self.repo, env=self.env,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        result = subprocess.run(["git", "commit", "-qm", "fine"], cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class LabCheck(unittest.TestCase):
    def run_main(self, checks):
        lines = []
        rc = labcheck.main(checks, env=dict(labenv.DEFAULTS), out=lines.append)
        return rc, lines

    def test_first_failure_fix_is_printed_and_skips_do_not_fail(self):
        def ok(env):
            return "fine"

        def skip(env):
            raise labcheck.Skip("not set up")

        def bad(fix):
            def check(env):
                raise labcheck.Fail("broken", fix)
            return check

        rc, lines = self.run_main([("a", ok), ("b", skip), ("c", bad("fix-c")), ("d", bad("fix-d"))])
        self.assertEqual(rc, 1)
        self.assertEqual(lines[:4], ["ok    a: fine", "skip  b: not set up", "FAIL  c: broken", "FAIL  d: broken"])
        self.assertEqual(lines[-1].strip(), "fix the first failure: fix-c")
        rc, lines = self.run_main([("a", ok), ("b", skip)])
        self.assertEqual(rc, 0)

    def test_missing_token_is_a_failure_with_a_fix(self):
        old = labcheck.TOKEN
        labcheck.TOKEN = Path(tempfile.gettempdir()) / "loki-no-such-token"
        self.addCleanup(setattr, labcheck, "TOKEN", old)
        with self.assertRaises(labcheck.Fail) as caught:
            labcheck.check_mcp_tools(dict(labenv.DEFAULTS))
        self.assertEqual(caught.exception.fix, f"{labenv.LOKI_DIR}/onboard")

    def test_dead_model_server_fails(self):
        env = dict(labenv.DEFAULTS, MODEL_URL="http://127.0.0.1:9/v1", MODEL_SWITCHER="none")
        with self.assertRaises(labcheck.Fail) as caught:
            labcheck.check_model_server(env)
        self.assertIn("start your model server", caught.exception.fix)

    def test_bad_url_or_crashing_check_is_reported_not_raised(self):
        env = dict(labenv.DEFAULTS, MODEL_URL="http://127.0.0.1:9/v1 x", MODEL_SWITCHER="none")
        with self.assertRaises(labcheck.Fail):
            labcheck.check_model_server(env)

        def boom(env):
            raise KeyError("x")

        rc, lines = self.run_main([("a", boom), ("b", lambda env: "fine")])
        self.assertEqual(rc, 1)
        self.assertTrue(lines[0].startswith("FAIL  a: labcheck error"))
        self.assertEqual(lines[1], "ok    b: fine")

    def test_tool_names_from_json_and_sse(self):
        body = '{"result": {"tools": [{"name": "kali_run"}, {"name": "kg_add"}]}}'
        self.assertEqual(labcheck.tool_names(body), {"kali_run", "kg_add"})
        self.assertEqual(labcheck.tool_names("event: message\ndata: " + body + "\n"), {"kali_run", "kg_add"})
        self.assertEqual(labcheck.tool_names("nope"), set())


STUB = """#!/usr/bin/env bash
echo "$(basename "$0") $*" >>"$STUB_LOG"
case "$(basename "$0") $*" in
  "systemctl --user show "*) exit 0 ;;
  *) exit 1 ;;
esac
"""
MUTATING = ("podman create", "podman start", "podman build", "podman secret", "podman rm", "systemd-run",
            "systemctl --user start", "systemctl --user daemon-reload", "systemctl --user reset-failed")


RECORD = """#!/usr/bin/env bash
printf '%s\\n' "$@" >>"$STUB_LOG.$(basename "$0")"
[[ "$1 $2" == "container exists" ]] && exit 1
exit 0
"""


class ContainerArgs(unittest.TestCase):
    """create-webui and create-agent with podman recorded: their arguments on the defaults match the
    running setup they replaced, and no key reaches them."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home, stubs = self.tmp / "home", self.tmp / "stubs"
        (self.home / ".config/labtools").mkdir(parents=True)
        (self.home / ".config/labtools/kali-mcp-token").write_text("t" * 64 + "\n")
        stubs.mkdir()
        for name in ("podman", "openssl"):
            (stubs / name).write_text(RECORD)
            (stubs / name).chmod(0o755)
        self.log = self.tmp / "log"
        # LOKI_LAB_ENV at a missing file pins the defaults even where onboard has written a lab.env.
        self.env = dict(os.environ, HOME=str(self.home), PATH=f"{stubs}:{os.environ['PATH']}", STUB_LOG=str(self.log),
                        LOKI_LAB_ENV=str(self.tmp / "no-lab.env"))

    def args(self, script):
        result = subprocess.run([str(HERE / script)], env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return (self.tmp / "log.podman").read_text().splitlines()

    def test_create_webui_defaults(self):
        args = self.args("create-webui")
        for expected in ("--network=pasta:--no-map-gw,-T,8080,-T,8090,-T,4000", "OPENAI_API_BASE_URL=http://127.0.0.1:8080/v1",
                         "OPENAI_API_KEY=local", "DEFAULT_MODELS=local-big", "127.0.0.1:3000:3000"):
            self.assertIn(expected, args)

    def test_create_agent_defaults_and_model_env(self):
        args = self.args("create-agent")
        for expected in ("--network=pasta:--map-host-loopback,169.254.1.1", "OPENAI_HOST=http://169.254.1.1:8080",
                         "OPENAI_BASE_PATH=v1/chat/completions", "GOOSE_MODEL=local-big", "GOOSE_PROVIDER=openai",
                         "GOOSE_CONTEXT_LIMIT=32768", "source=ai-agent-model-key,type=env,target=OPENAI_API_KEY"):
            self.assertIn(expected, args)
        self.assertNotIn("OPENAI_API_KEY=local", args)
        config = (self.home / ".local/share/ai-agent/goose/config.yaml")
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        self.assertIn("Bearer " + "t" * 64, config.read_text())


class EngageVenice(unittest.TestCase):
    def test_venice_override_sets_host_and_path(self):
        engage = load_script("engage_v", HERE / "engage")
        key = Path(tempfile.mkdtemp()) / "litellm-key"
        self.addCleanup(shutil.rmtree, key.parent)
        key.write_text("sk-test\n")
        engage.LITELLM_KEY = key
        env = engage.model_env(engage.VENICE_MODEL)
        self.assertEqual((env["OPENAI_HOST"], env["OPENAI_BASE_PATH"]), (engage.PROXY_IN_CONTAINER, "v1/chat/completions"))
        self.assertEqual(engage.model_env(engage.DEFAULT_MODEL), {})


class OnboardDryRun(unittest.TestCase):
    def test_dry_run_on_a_fresh_machine_changes_nothing(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        home, stubs, log = tmp / "home", tmp / "stubs", tmp / "calls.log"
        home.mkdir()
        stubs.mkdir()
        for name in ("podman", "systemctl", "systemd-run"):
            (stubs / name).write_text(STUB)
            (stubs / name).chmod(0o755)
        env = dict(os.environ, HOME=str(home), PATH=f"{stubs}:{os.environ['PATH']}", STUB_LOG=str(log))
        had_env = (HERE / "lab.env").exists()
        result = subprocess.run([str(HERE / "onboard"), "--dry-run"], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(home.iterdir()), [], "a dry run created files in HOME")
        self.assertEqual((HERE / "lab.env").exists(), had_env)
        calls = log.read_text() if log.exists() else ""
        for verb in MUTATING:
            self.assertNotIn(verb, calls)
        for step in ("create-agent", "create-webui", "kali-mcp.service", "would run: ln -s", "labcheck",
                     "would ask for a Venice API key", "dl-kali"):
            self.assertIn(step, result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=1)
