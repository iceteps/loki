#!/usr/bin/env python3
"""Gate for the goose role recipes in this directory.

Audit-once-gate-forever class: a recipe must not instruct the model to CALL a
tool that does not exist in this lab's goose config. The reviewer found the
class by hand; this check keeps it from coming back.

Checks, per goose-profiles/*.yaml:
  1. Parses as YAML and carries the required recipe keys.
  2. Every callable-shaped `name(` reference names a tool that exists, UNLESS the
     recipe explicitly says the tool is absent (a negation on the same line) — the
     orchestrator deliberately names `task()` to forbid it.
  3. Declares the `objective` parameter and renders `{{ objective }}` in its prompt,
     because `engage` dispatches the handoff as `--params objective=...`; a rename or
     drop would silently lose the handoff (the coupling FILEMAP warns about).

Run from anywhere: `python3 goose-profiles/check-profiles.py`. Exit 0 = clean,
1 = a recipe failed, 2 = no recipes found. `goose recipe validate <name>` (needs
the agent container) is the companion schema check; this runs on the host.
"""
import pathlib
import re
import sys

import yaml

# Tools the lab's goose actually exposes as callable through the kali extension.
# This mirrors the "name" values in kali-mcp.py TOOLS; keep the two in step
# (FILEMAP). NOTE: the developer/filesystem/fetch extensions expose their own real
# tools (a shell, a text editor, fetch); current recipes name those in prose only,
# never in call shape. If a future recipe legitimately CALLS one, add its exact
# tool name here (verify the name against the live tool list first) — do not just
# silence the gate.
ALLOWED = {"kali_run", "kali_output", "kg_add", "kg_query"}
# Tools a recipe may NAME only to forbid them; each mention must sit in a CLAUSE
# that negates it (the orchestrator names `task()` to say it does not exist). Grow
# this list (with the negation in the prose) rather than ALLOWED.
FORBIDDEN_MENTION = {"task"}
NEGATION = re.compile(r"\b(no|not|never|without|cannot|don't)\b", re.I)
REQUIRED_KEYS = ("version", "title", "description", "instructions")
# A call-shaped token: an identifier immediately followed by "(", capturing whether
# it was in backticks. Tool references in a recipe must be backticked so they route
# through ALLOWED; a bare token is either a stray tool call or English.
CALL_RE = re.compile(r"(`?)([a-z_][a-z0-9_]*)\(")
# Bare "word(" that is ordinary English, not a tool call: workflow(s), index(es).
ENGLISH_PAREN = re.compile(r"^(s|es|ies)\)")
# Clause boundaries, so a negation must apply to the forbidden token, not merely
# share its line with an incidental "no".
CLAUSE_SEP = re.compile(r"[;:.,]|—")  # ; : . , and em dash
# minijinja template expressions ({{ objective | indent(2) }}) are substitutions and
# filters, not tool-call prose — blank them (same width, to keep column positions)
# before the call-shape scan so a filter like indent(2) is not read as a bare call.
TEMPLATE_EXPR = re.compile(r"\{\{.*?\}\}")


def _clause(line, pos):
    """The run of `line` around index `pos`, bounded by clause separators."""
    left = 0
    right = len(line)
    for m in CLAUSE_SEP.finditer(line):
        if m.end() <= pos:
            left = m.end()
        elif m.start() >= pos:
            right = m.start()
            break
    return line[left:right]


def check(path):
    errors = []
    text = path.read_text()
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return [f"not valid YAML: {e}"]
    if not isinstance(doc, dict):
        return ["top level is not a mapping"]
    for key in REQUIRED_KEYS:
        if not doc.get(key):
            errors.append(f"missing or empty key: {key}")

    # Coupling gate (audit-once-gate-forever): `engage` dispatches the per-run handoff
    # as `--params objective=<handoff>`, so every role recipe MUST declare an `objective`
    # parameter AND render `{{ objective }}` in its prompt — rename the key, drop the
    # param, or forget the placeholder and the dispatched session silently loses its
    # handoff. `goose recipe validate` catches a half-rename/drop but is a manual,
    # container-only companion; this is the host-side automated guard. See FILEMAP.
    params = doc.get("parameters") or []
    if not any(isinstance(p, dict) and p.get("key") == "objective" for p in params):
        errors.append("missing the `objective` parameter — engage dispatches the handoff "
                      "as --params objective=...; without it the handoff is dropped (FILEMAP)")
    elif not re.search(r"\{\{\s*objective\b", doc.get("prompt") or ""):
        # The placeholder must use the `indent` filter ({{ objective | indent(2) }}):
        # goose substitutes the value into the YAML then parses it, so a multiline
        # handoff needs its continuation lines indented to stay in the `prompt: |`
        # block scalar. Accept any {{ objective ... }} form here; the live render is
        # the proof the filter is right.
        errors.append("declares `objective` but its prompt never renders {{ objective }}, "
                      "so the dispatched handoff is dropped")

    for i, line in enumerate(text.splitlines(), 1):
        line = TEMPLATE_EXPR.sub(lambda m: " " * (m.end() - m.start()), line)
        for m in CALL_RE.finditer(line):
            backticked, name = m.group(1) == "`", m.group(2)
            if not backticked:
                # Bare token: allow only ordinary English parentheticals.
                if ENGLISH_PAREN.match(line[m.end():]):
                    continue
                errors.append(f"line {i}: bare `{name}(` — a tool reference must be "
                              f"in backticks (so it is checked), and English should "
                              f"not be written in call shape")
                continue
            if name in ALLOWED:
                continue
            if name in FORBIDDEN_MENTION:
                if not NEGATION.search(_clause(line, m.start())):
                    errors.append(f"line {i}: names forbidden tool `{name}(` "
                                  f"without saying, in the same clause, it is absent")
                continue
            errors.append(f"line {i}: `{name}(` is not in the gate's known tool set "
                          f"(ALLOWED); add it if it is a real tool, else remove it")
    return errors


def main():
    here = pathlib.Path(__file__).resolve().parent
    recipes = sorted(here.glob("*.yaml"))
    if not recipes:
        print("no recipes found", file=sys.stderr)
        return 2
    failed = 0
    for path in recipes:
        errors = check(path)
        if errors:
            failed += 1
            print(f"FAIL {path.name}")
            for e in errors:
                print(f"  - {e}")
        else:
            print(f"ok   {path.name}")
    if failed:
        print(f"\n{failed} recipe(s) failed", file=sys.stderr)
        return 1
    print(f"\nall {len(recipes)} recipe(s) clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
