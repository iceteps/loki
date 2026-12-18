# Loki decisions

Append-only. Each entry: what was chosen, the one-line WHY, and what it binds. A reversal is struck
through with its reason, never deleted.

## Tool server (kali-mcp.py)
- The tool server is the only door from a model into the VM: MCP over HTTP on loopback `:8090`, a
  bearer token, any browser `Origin` and unknown `Host` refused. The SSH key stays on the host. WHY: a
  client can run commands but cannot take the key. Binds kali-mcp.py.
- Every call is audited to `audit.jsonl`; failure, timeout, unreachable VM and refusal are distinct
  results. Output over 6,000 characters is cut in the reply and kept whole on disk. WHY: about 2,000
  tokens per reply keeps ten calls inside a 32k context. Binds kali-mcp.py.
- `setup-webui.py` overwrites WebUI's tool server list whole. WHY: it is the only writer; a server
  added by hand in the page is lost on re-run. Binds setup-webui.py.

## Scope gate (scope_gate.py)
- Refusal happens in `kali_run` BEFORE ssh dispatch, audited as event "refused". WHY: one door, and
  the scope logic stays unit-testable alone. Binds scope_gate.py, kali-mcp.py.
- Normalization, matching and precedence (forbidden destination, sensitive TLD, out of scope, in-scope
  allowlist) are ported from Decepticon's roe, with its trailing-dot fix and shared vectors. WHY: that
  matching is hard-won; re-deriving it would reintroduce the bypasses it fixes. Binds scope_gate.py.
- No scope file means the gate is off; a present file is enforced, an unreadable one fails closed.
  WHY: the lab runs many non-network commands; default-deny would break ordinary use.
- Target extraction is conservative and tool-aware: URLs, IP/CIDR, host:port and user@host always; a
  bare hostname only for known network tools. LIMITATION: obfuscated targets can evade it. The gate is
  defense-in-depth over the VM's network modes, never a substitute. Binds scope_gate.py.
- A CIDR target is in scope only if it is a subnet of an in-scope CIDR; deny checks trigger on
  overlap. WHY: a scan must stay inside the allowed range and stop if it touches anything denied.
- A file extension that is also a public TLD would make the gate fail open; the TLD-free invariant on
  `_NON_HOST_EXTS` is pinned by a test that must grow with the set. Binds scope_gate.py, test_kali_mcp.py.

## Findings store (findings_store.py)
- SQLite, one file per engagement, named by the scope file's `engagement_name` (`default` without
  one); an unreadable scope file refuses kg calls. WHY: the scope is the engagement, so a second
  config could drift from it. Binds findings_store.py, kali-mcp.py.
- Evidence is kali_run ids only, append-only, each checked against kept output and a `start` audit
  record of the same engagement. WHY: the model cannot write outputs or the audit log, so a cited id
  is a claim the log can check. LIMITATION: checked at citation time only.
- A verdict (verified / false_positive) needs its own rationale and a NEW finished run that started
  after the finding and its last verdict; once given, the claim fields are frozen until a new verdict.
  WHY: re-execute, never verify from an earlier verdict. Binds findings_store.py.
- Tests never send a real network command through kali_run: the fake ssh runs on the host.

## Role recipes (goose-profiles/)
- Five goose recipes (recon, exploit, finding_verifier, finding_reporter, decepticon) with no
  `extensions:` block, so each inherits the agent's tools. WHY: kali_run and kg_* are one extension;
  role discipline is in the prompt, and the token stays out of version control.
- `install-profiles` copies (never links) the recipes into the agent's recipe dir. WHY: a link into
  the repo dangles inside the container.
- `check-profiles.py` gates that a recipe only names tools that exist and declares the `objective`
  parameter rendered as `{{ objective | indent(2) }}`. WHY: goose substitutes the value into the YAML
  before parsing, so a multiline handoff needs the indent to stay in the block scalar.

## Orchestrator (engage)
- Each objective runs as a fresh `goose run --recipe <role> --params objective=<handoff>` in the
  agent container; the queue is `~/ai-workspace/<slug>/plan/objectives.jsonl`. WHY: a fresh process
  is a clean context; goose forbids `--recipe` with `--text`.
- Role names are derived from the recipe files. WHY: adding a recipe needs no second edit.
- `--auto` (and `session --mode auto`) is refused without a scope file with a non-empty allowlist.
  WHY: auto removes per-tool approval, so the scope gate must be a real boundary.
- A run that hit `--max-turns` is marked `truncated`, never `done`, read from goose's transcript.
  WHY: goose exits 0 for both; a non-completion is never reported as success. A test pins goose's
  exact wording.
- `engage session` opens an interactive goose (open-ended, or `--role`), `smart_approve` by default;
  `--resume` is refused with `--role`. WHY: a role renders a fresh recipe, so there is nothing to resume.

## Venice consult tier (optional)
- LiteLLM fronts only Venice, on loopback `:4000`; WebUI and goose keep their direct connection to
  the lab.env model as the default. WHY: the default path never gains a failure point.
- Only the e2ee/TEE model is offered, served as `venice-tee`. WHY: a cloud chat may carry target data.
- Venice's default system prompt is dropped (`include_venice_system_prompt=false`). WHY: each step is
  steered by the role recipe alone, and the prompt is not paid for on every call.
- No proxy-side spend cap; the provider's own cap and approve-mode are the controls. A LiteLLM
  `max_budget` is a one-line add.
- Keys never touch argv, an image or a committed file: podman secrets in, env names only to goose.

## Setup layer (2026-12-18)
- Code lives only in this repo; machine settings in `lab.env` (gitignored, template committed).
  WHY: one place to fix, so nothing has to be copied between setups.
- Paths come from the script's own location (`readlink -f`, through `~/.local/bin` links); runtime
  state keeps fixed homes under `~/.config/labtools`, `~/.local/share/kali-vm`,
  `~/.local/share/ai-agent` and `~/ai-workspace`. WHY: the repo can live anywhere; existing state
  needs no migration. `test_loki.py` refuses any fixed checkout path. Binds lib/labenv.sh, labenv.py.
- The model is any OpenAI-compatible endpoint (`MODEL_URL`); a model switcher command (`MODEL_SWITCHER`, `MODEL_UNIT`) and ctxkeep
  are optional, used only when present. WHY: the lab runs on machines without either. lab.env is
  parsed, never sourced, so it cannot run code. Binds lib/labenv.sh, labenv.py, lab.env.example.
- `MODEL_KEY` never sits in container arguments: WebUI gets it through its API, the agent container
  as a podman secret. Binds create-webui, setup-webui.py, create-agent.
- The agent's model is container env set from lab.env at creation (`GOOSE_PROVIDER`, `GOOSE_MODEL`,
  `OPENAI_HOST`, `OPENAI_BASE_PATH`), overriding goose's config, which is written once. WHY: a config
  written once froze the model at the first onboard. Every `MODEL_*` change means recreating the
  containers. Binds create-agent, engage (model_env overrides host AND path for Venice).
- ctxkeep is used only with a model on this host. WHY: it calls the model with no key. `CTXKEEP_DIR=none`
  also deactivates a filter an earlier run registered. Binds lib/labenv.sh, labenv.py, setup-webui.py.
- kali-mcp is a user unit installed by `onboard`, `Restart=on-failure`, started on demand by
  `kali-vm start` and `webui` (one shared `start_tool_server`), not at login. WHY: one launch instead of
  two duplicated ones; nothing needs the server before either command runs. `onboard` refuses to
  install it over a running transient unit of the same name. Binds units/kali-mcp.service.in,
  lib/labenv.sh, onboard.
- `labcheck` walks the chat path in order and prints the fix for the first failure; it changes no
  setup. WHY: one command finds which link broke. Binds labcheck.
- `onboard` is idempotent and has `--dry-run`, proven to touch nothing with podman and systemd
  stubbed. It never overwrites an existing `~/.local/bin` entry, container, or goose config, and does
  not provision the VM (a long step, printed as the next command). Binds onboard, test_loki.py.
- Leak gate (`tools/leak-gate` via `core.hooksPath`): token shapes, the lab's secret file values and
  lab.env's MODEL_KEY, files over 1 MiB, secret file names in any case, binary files (public takes text
  only), symlink targets, and a personal-string denylist kept outside the repo; the commit identity and
  message are checked too. pre-commit, pre-merge-commit and commit-msg guard local commits; pre-push
  re-checks every outgoing commit, the backstop for cherry-picks, rebases and --no-verify. A missing
  denylist fails closed. WHY: the list itself must not be published, an absent list must be a
  deliberate choice, and review found six paths around a commit-only gate. A secret split across lines
  or encoded is beyond any line scan (accepted). Binds tools/leak-gate, .githooks/.
- Denylist directives (2026-12-19): `identity-ok:<regex>` exempts one public commit identity from the
  denylist (a GitHub noreply handle), while the same strings stay refused in file contents;
  `require-utc` refuses non-UTC commit and tag dates. WHY: the handle is public on the hosting site
  anyway, but a date offset tells the author's time zone. Binds tools/leak-gate.
- The model switcher is two neutral settings (`MODEL_SWITCHER`, `MODEL_UNIT`), default off. WHY: public
  names no machine-specific tool; a machine's own lab.env names its switcher. Binds lib/labenv.sh,
  labenv.py, webui, agent, labcheck.
- Apache-2.0 with a NOTICE crediting Decepticon (Apache-2.0). WHY: matches the upstream licence of
  the adapted scope matching, record shape and roles. Binds LICENSE, NOTICE.
