# Loki

A local red-team lab: Open WebUI and a goose agent drive a disposable Kali VM through one audited
tool server, with an engagement scope gate, a findings store and role recipes on top. The model
is yours to choose: any server that speaks the OpenAI API (llama.cpp, vLLM, Ollama, a cloud
provider). The VM is online by default: it reaches the internet, the LAN and any VPN, and not the
host's loopback services. `kali-vm start isolated` gives it no route at all. The WebUI container is
limited on the host's loopback only: it keeps outbound network, so it relies on its own telemetry
settings and offline mode.

```
Open WebUI ─┐                 ┌─ model server (lab.env MODEL_URL)  ← default
            ├─ kali-mcp :8090 ─ ssh :2222 ─ Kali VM (online or isolated)
goose ──────┘
            └─ litellm :4000 ── api.venice.ai  ← venice-tee, optional, selectable per chat
```

The lab.env model is the default everywhere. The optional `venice-tee` cloud model (Venice, through
a LiteLLM proxy on `:4000`) is a deliberate per-chat / per-run choice, never an automatic fallback,
and sending to it leaves the machine, so it is off unless chosen.

Use it only against systems you own or are authorized to test.

## Install

Linux with systemd user units, podman, QEMU/KVM, `passt`, `xorriso`, OpenSSH, OpenSSL, Python 3.

```bash
git clone <this repo> loki && cd loki
./onboard --dry-run     # what it would do, changing nothing
./onboard               # set up, then run the health check
kali-vm provision       # once the image download finishes: about 15 minutes, 15 GB
```

`onboard` is safe to re-run: each step checks first and skips what is done. It creates `lab.env`
from `lab.env.example`, the secrets in `~/.config/labtools/`, starts the pinned Kali image download
as a user unit, builds the agent container, creates the WebUI container, installs the `kali-mcp`
user unit and the role recipes, links the commands into `~/.local/bin` (an existing file there is
left alone), applies WebUI's settings and runs `labcheck`. It asks for an optional Venice key; Enter
skips it, and nothing cloud is wired. [docs/GUIDE.md](docs/GUIDE.md) walks through a first run,
another model, and troubleshooting.

### Settings

`lab.env` (gitignored) names the model. Every key is optional:

| Key | Default | Means |
|---|---|---|
| `MODEL_URL` | `http://127.0.0.1:8080/v1` | any OpenAI-compatible endpoint |
| `MODEL_KEY` | `local` | its key; stored in WebUI through its API and given to the agent as a podman secret |
| `MODEL_NAME` | `local-big` | the model id; WebUI's default model and goose's |
| `MODEL_CONTEXT` | `32768` | the context goose plans for |
| `MODEL_SWITCHER` | `none` | an optional command that starts the model server with a profile: `<command> up <profile>`, `ensure <profile>`, `status`. `webui` passes `quick` (or `lab`, `fast`), `agent` passes `$AGENT_PROFILE` (default `fast`) |
| `MODEL_UNIT` | `none` | the systemd user unit the switcher runs the model as; `webui` keeps a running one on its profile |
| `CTXKEEP_DIR` | `~/.local/src/ctxkeep` | an optional ctxkeep checkout, used only with a model on this host (it sends no key); `none` turns it off, also for a WebUI where it was on |

The containers read lab.env when they are created, so after changing any `MODEL_*` key recreate them
(`podman rm -f openwebui ai-agent`, then `./onboard`). `./setup-webui.py` alone updates WebUI's
connection and default model.

Runtime state stays outside the repo on every machine: secrets in `~/.config/labtools/`, VM images,
outputs, the audit log and findings in `~/.local/share/kali-vm/`, the agent's config in
`~/.local/share/ai-agent/goose/`, and the agent's workspace in `~/ai-workspace/`.

## Use

| Command | Does |
|---|---|
| `webui` | start WebUI and the tool server, open it; with `MODEL_SWITCHER`, also start the model (`quick`) |
| `webui lab` | with `MODEL_SWITCHER`, the same on its `lab` profile |
| `webui stop` | stop WebUI; the model stays loaded |
| `labcheck` | test every link from a chat to the VM and print the fix for the first failure; read-only |
| `agent` | an interactive goose in the agent container (`create-agent` makes it) |
| `kali-vm start` | boot the VM, and start the `kali-mcp` unit if it is not up |
| `kali-vm stop` | shut the VM down; the tool server stays up and reports it unreachable |
| `kali-vm start isolated` | boot with no route out (`kali-vm stop` first) |
| `kali-vm check` | online: internet works, model services do not, and it lists host services reachable through other addresses. Isolated: nothing reachable. Exit 1 if wrong |
| `kali-vm usb` | list adapters passed to the VM and on this machine |
| `kali-vm usb add 0bda:8812` | pass a USB adapter through; prints the root commands to finish |
| `kali-vm reset` | throw away all changes in the VM |
| `kali-vm ssh` | a shell in the VM |
| `kali-vm log 20` | the last 20 finished commands a model ran; `audit.jsonl` also has each start, refusal and `kg_*` call |
| `engage add --role recon "..."` | queue an objective for a role in the active engagement |
| `engage list` | show the objective queue and each session's outcome |
| `engage run` | dispatch the next ready objective as a fresh goose session (`--all`, `--id`, `--auto`; `--model venice-tee` routes it through the Venice proxy) |
| `engage session` | open an interactive agent you drive: open-ended or `--role`; `--mode` sets tool approval (`smart_approve` default), `--resume` continues the last open-ended session, `--model venice-tee` for DeepSeek |
| `litellm start` / `stop` | the Venice consult proxy on `:4000` (also started by `webui`); being up sends nothing until `venice-tee` is chosen |
| `engage requeue --id OBJ-003` | set a blocked or stranded objective back to ready |
| `engage reset --yes` | clear the objective queue and session logs (not the findings store) |

In WebUI, ask for anything that needs the VM. The `Kali VM` tool is on by default for the lab.env model.
`webui` also starts the tool server, so chat stays quiet with the VM off. If that server is stopped,
chat still works and each message warns that it could not connect.
WebUI login: `admin@localhost`, password in `~/.config/labtools/webui-password`.

If WebUI says the Kali tool is not found while `labcheck` passes the tool server, run `./setup-webui.py`,
then `podman restart openwebui`, then open a NEW chat (an open chat keeps the old tool list).

## How it works

**`kali-mcp.py`** is the only door from a model into the VM. It speaks MCP over HTTP, needs a
bearer token, and refuses any browser `Origin` or unknown `Host`. The SSH key stays on the host,
so a client can run commands but cannot take the key. Output above 6,000 characters is cut in the
reply and kept whole in `~/.local/share/kali-vm/outputs/`, readable with `kali_output`.
Each call is added to `audit.jsonl`. Failure, timeout and an unreachable VM are reported differently.

**Engagement scope gate** (`scope_gate.py`). If `~/.config/labtools/engagement-scope.json` exists,
`kali_run` parses the network target out of each command and refuses it before dispatch when it is not
in scope — a distinct, audited result (`event: "refused"`), nothing runs. With no file the gate is off.
The scope file (an allowlist of hosts, IPs/CIDRs, URLs, plus an out-of-scope denylist; see
`engagement-scope.example.json`) is modeled on the RoE idea: forbidden cloud-metadata endpoints and
sensitive TLDs (`.gov/.mil/.edu/.int`) are denied by default. The gate is **defense-in-depth over the
VM's network isolation, not a sandbox** — it inspects URL/IP/CIDR/`host:port`/`user@host` tokens and a
bare hostname only for known network tools; an obfuscated target can evade it (`scope_gate.py` lists
exactly what it does and does not catch). Arm it by copying the example to
`~/.config/labtools/engagement-scope.json`; disarm by deleting that file.

**Findings store** (`findings_store.py`). `kg_add` records a host, service, credential, finding or note in
the engagement's store and links it to nodes already there; `kg_query` reads them back with their links.
It is one SQLite file per engagement, `~/.local/share/kali-vm/engagements/<engagement_name>/kg.sqlite`,
named by `engagement_name` in the scope file (no scope file, or a scope file without a name: `default`). It stays on disk between goose
sessions and server restarts. A finding is labelled `FIND-001` onwards and carries the Decepticon fields
`verification_status` (verified, false_positive, unverified), `verification_rationale`, `result_kind`,
`report_status` and `evidence`. Evidence is a list of `kali_run` ids, checked against `outputs/` and
`audit.jsonl`: an id must be a run made under the same engagement, and evidence is never removed. A call
that sets verified or false_positive must carry its own rationale and a new id of a run that finished and
started after the finding was recorded and after its last verdict (to the second; a finding created
with its verdict in one call may cite any finished run of the engagement). Once a finding has a
verdict, its `result_kind` and rationale change only with a new verdict or a step back to unverified, so
the verdict and what it claims rest on the log. Free-text fields such as a title stay editable, so read
a verified finding's rationale and evidence, not only its title. To reset an engagement, delete its folder;
`kali-vm reset` does not touch it. Deleting the scope file also switches the store to `default`: the
engagement's findings stay on disk and come back with the file.

**Role profiles** (`goose-profiles/`). Five goose recipes give the agent a role for an
authorized engagement: `recon` (observations with evidence), `exploit` (prove a mechanism with a
negative control; records findings unverified), `finding_verifier` (re-run a fresh proof and set
the verdict), `finding_reporter` (complete a verified finding's text; does not retest), and `decepticon`
(plan objectives and say which role runs next). `./install-profiles` copies them into the agent's
recipe dir (re-run after editing one); in the agent container, `goose recipe list` shows them and
`goose run --recipe recon` starts one. They reuse the tools that exist — `kali_run`/`kali_output`
reach the VM through the scope gate, `kg_add`/`kg_query` are the findings store — so a finding's
evidence is `kali_run` ids the store checks against the log, not free-text. `check-profiles.py`
gates that the recipes only call tools that exist.

**Orchestrator** (`engage`). Runs each objective as a *fresh* goose session against a role recipe,
so the roles work as a loop instead of being started by hand. `engage add --role recon "..."` queues
an objective in the active engagement (the scope file's `engagement_name`, else `default`);
`engage run` dispatches the next ready one with `goose run --recipe <role> --params objective=<handoff>` in the
agent container, captures the transcript under `~/ai-workspace/<engagement>/plan/sessions/`, and marks
it `done`, `blocked`, or `truncated` — the last when goose hit `--max-turns` and paused to ask whether
to continue (goose exits 0 there as it does on success, so the transcript, not the exit code, tells the
two apart; requeue it or re-run with a higher `--max-turns`). The handoff names the in-scope targets and tells the role to read the
findings store first. Sessions share that store, so recon's nodes are there when exploit runs. By
default a dispatched session inherits the agent's approve-each posture; `--auto` runs it hands-off
(`GOOSE_MODE=auto`) and is refused without a scope file, since the scope gate is then the only guard.
`engage` does no offensive work itself.

For interactive work, `engage session` opens an agent you drive in the terminal instead of a headless
run: open-ended (`goose session`) or `--role <recipe>`, on the local model or `--model venice-tee`.
It stays interactive, so the agent can stop and ask you for data or a decision, and `--mode` sets only
tool approval — `smart_approve` (default: writes/destructive ask, reads run), `approve` (every tool),
or `auto` (none, so it needs a scope file like `run --auto`). `--resume` continues the most recent
open-ended session (or `--name <n>`) the way a coding agent picks a conversation back up; it is refused
with `--role`, which renders a fresh recipe each run. It reuses the same Venice wiring and
key-by-name ferrying as `run`.

**`kali-vm`** runs QEMU as your user. The base image is read-only and all changes go to an overlay,
so `reset` is instant and installs last until then. Online mode and provisioning use `passt --no-map-gw
--ipv4-only`: the guest reaches the LAN, a host VPN's IPv4 addresses and the internet, not the host's
loopback services. Isolated mode uses QEMU's `restrict=on`, which removes every route out. A base counts
as ready only after a real boot passes `kali-vm check`.

**`kali-mcp` unit.** `onboard` installs the tool server as a user unit (`units/kali-mcp.service.in`) with
`Restart=on-failure`, so a crash or stray kill heals itself. `kali-vm start` and `webui` start it on demand;
`kali-vm stop` leaves it up, and each call then reports the VM unreachable.

**`labcheck`** walks the path a chat takes: the model server, the unit, `:8090` refusing an unauthenticated
call, `tools/list` with the token from the host and from inside the WebUI container, WebUI's tool
connection, each model's Kali tool, the Venice proxy, the VM's SSH. It changes no setup (signing in to
WebUI only updates its last-seen time).

**`create-webui`** gives the container the host loopback ports it needs: the model server's when it is on
loopback, 8090 and 4000. The image is pinned by digest, and login is on because any web page can reach
loopback by DNS rebinding. ctxkeep is mounted only when present and the model is on this host. **`setup-webui.py`** applies settings through
the API and can be re-run.

**`create-agent`** builds the agent image (`agent-image/`) and creates the `ai-agent` container: goose with
the lab's tool server, the lab.env model reached at the host-gateway address `169.254.1.1`, and the model key
as a podman secret. goose's config is written once and never overwritten.

**Venice consult tier** (`litellm-config.yaml`, `create-litellm`, `litellm`). An optional LiteLLM
proxy on `:4000` fronts one Venice model, served as `venice-tee` (the e2ee/TEE model, so a chat
that carries real target data stays in an enclave). It is a selectable model in the dropdown and a
`--model` for `engage`, never a fallback: the local model is the default and the proxy sends
nothing until `venice-tee` is chosen. The proxy drops Venice's default system prompt
(`include_venice_system_prompt=false`) so each step is steered only by the role recipe. The Venice
API key (`~/.config/venice/key`) and the generated proxy key (`~/.config/labtools/litellm-key`)
are podman secrets and are ferried to goose by env name only — never in argv, the image or the
committed config. There is no proxy-side spend cap: the only controls are approve-mode and Venice's
own daily cap, so a cloud run is a deliberate act.

## Limits

- Online, the guest's traffic leaves as this laptop, with its address, and any host service bound beyond loopback
  (`0.0.0.0`) is reachable through the host's other addresses. `kali-vm check` lists them.
- WebUI runs tool calls with no approval, and the VM is online by default. goose still asks before each one.
- Wi-Fi needs a USB adapter passed through; the laptop's internal one carries the host's own network.
  Passthrough has not been tested with a real adapter.
- ctxkeep, when used, compacts once per user message, so one very long tool loop in a single turn is not compacted.
- The agent image runs upstream installers unpinned at build time (goose's install script, `go install @latest`,
  uv); rebuilding it can bring different versions.
- `onboard` cannot be fully exercised on a machine that already runs an older setup of this lab: it refuses
  to install the `kali-mcp` unit over a running transient one, and skips containers that exist.
- The model reports tool output faithfully in the tests so far, but it does not always notice
  what is missing: it did not remark that a server it had just started was absent from a scan.
- The cloud image's checksum has no GPG signature; apt packages inside are signed.
- Evidence is checked when it is cited. Cleaning `outputs/` later leaves findings pointing at missing runs,
  and nothing flags it.
- The scope gate parses targets from the command text, so it is bypassable by design (obfuscated IPs,
  runtime-built hosts, nested shells, bare single-label hosts outside a URL). It reduces blast radius;
  the VM network modes (`isolated`/online) remain the real containment.

## Tests

```bash
./verify   # bash syntax, the leak gate, the recipe gate, both test suites
```

`test_kali_mcp.py` runs real HTTP against a fake ssh, no VM. `test_loki.py` covers lab.env, the leak gate,
`labcheck` and `onboard --dry-run` with podman and systemd stubbed.

## Contributing

Commits pass a leak gate (`tools/leak-gate`, wired by `onboard` through `core.hooksPath`): it refuses key and
token shapes, the values of the lab's own secret files and lab.env's key, secret file names, binary files,
any file over 1 MiB, and the personal strings in a denylist kept outside the repo
(`~/.config/labtools/leak-denylist.txt`; empty means none), in the files, the message and the commit
identity. It runs on commit and merge, and `pre-push` re-checks every outgoing commit, which covers
cherry-picks, rebases and `--no-verify`. Without the denylist a commit is refused, so the choice is deliberate.
Two optional lines in the denylist: `identity-ok:<regex>` lets a public commit identity (a GitHub noreply
address) carry a handle that stays refused in file contents, and `require-utc` refuses commit and tag dates
outside UTC (commit with `TZ=UTC0 git commit`).

## Licence

Apache-2.0. See `LICENSE` and `NOTICE` (work adapted from BitterSecurity/Decepticon).
