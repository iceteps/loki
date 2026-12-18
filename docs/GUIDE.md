# Loki user guide

The README says what each part is. This guide is the order to do things in.

## 1. First run

1. Install the packages the README lists, then clone the repo anywhere.
2. Preview: `./onboard --dry-run`. Each step says "already done" or what it would run. Nothing changes.
3. Run `./onboard`. Expect:
   - a question for an optional Venice key (Enter skips it);
   - the Kali image download starting as the `dl-kali` user unit. It survives a closed terminal;
     follow it with `journalctl --user -fu dl-kali`;
   - the agent image build, which takes a while the first time;
   - `labcheck` at the end. On a fresh machine it fails on the model server until one is running,
     and reports the VM as off. Both are expected at this point.
4. Start your model server, or let `webui` start it if you set `MODEL_SWITCHER` in `lab.env`.
5. When the download is done: `kali-vm provision`. It takes about 15 minutes and 15 GB, and finishes
   by booting the VM and checking its network.
6. `kali-vm start`, `webui`, then `labcheck`. Every line should be `ok` (or `skip` for the Venice
   proxy if you have no key).

## 2. Daily use

```bash
webui              # WebUI in the browser, tool server up
kali-vm start      # the VM (online); kali-vm start isolated for no route out
labcheck           # when something looks wrong
kali-vm stop       # done for the day; the tool server stays up
```

In WebUI, ask for what needs the VM; the Kali tool is on for the default model. For a terminal
agent: `agent` (open-ended goose), or `engage session` for the lab's role recipes and scope rules.

## 3. An engagement

1. Copy `engagement-scope.example.json` to `~/.config/labtools/engagement-scope.json` and set
   `engagement_name`, `in_scope` and `out_of_scope`. The gate is armed from the next command on.
2. Queue work: `engage add --role recon "map the web app on juice-shop"`, then `engage run`.
3. Read results: `engage list`, and the findings with `kg_query` from any role.
4. Disarm the gate by deleting the scope file. The engagement's findings stay on disk.

## 4. Another model

Edit `lab.env`:

```bash
MODEL_URL=https://api.example.com/v1
MODEL_KEY=sk-...
MODEL_NAME=the-model-id
MODEL_SWITCHER=none
```

Then recreate both containers, which read lab.env when they are created (`onboard` re-runs
`setup-webui.py` for WebUI's connection and default model):

```bash
podman rm -f openwebui ai-agent
./onboard
```

A model needs native function calling to drive the Kali tool. ctxkeep is used only with a model on
this host, since it calls the model without a key.

## 5. Adding the Venice cloud model later

```bash
install -D -m 600 /dev/null ~/.config/venice/key
$EDITOR ~/.config/venice/key     # paste the key
./create-litellm
./setup-webui.py                 # adds venice-tee to the dropdown
```

`webui` starts the proxy with WebUI from then on. Choosing `venice-tee` sends the chat to Venice.

## 6. Troubleshooting

Run `labcheck` first and fix the first failed line; later lines often fail because of it.

| Symptom | Fix |
|---|---|
| WebUI: "tool not found" or the Kali tool is missing, `labcheck` passes the tool server | `./setup-webui.py`, `podman restart openwebui`, then open a NEW chat. An open chat keeps the tool list it started with |
| `kali-mcp unit is not installed` | `./onboard` |
| onboard: "a transient kali-mcp unit is running" | an older setup runs the tool server; `systemctl --user stop kali-mcp`, then `./onboard` |
| tool server answers but WebUI's container cannot reach it | `podman rm -f openwebui && ./create-webui && ./setup-webui.py` |
| `venice-tee` answers 400 "Image content is not supported" | the model has no vision; do not attach images to it |
| the VM does not boot | `journalctl --user -u kali-vm -n 30` and `~/.local/share/kali-vm/console.log` |
| a commit is refused by `leak-gate` | it names the file and line; remove the secret or personal string. A missing denylist: create `~/.config/labtools/leak-denylist.txt` |

Open WebUI's container logs are in UTC; the host journal and `audit.jsonl` use local time.

## 7. Removing it

```bash
podman rm -f openwebui ai-agent litellm
podman secret rm ai-agent-model-key openwebui-secret
podman secret rm litellm-venice-key litellm-master-key
systemctl --user stop kali-vm kali-net kali-mcp
rm ~/.config/systemd/user/kali-mcp.service
systemctl --user daemon-reload
```

Chats and WebUI settings are in the `openwebui-data` volume (`podman volume rm openwebui-data`).
VM images, findings and logs are in `~/.local/share/kali-vm/`, secrets in `~/.config/labtools/`.
Delete them only once you have kept what you need.
