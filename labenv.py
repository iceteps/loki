"""lab.env for the Python tools: the settings with their defaults, parsed the same way as lib/labenv.sh.

The keys and defaults are also in lib/labenv.sh and lab.env.example: change all three together.
"""

import json
import os
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

LOKI_DIR = Path(__file__).resolve().parent
DEFAULTS = {
    "MODEL_URL": "http://127.0.0.1:8080/v1",
    "MODEL_KEY": "local",
    "MODEL_NAME": "local-big",
    "MODEL_CONTEXT": "32768",
    "MODEL_SWITCHER": "none",
    "MODEL_UNIT": "none",
    "CTXKEEP_DIR": "~/.local/src/ctxkeep",
}
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
# The agent container reaches the host's loopback at this address (podman pasta --map-host-loopback).
CONTAINER_HOST_GATEWAY = "169.254.1.1"


def load(path=None):
    """The settings. Unknown keys are ignored, as lib/labenv.sh does; a leading ~ is expanded.
    LOKI_LAB_ENV points at another file, as in lib/labenv.sh."""
    env = dict(DEFAULTS)
    path = Path(path or os.environ.get("LOKI_LAB_ENV") or LOKI_DIR / "lab.env")
    if path.is_file():
        for line in path.read_text().splitlines():
            if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, value = (part.strip() for part in line.split("=", 1))
            if key in env:
                env[key] = value
    for key in ("MODEL_SWITCHER", "CTXKEEP_DIR"):
        if env[key].startswith("~"):
            env[key] = str(Path(env[key]).expanduser())
    return env


def ctxkeep_filter(env):
    """ctxkeep's WebUI filter file, or None when ctxkeep is off, not present, or the model is not on
    this host (ctxkeep calls the model with no key). lib/labenv.sh ctxkeep_dir applies the same rule."""
    if env["CTXKEEP_DIR"] == "none" or urlsplit(env["MODEL_URL"]).hostname not in LOOPBACK:
        return None
    path = Path(env["CTXKEEP_DIR"]) / "webui_filter.py"
    return path if path.is_file() else None


def for_container(url):
    """MODEL_URL as a container sees it: a loopback host becomes the host-gateway address."""
    parts = urlsplit(url)
    if parts.hostname in LOOPBACK:
        netloc = CONTAINER_HOST_GATEWAY + (f":{parts.port}" if parts.port else "")
        parts = parts._replace(netloc=netloc)
    return urlunsplit(parts)


def goose_endpoint(url):
    """(OPENAI_HOST, OPENAI_BASE_PATH) for goose, which takes the server and the path apart. engage's
    model_env overrides both for the Venice proxy (COUPLING, see .claude/FILEMAP.md)."""
    parts = urlsplit(for_container(url))
    host = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    path = parts.path.strip("/")
    return host, (path + "/" if path else "") + "chat/completions"


GOOSE_CONFIG = """\
GOOSE_MODE: approve
GOOSE_PROVIDER: openai
GOOSE_MODEL: {model}
GOOSE_TELEMETRY_ENABLED: false
extensions:
  kali:
    type: streamable_http
    name: kali
    enabled: true
    description: Run commands in the Kali VM, online by default
    uri: http://{gateway}:8090/mcp
    headers:
      Authorization: Bearer {token}
    envs: {{}}
    env_keys: []
    timeout: 900
  developer:
    type: builtin
    name: developer
    enabled: true
    bundled: true
    timeout: null
  fetch:
    type: stdio
    name: fetch
    enabled: true
    cmd: uvx
    args:
    - mcp-server-fetch
    envs: {{}}
    timeout: 300
  filesystem:
    type: stdio
    name: filesystem
    enabled: true
    cmd: npx
    args:
    - -y
    - '@modelcontextprotocol/server-filesystem'
    - /workspace
    envs: {{}}
    timeout: 300
"""


def goose_config(env, token):
    """goose's config.yaml for the agent container: the kali tool server plus the extensions the role
    recipes rely on (developer, fetch, filesystem). The token is the tool server's bearer token."""
    # A JSON string is valid YAML, so any model id (slashes, @, "1.5", "yes") stays a string.
    return GOOSE_CONFIG.format(model=json.dumps(env["MODEL_NAME"]), gateway=CONTAINER_HOST_GATEWAY, token=token)


def kali_mcp_unit():
    """units/kali-mcp.service.in for this checkout. The path is quoted and escaped for systemd, so a
    space, %, $, quote or backslash in it survives ExecStart's word splitting and specifiers."""
    path = str(LOKI_DIR / "kali-mcp.py")
    for char, escaped in (("\\", "\\\\"), ('"', '\\"'), ("%", "%%"), ("$", "$$")):
        path = path.replace(char, escaped)
    return (LOKI_DIR / "units/kali-mcp.service.in").read_text().replace("@KALI_MCP@", path)


if __name__ == "__main__":
    # For the bash tools: goose-endpoint, goose-config <token file>, kali-mcp-unit.
    import sys

    settings = load()
    if sys.argv[1:] == ["goose-endpoint"]:
        print(*goose_endpoint(settings["MODEL_URL"]))
    elif sys.argv[1:] == ["kali-mcp-unit"]:
        sys.stdout.write(kali_mcp_unit())
    elif len(sys.argv) == 3 and sys.argv[1] == "goose-config":
        sys.stdout.write(goose_config(settings, Path(sys.argv[2]).read_text().strip()))
    else:
        sys.exit("usage: labenv.py goose-endpoint | goose-config <token file> | kali-mcp-unit")
