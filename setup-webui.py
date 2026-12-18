#!/usr/bin/env python3
"""Idempotent Open WebUI settings: the running container's API, no database edits. Run after create-webui."""

import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import labenv  # noqa: E402

BASE = "http://127.0.0.1:3000"
ENV = labenv.load()
# ctxkeep is optional: its filter is registered only when the checkout is present.
FILTER = labenv.ctxkeep_filter(ENV)
TOKEN = Path.home() / ".config/labtools/kali-mcp-token"
PASSWORD = Path.home() / ".config/labtools/webui-password"
# Present only once create-litellm has run; its absence means "no Venice tier", handled cleanly below.
LITELLM_KEY = Path.home() / ".config/labtools/litellm-key"


def call(path, payload=None, token=None, method=None):
    req = urllib.request.Request(BASE + path, method=method or ("POST" if payload is not None else "GET"),
                                 data=json.dumps(payload).encode() if payload is not None else None,
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


def sign_in():
    """Sign in, moving the account to the generated password. Auth is on: any web page can reach loopback."""
    email = "admin@localhost"
    if not PASSWORD.exists():
        old = os.umask(0o077)
        PASSWORD.write_text(secrets.token_urlsafe(24) + "\n")
        os.umask(old)
    password = PASSWORD.read_text().strip()
    try:
        return call("/api/v1/auths/signin", {"email": email, "password": password})["token"]
    except urllib.error.HTTPError:
        pass
    try:
        token = call("/api/v1/auths/signin", {"email": email, "password": "admin"})["token"]
        call("/api/v1/auths/update/password", {"password": "admin", "new_password": password}, token)
        return token
    except urllib.error.HTTPError:
        form = {"name": "admin", "email": email, "password": password}
        return call("/api/v1/auths/signup", form)["token"]


def main():
    token = sign_in()

    # The model server has one slot: every background task would queue in front of the real answer.
    task = call("/api/v1/tasks/config", token=token)
    task.update(ENABLE_TITLE_GENERATION=False, ENABLE_TAGS_GENERATION=False, ENABLE_FOLLOW_UP_GENERATION=False,
                ENABLE_SEARCH_QUERY_GENERATION=False, ENABLE_RETRIEVAL_QUERY_GENERATION=False,
                ENABLE_AUTOCOMPLETE_GENERATION=False)
    call("/api/v1/tasks/config/update", task, token)

    call("/ollama/config/update", {"ENABLE_OLLAMA_API": False, "OLLAMA_BASE_URLS": [], "OLLAMA_API_CONFIGS": {}}, token)
    # Connection 0 is the lab.env model server (default). Connection 1 is the LiteLLM Venice proxy, added only
    # when its key exists, and restricted to the venice-tee model so Venice cannot register its whole catalogue.
    # The Venice model is a deliberate per-chat switch; the lab.env model stays default (DEFAULT_MODELS in create-webui).
    openai_urls = [ENV["MODEL_URL"]]
    openai_keys = [ENV["MODEL_KEY"]]
    openai_configs = {"0": {"enable": True}}
    if LITELLM_KEY.exists():
        openai_urls.append("http://127.0.0.1:4000/v1")
        openai_keys.append(LITELLM_KEY.read_text().strip())
        openai_configs["1"] = {"enable": True, "model_ids": ["venice-tee"]}
    call("/openai/config/update", {"ENABLE_OPENAI_API": True, "OPENAI_API_BASE_URLS": openai_urls,
                                   "OPENAI_API_KEYS": openai_keys, "OPENAI_API_CONFIGS": openai_configs}, token)
    call("/api/v1/retrieval/embedding/update",
         {"RAG_EMBEDDING_ENGINE": "", "RAG_EMBEDDING_MODEL": "sentence-transformers/all-MiniLM-L6-v2",
          "RAG_EMBEDDING_BATCH_SIZE": 1}, token)

    evaluations = call("/api/v1/evaluations/config", token=token)
    evaluations["ENABLE_EVALUATION_ARENA_MODELS"] = False
    call("/api/v1/evaluations/config", evaluations, token)

    # The Kali tool server. Its token stays out of the image and arguments: it is only in this file and the database.
    call("/api/v1/configs/tool_servers", {"TOOL_SERVER_CONNECTIONS": [{
        "url": "http://127.0.0.1:8090/mcp", "path": "", "type": "mcp", "auth_type": "bearer",
        "key": TOKEN.read_text().strip(), "config": {"enable": True, "access_grants": []},
        "info": {"id": "kali", "name": "Kali VM", "description": "Run commands in the Kali VM, online by default"}}]}, token)

    # Native calls: the model returns structured tool calls, tested in verify.py --agent.
    params = {"function_calling": "native"}
    model = {"id": ENV["MODEL_NAME"], "name": ENV["MODEL_NAME"], "base_model_id": None, "params": params,
             "meta": {"description": f"The lab's default model, at {ENV['MODEL_URL']}", "toolIds": ["server:mcp:kali"]},
             "access_grants": [], "is_active": True}
    try:
        call("/api/v1/models/create", model, token)
    except urllib.error.HTTPError:
        call("/api/v1/models/model/update", model, token)

    # Venice (TEE) cloud consult: a selectable model, never a fallback. Served as "venice-tee" by the proxy;
    # can drive the Kali tool like the default model so a verify/report role can run against the proxy.
    if LITELLM_KEY.exists():
        venice = {"id": "venice-tee", "name": "venice-tee", "base_model_id": None,
                  "params": {"function_calling": "native"},
                  "meta": {"description": "Venice e2ee (TEE) cloud consult: a deliberate per-chat switch that "
                                          "sends the prompt to Venice. The lab's own model stays the default.",
                           "toolIds": ["server:mcp:kali"]},
                  "access_grants": [], "is_active": True}
        try:
            call("/api/v1/models/create", venice, token)
        except urllib.error.HTTPError:
            call("/api/v1/models/model/update", venice, token)

    if FILTER is None:
        # Off now, but an earlier run may have registered it: a global filter importing a ctxkeep the
        # container no longer mounts must not stay active.
        old = {f["id"]: f for f in call("/api/v1/functions/", token=token)}.get("ctxkeep")
        if old and old["is_active"]:
            call("/api/v1/functions/id/ctxkeep/toggle", {}, token)
        print("settings applied; ctxkeep off or not present, so no context filter")
        return
    fn = {"id": "ctxkeep", "name": "ctxkeep", "content": FILTER.read_text(),
          "meta": {"description": "Long chats outlive the model's context"}}
    existing = {f["id"]: f for f in call("/api/v1/functions/", token=token)}
    call("/api/v1/functions/id/ctxkeep/update" if "ctxkeep" in existing else "/api/v1/functions/create", fn, token)
    state = {f["id"]: f for f in call("/api/v1/functions/", token=token)}["ctxkeep"]
    if not state["is_active"]:
        call("/api/v1/functions/id/ctxkeep/toggle", {}, token)
    if not state["is_global"]:
        call("/api/v1/functions/id/ctxkeep/toggle/global", {}, token)

    state = {f["id"]: f for f in call("/api/v1/functions/", token=token)}["ctxkeep"]
    if not (state["is_active"] and state["is_global"]):
        sys.exit("ctxkeep filter is not active and global")
    print("settings applied; ctxkeep filter active and global")


if __name__ == "__main__":
    main()
