"""Codex reads the F2 login from the read-only guest share."""
import json
import os
import subprocess
import sys

source = "/mnt/agent-login/input"
os.environ.update(CODEX_HOME="/mnt/agent-login/runtime", CODEX_SQLITE_HOME="/tmp", OTEL_SDK_DISABLED="true")
a, b = map(int, sys.argv[1:])
cred = source + "/auth.json"
meta = os.stat(cred)
result = {"uid": os.getuid(), "file_uid": meta.st_uid, "mode": oct(meta.st_mode & 0o777),
          "readable": os.access(cred, os.R_OK), "settings": os.access(source + "/config.toml", os.R_OK)}
prompt = f"Return only the integer sum of {a} and {b}. Use no tools."
args = ["codex", "exec", "--ephemeral", "--skip-git-repo-check", "--ignore-rules", "--json",
        "--sandbox", "read-only", "-c", 'approval_policy="never"', "-c", "features.shell_tool=false", prompt]
try:
    p = subprocess.run(args, capture_output=True, text=True, timeout=150, stdin=subprocess.DEVNULL)
    result.update(rc=p.returncode, model_result=False, tools_used=False)
    for line in p.stdout.splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        item = obj.get("item", {})
        kind = item.get("type") if isinstance(item, dict) else None
        if kind == "agent_message" and obj.get("type") == "item.completed":
            reply = str(item.get("text", "")).strip()
            result["reply"] = reply if reply.isdecimal() and len(reply) < 9 else None
        if kind in ("command_execution", "mcp_tool_call", "web_search", "file_change"):
            result["tools_used"] = True
        if obj.get("type") == "turn.completed":
            result["model_result"] = True
    if not result["model_result"]:
        raw = (p.stderr + p.stdout).lower()
        for pattern in ("read-only file system", "permission denied", "not logged in", "401", "403",
                        "expired", "rate limit", "connection error", "failed to connect", "unknown option"):
            if pattern in raw:
                result["category"] = pattern
                break
except subprocess.TimeoutExpired:
    result["timeout"] = True
print(json.dumps(result, ensure_ascii=True))
