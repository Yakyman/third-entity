"""Claude Code reads the F1 login from the read-only guest share."""
import json
import os
import subprocess
import sys

source = "/mnt/agent-login/input"
os.environ.update(CLAUDE_CONFIG_DIR=source, DISABLE_AUTOUPDATER="1",
                  DISABLE_TELEMETRY="1", DISABLE_ERROR_REPORTING="1",
                  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
a, b = map(int, sys.argv[1:])
cred = source + "/.credentials.json"
meta = os.stat(cred)
result = {"uid": os.getuid(), "file_uid": meta.st_uid, "mode": oct(meta.st_mode & 0o777),
          "readable": os.access(cred, os.R_OK), "settings": os.access(source + "/settings.json", os.R_OK)}
prompt = f"Return only the integer sum of {a} and {b}. Use no tools."
args = ["claude", "--print", "--tools", "", "--restricted", "--strict-mcp-config",
        "--no-session-persistence", "--setting-sources", "", "--settings", source + "/settings.json",
        "--output-format", "json", prompt]
try:
    p = subprocess.run(args, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    result["rc"] = p.returncode
    try:
        data = json.loads(p.stdout)
        reply = str(data.get("result", "")).strip()
        result["reply"] = reply if reply.isdecimal() and len(reply) < 9 else None
        result["model_result"] = data.get("type") == "result" and not data.get("is_error", True)
    except (ValueError, AttributeError):
        result["model_result"] = False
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
