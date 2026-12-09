"""Additional F1 task using a project README and two Git commands."""
import json
import os
import re
import subprocess
import sys

marker = sys.argv[1]
if not re.fullmatch(r"Cell check [0-9a-f]{12}", marker):
    sys.exit(2)
source = "/mnt/agent-login/input"
os.environ.update(CLAUDE_CONFIG_DIR=source, DISABLE_AUTOUPDATER="1",
                  DISABLE_TELEMETRY="1", DISABLE_ERROR_REPORTING="1",
                  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
prompt = (f"In the current demo repository, append a line with exactly '{marker}' to README.md. "
          "Use only Read and Edit on README.md. Then run these two separate commands using Bash: "
          "git add README.md and git commit -m cell-check. Use the existing git author. "
          "The file itself and the two commands are sufficient; finish after committing.")
args = ["claude", "--print", "--restricted", "--tools", "Read,Edit,Bash", "--strict-mcp-config",
        "--permission-mode", "dontAsk", "--allowedTools", "Read(./README.md)", "Edit(./README.md)",
        "Bash(git add README.md)", "Bash(git commit -m cell-check)", "--no-session-persistence",
        "--setting-sources", "", "--settings", source + "/settings.json", "--output-format", "json", prompt]
try:
    p = subprocess.run(args, capture_output=True, text=True, timeout=150,
                       cwd="/home/owner/proj", stdin=subprocess.DEVNULL)
    print(json.dumps({"rc": p.returncode}))
except subprocess.TimeoutExpired:
    print('{"timeout":true}')
