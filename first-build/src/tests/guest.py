"""Root-side test decisions. stdin/stdout carry requests to the VM host commands."""
import importlib
import json
import os
import subprocess
import sys


class Guest:
    def __init__(self, name, variant):
        self.name, self.variant = name, variant
        self.counter = 0

    def _request(self, op, *args, **kwargs):
        self.counter += 1
        print(json.dumps(dict(id=self.counter, op=op, args=args, kwargs=kwargs)), flush=True)
        line = sys.stdin.readline()
        if not line:
            raise EOFError("server closed the test channel")
        reply = json.loads(line)
        if reply["id"] != self.counter:
            raise RuntimeError("unexpected server response number")
        if "error" in reply:
            raise RuntimeError(reply["error"])
        return reply["value"]

    def start(self, desc=None):
        return self._request("start", desc)

    def stop(self, cell):
        return self._request("stop", cell)

    def verify(self, after_reboot=False):
        if after_reboot:
            raise ValueError("After-reboot checks must run after the guest script exits")
        return self._request("verify")

    def server(self, command, *args, input=None, timeout=30, check=True):
        result = self._request("server", command, *args, input=input, timeout=timeout)
        proc = subprocess.CompletedProcess([command, *args], **result)
        if check:
            proc.check_returncode()
        return proc

    def agent(self, cell, *args, **kwargs):
        return self.server("incell", cell, "--", *args, **kwargs)

    def root(self, *args, input=None, timeout=30, check=True):
        return subprocess.run(args, input=input, stdin=subprocess.DEVNULL if input is None else None,
                              capture_output=True, text=True, timeout=timeout, check=check)


def main():
    test, name, variant = sys.argv[1:]
    if os.getuid() != 0:
        raise PermissionError("root in VM required")
    try:
        observation = importlib.import_module(test).run(Guest(name, variant))
        status = "1"
    except AssertionError as exc:
        status, observation = "0", str(exc)
    except Exception as exc:
        status, observation = "none", str(exc) or type(exc).__name__
    print(json.dumps(dict(outcome=status, observation=observation)), flush=True)


if __name__ == "__main__":
    main()
