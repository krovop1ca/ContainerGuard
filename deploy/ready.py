"""Confirm the control channel and listener. Activation is restricted to root."""
from pathlib import Path
import time
from containerguard.cli.main import request

for _ in range(60):
    try:
        if Path("/run/cg10-plugin/cg10.sock").is_socket():
            result = request({"command":"rules"})
            if result["ok"] and len(result["data"]["rules"]) == 8:
                break
    except OSError:
        pass
    time.sleep(.15)
else:
    raise SystemExit("policy or listener unavailable")
