"""FW-1 test entry point that is broken on purpose.

If the control plane ever imported it, it would leave a marker at $FW1_MARKER (set only in the
test process, never in the task's environment). Inside the task it fails with a clear reason.
"""
import os

_marker = os.environ.get("FW1_MARKER")
if _marker:
    with open(_marker, "w", encoding="utf-8") as f:
        f.write("imported outside the sandbox")

raise RuntimeError("this module is broken on purpose")
