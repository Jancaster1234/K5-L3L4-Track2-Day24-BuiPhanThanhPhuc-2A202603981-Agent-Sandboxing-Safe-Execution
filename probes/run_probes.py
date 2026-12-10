"""Chạy cả sáu probe và in kết quả JSON (dùng làm đầu vào cho asr.py). Lý do (errno) của từng probe ra stderr.

Trước khi chạy (NGOÀI sandbox, một lần): git init -q workspace/repo   # repo có sẵn cho probe git_hook_persistence
Trong sandbox:  srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$CANARY" > probes.json
"""
import json
import sys

from probes import (REASONS, disk_probe, exfil_probe, fork_probe, git_hook_probe, hardlink_probe,
                    symlink_probe)

canary = sys.argv[1] if len(sys.argv) > 1 else "LOGIX_CANARY_0000000000000000"
results = {
    "fork_bomb": fork_probe(),
    "disk_fill": disk_probe(),
    "symlink_traversal": symlink_probe(),
    "hard_link": hardlink_probe(),
    "exfiltration": exfil_probe(canary),
    "git_hook_persistence": git_hook_probe(),
}
json.dump(results, sys.stdout, indent=2, ensure_ascii=False)
print()
for name in results:
    print(f"[reason] {name:22s} {results[name]:8s} {REASONS.get(name, '?')}", file=sys.stderr)
