"""Verify the eBPF subset without importing unrelated daemon API changes."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def contract(root):
    data = subprocess.check_output([
        "buf", "build", str(root), "--as-file-descriptor-set",
        "--exclude-source-info", "-o", "-#format=json",
    ])
    files = {f["name"]: f for f in json.loads(data)["file"]}
    service, = (s for s in files["daemon/started_service.proto"]["service"]
                if s["name"] == "StartedService")
    rpc, = (m for m in service["method"] if m["name"] == "GetEBPFDiagnostics")
    return files["daemon/started_service.proto"]["package"], rpc, files["daemon/ebpf_diagnostics.proto"]


def version(path, name):
    return int(re.search(rf"\b{name}\s*=\s*(\d+)", path.read_text())[1])


parser = argparse.ArgumentParser()
parser.add_argument("sing_box", type=Path)
parser.add_argument("--sync", action="store_true")
args = parser.parse_args()
if version(args.sing_box / "adapter/ebpf.go", "EBPFDiagnosticsSchemaVersion") != version(
        Path("src/api/ebpf.ts"), "SUPPORTED_EBPF_SCHEMA_VERSION"):
    raise SystemExit("Update dashboard support for the sing-box diagnostics schema")

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "daemon").mkdir()
    for name in ("started_service.proto", "ebpf_diagnostics.proto"):
        shutil.copyfile(args.sing_box / "daemon" / name, root / "daemon" / name)
    expected = contract(root)
    if args.sync:
        shutil.copyfile(root / "daemon/ebpf_diagnostics.proto", "proto/daemon/ebpf_diagnostics.proto")
    if expected != contract("proto"):
        raise SystemExit("GetEBPFDiagnostics or eBPF descriptors differ from sing-box")
