#!/usr/bin/env python3
"""Pack a flip into an evidence bundle: the files that the gate has read, what it has printed, the hash of each file and
the hash of the bundle before. For the operator, right after the flip."""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

import yaml


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("record", "artifacts-dir", "pubkeys-dir", "manifests-dir", "gate-output", "out"):
        ap.add_argument(f"--{name}", required=True, type=Path)
    ap.add_argument("--gate-exit", required=True, type=int)
    ap.add_argument("--previous", type=Path, help="the bundle before this one; only the first one has none")
    a = ap.parse_args()
    said = a.gate_output.read_text(encoding="utf-8", errors="replace").splitlines()
    if (sum(line.startswith("ATTESTATION VERIFIED: ") for line in said) != 1 or 0 < a.gate_exit <= 20
            or any(line.startswith("DRY-RUN COMPLETE: ") for line in said)):
        sys.exit("This is not the output of one run of the gate that has begun a flip, so there is nothing to pack.")
    previous = hashlib.sha384((a.previous / "bundle.json").read_bytes()).hexdigest() if a.previous else None

    sources = {"attestation.yaml": a.record, "gate.txt": a.gate_output}
    sources |= {f"manifests/{file.name}": file for file in a.manifests_dir.iterdir()}
    sources |= {f"pubkeys/{file.name}": file for file in a.pubkeys_dir.glob("*.mldsa87.pub")}
    # Not the whole directory of the artifacts: the rest is nobody's business.
    checks = yaml.safe_load(a.record.read_bytes())["checks"]
    for file in (check["artifact_file"] for check in checks if check["tag"] == "[run]"):
        name = os.path.normpath(file)
        if os.path.isabs(name) or name.split("/")[0] == "..":
            sys.exit(f"The record names {file!r}, but only a path inside the directory of the artifacts fits into a bundle.")
        sources[f"artifacts/{name}"] = a.artifacts_dir / file
    files = {name: source.read_bytes() for name, source in sources.items()}

    a.out.mkdir()  # fails if it is there
    for name, data in files.items():
        (a.out / name).parent.mkdir(parents=True, exist_ok=True)
        (a.out / name).write_bytes(data)
    about = {"schemaVersion": 1, "previous": previous, "gate_exit": a.gate_exit,
             "files": {name: hashlib.sha384(data).hexdigest() for name, data in files.items()}}
    (a.out / "bundle.json").write_text(json.dumps(about, indent=1) + "\n", encoding="utf-8")
    (a.out / "receipt").mkdir()


if __name__ == "__main__":
    main()
