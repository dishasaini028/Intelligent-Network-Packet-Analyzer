import json
import hashlib
import os
from datetime import datetime


def convert_sets(obj):
    """
    Recursively converts all sets to sorted lists
    so that JSON serialization works properly.
    """
    if isinstance(obj, set):
        return sorted(list(obj))
    elif isinstance(obj, dict):
        return {k: convert_sets(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [convert_sets(i) for i in obj]
    return obj


def forensic_log(state, run_dir):

    # Convert sets to lists before JSON serialization
    clean_state = convert_sets(state)

    data = {
        "timestamp":  datetime.utcnow().isoformat(),
        "final_state": clean_state
    }

    raw = json.dumps(data, sort_keys=True).encode()

    data["hash"] = hashlib.sha256(raw).hexdigest()

    file_path = os.path.join(run_dir, "forensic_log.json")

    with open(file_path, "w") as f:
        json.dump(data, f, indent=4)

    print(f"[+] Forensic log saved: {file_path}")