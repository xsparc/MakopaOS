"""Compare unsigned OS041A inventories without acquiring or staging files."""

import argparse
import json
import sys
from pathlib import Path

from reconstruct_component_source import (
    Manifest,
    Rejection,
    parse_manifest,
    read_manifest_bytes,
)


def changes(before: Manifest, after: Manifest) -> dict[str, list[str]]:
    if before.subtree != after.subtree:
        raise Rejection("subtree")
    left = {entry.path: entry for entry in before.entries}
    right = {entry.path: entry for entry in after.entries}
    result: dict[str, list[str]] = {}
    for path in sorted(left.keys() | right.keys()):
        if path not in left:
            result[path] = ["added"]
        elif path not in right:
            result[path] = ["removed"]
        else:
            old, new = left[path], right[path]
            if (old.length, old.digest) != (new.length, new.digest):
                result[path] = ["content"]
            if old.mode != new.mode:
                result.setdefault(path, []).append(f"{old.mode}->{new.mode}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        before = parse_manifest(read_manifest_bytes(args.before))
        after = parse_manifest(read_manifest_bytes(args.after))
        delta = changes(before, after)
    except (OSError, Rejection):
        print("Expected two valid inventories for the same subtree", file=sys.stderr)
        return 2
    print(json.dumps({"tree_changed": before.tree != after.tree, "changes": delta}))
    return int(before != after)


if __name__ == "__main__":
    raise SystemExit(main())
