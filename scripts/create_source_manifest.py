"""Write an unsigned OS041A inventory for an explicitly selected Git commit."""

import argparse
import sys
from pathlib import Path

from reconstruct_component_source import Rejection, create_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument(
        "--revision", required=True, help="Full lowercase SHA-1 commit ID"
    )
    parser.add_argument("--subtree", required=True)
    parser.add_argument("--output", type=Path, required=True, help="New manifest file")
    args = parser.parse_args()
    try:
        data = create_manifest(args.repository, args.revision, args.subtree)
        with args.output.open("xb") as output:
            output.write(data)
    except (OSError, Rejection) as error:
        print(str(error) if isinstance(error, Rejection) else "io", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
