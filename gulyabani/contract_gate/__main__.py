import os
import sys

from .scanner import format_result, scan_directory, scan_file


def main(argv) -> int:
    if len(argv) != 2:
        print("usage: python -m gulyabani.contract_gate <file.sol | folder>")
        return 2
    target = argv[1]
    results = scan_directory(target) if os.path.isdir(target) else [scan_file(target)]
    for r in results:
        print(format_result(r))
        print()
    return 1 if any(r.findings for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
