"""One-time recording of a real Marketplace response (task 4.5).

A person runs this once. The test suite never runs it and never uses the network.

    uv run python scripts/record_marketplace_fixture.py [publisher.name]

It saves the response for one well-known benign extension (default:
redhat.vscode-yaml) to tests/fixtures/marketplace_response.json.

Fields the identity check reads (gulyabani/filter/marketplace.py):
    results[0].extensions[0].displayName
    results[0].extensions[0].publisher.publisherName
    results[0].extensions[0].versions[0].properties[]  (key/value pairs; the key
        "Microsoft.VisualStudio.Services.Links.Source" or "...Links.GitHub" holds
        the repository URL)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from gulyabani.config import Settings
from gulyabani.filter.marketplace import (
    build_query,
    make_marketplace_http,
)

DEFAULT_ID = "redhat.vscode-yaml"
OUTPUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "marketplace_response.json"


def main(argv: list[str]) -> int:
    extension_id = argv[1] if len(argv) > 1 else DEFAULT_ID
    namespace, _, name = extension_id.partition(".")
    settings = Settings(_env_file=None)
    with make_marketplace_http(settings) as http:
        url = f"{settings.marketplace_api_url.rstrip('/')}/extensionquery"
        body = http.post_json(url, build_query(namespace, name)).body
    data = json.loads(body)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Saved {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
