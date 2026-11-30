"""Fixed numbers from Requirements 19-22.

These are stated values, not tunable settings. Each one is checked by
tests/test_constants.py.
"""

# Dense-file detection (Req 19.2)
DENSE_FIRST_LINES = 50  # leading non-empty lines checked for the long-line test
DENSE_LONG_LINE = 1000  # a line longer than this makes a file dense
DENSE_AVG_LINE = 300  # average non-empty line length above this makes a file dense

# Dense-file excerpts (Req 19.7)
DENSE_WINDOW_LINES = 5  # context lines on each side of a hit
DENSE_LINE_CLIP = 240  # characters kept per line

# Possession evidence (Req 20.4, 20.5)
MAX_DIFF_EXCERPTS = 3
MAX_LOCATIONS_PER_CLASS = 3
MAX_LOCATIONS_TOTAL = 15

# GulyabaniGrimoire header and coverage (Req 21.1, 21.4, 21.5)
HEADER_MAX_CHARS = 1200  # reserved header size inside the bundle budget
NAME_CLIP = 60  # file name length in labels, header and card
LARGEST_FILES_LISTED = 25
COVERAGE_CAP_CONFIDENCE = 0.5

# Untrusted-data boundary nonce (Req 22.1): 16 bytes = 128 bits (at least 96 required)
NONCE_BYTES = 16

# Version of the detection rules, stored with each verdict (verdicts.ruleset_version).
# A cached verdict is reused only while this is unchanged (Req 14.3). Raised from
# "1" to "2" together with migration 002 (coverage, Requirements 19-22).
RULESET_VERSION = "11"  # Raised from "10" after the live-window review and the audit triage (docs/ruleset-11-changes.md). "10" was raised from "8" for the first measurement: low signals are not a verdict, and the
# raw_ip, invisible_unicode, tunnel_service, child_process, credential and ai_injection rules were made precise
# (docs/ruleset-9-changes.md); raised again to "10" after the independent set (docs/ruleset-10-changes.md). Results measured under "8" are kept and not quoted as the current ruleset.
# "8" came from loopback-only addresses in the wallet rule and `// ` prose lines.
# "7" came from the yaml-scan false-alarm fix: 0.0.0.0, U+00A0, popular-list Evil Twin exemption.
# "6" came from Group 28b: XML/SVG namespace identifiers are not external URLs.
# "5" came from Group 27b: the Stage 1 floor (AI may not lower deterministic checks).
