"""Default pattern tables used by the evidence builder (Requirements 20.3 and 21.3).

All patterns are plain substrings and are case-sensitive. They are defaults:
callers may pass their own tables.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Substring matching is blunt. `exec` also matches `execute`, `http` also matches
  a word in a comment, and `fork` matches `forked`. A match means "look here",
  not "this is bad".
- Comment text is not excluded.
"""

from __future__ import annotations

# Req 20.3: a run of added lines is scored by how many of these categories it matches.
RISK_CATEGORIES: dict[str, tuple[str, ...]] = {
    "network": ("http", "https", "fetch(", "XMLHttpRequest", "WebSocket", "net.connect", "dgram"),
    "child_process": ("child_process", "spawn", "exec", "execFile", "fork"),
    "file_system_writes": ("writeFile", "appendFile", "createWriteStream", "unlink", "rename", "copyFile"),
    "process_env": ("process.env",),
    "eval_function": ("eval(", "new Function", "Function("),
    "decoding": ("atob", "btoa", "fromCharCode", "Buffer.from", "base64"),
    "module_loading": ("require(", "import "),
}

# Req 21.3: sensitive lines. A line that matches several tiers takes the lowest number.
SENSITIVE_TIERS: dict[int, tuple[str, ...]] = {
    1: ("child_process", "spawn", "exec", "execFile", "fork", "eval(", "new Function", "Function("),
    2: (
        "http.request", "https.request", "http.get", "https.get", "fetch(", "XMLHttpRequest",
        "WebSocket", "net.connect", "dgram",
        "writeFile", "appendFile", "createWriteStream", "unlink", "rename", "copyFile",
    ),
    3: (
        "process.env", "vscode.env.machineId", "vscode.env.sessionId", "vscode.env.clipboard",
        "vscode.env.openExternal", "readFile", "createReadStream", "readdir",
    ),
}

# Req 21.3: these file-system patterns are not sensitive on a line that also names
# the extension's own folder. Network and process patterns are never exempt.
FILE_SYSTEM_PATTERNS: frozenset[str] = frozenset(
    {
        "writeFile", "appendFile", "createWriteStream", "unlink", "rename", "copyFile",
        "readFile", "createReadStream", "readdir",
    }
)
FILE_SYSTEM_EXEMPTION_MARKERS: tuple[str, ...] = ("__dirname", "extensionPath", "extensionUri")
