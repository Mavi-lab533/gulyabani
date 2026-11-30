# Watch: scans a fixed list of popular Open VSX extensions with the rules only (no AI, no key), whenever the computer is on.
# It reads each extension from the registry in memory and never runs extension code. The point is a record over time:
# a new version of a trusted extension shows up as a new card, and the version diff can then say what changed.
# Cards are saved as JSON under samples\watch (never committed); one line per scan goes to samples\watch\watch-log.jsonl.
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent $PSScriptRoot)
$ids = @(
  "ms-python.python", "golang.Go", "rust-lang.rust-analyzer", "esbenp.prettier-vscode", "dbaeumer.vscode-eslint",
  "eamodio.gitlens", "PKief.material-icon-theme", "Vue.volar", "llvm-vs-code-extensions.vscode-clangd", "Dart-Code.dart-code",
  "bradlc.vscode-tailwindcss", "DavidAnson.vscode-markdownlint", "streetsidesoftware.code-spell-checker", "tamasfe.even-better-toml",
  "hashicorp.terraform", "usernamehw.errorlens", "vscodevim.vim", "yzhang.markdown-all-in-one", "Gruntfuggly.todo-tree"
)
New-Item -ItemType Directory -Force samples\watch\cards | Out-Null
foreach ($id in $ids) {
  $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
  $file = "samples\watch\cards\$id-$stamp.json"
  $out = uv run gulyabani scan $id --no-ai --output json 2>&1 | Out-String
  $code = $LASTEXITCODE
  Set-Content -Path $file -Value $out -Encoding UTF8
  $line = @{ utc = $stamp; extension = $id; exit = $code; bytes = $out.Length; card = $file } | ConvertTo-Json -Compress
  Add-Content -Path samples\watch\watch-log.jsonl -Value $line
}
