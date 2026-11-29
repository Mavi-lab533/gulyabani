# Bugfix Requirements Document

## Introduction

A real scan of `redhat.vscode-yaml 2.1.2026112008` exposed two defects. That extension is a development sample only. It is not part of the measurement manifest, and `measurements/manifest.json` must not be changed by this fix.

**Defect 1: plain text files are reported as "binary file".** `gulyabani/archive_reader.py` decodes an archive entry as text only when its extension is in `TEXT_EXTENSIONS`. Every other entry stays as bytes, and `unread_reason()` labels it `binary`. Files with no recognised extension or with a dotfile name, for example `extension/DCO` and `extension/.prettierignore`, are plain UTF-8 text. They are never scanned, and they appear under "Files not read" as "binary file". This is wrong in two ways: the content is skipped, and the label is false. An unread file also blocks a clean verdict, so a harmless extension is shown as "Could not be checked" only because of such a file.

**Defect 2: the wallet-secret match fires inside identifiers.** `SECRET_WORDS` in `gulyabani/filter/chain_refs.py` is a plain substring pattern with an optional separator (`private[\s_-]?key`). It matches the middle of the TypeScript keyword `TSPrivateKeyword`. The same pattern feeds the informational "Chain references" list and the `wallet_secret_with_outbound` signal, so a harmless identifier can be quoted as a wallet secret and, in a file that also has a `raw_ip` or `tunnel_service` signal, can raise a high signal.

Fix constraints from the maintainer:
- Failing tests are written first. The task list places them before any code change.
- Every existing malicious-detection test keeps passing. No existing assertion is loosened. If an existing assertion has to change on purpose, the change names the test and the reason.
- No other rule changes. The honesty rules still apply: an unread file makes a clean verdict impossible ("Could not be checked").
- Everything written is in English. Tests use synthetic, harmless data only. No packages are added.

## Bug Analysis

### Current Behavior (Defect)

1.1 WHEN an archive entry has no extension, a dotfile name, or any extension outside `TEXT_EXTENSIONS` (for example `extension/DCO` or `extension/.prettierignore`), and its bytes are valid UTF-8 with no NUL byte and are under the size cap THEN the system keeps the entry as bytes and does not scan it as text.

1.2 WHEN such an entry is reported as unread THEN the system labels it `binary` ("binary file") and lists it under "Files not read", although it is plain text.

1.3 WHEN an entry that is not an image or font and not a native binary extension is over the size cap, or is not valid UTF-8, THEN the system labels it `binary` instead of "too large to read" or "could not be decoded", so undecodable text is called binary. For these entries, `static_rules.py` adds no `scan_error` signal either, because it only does so for `undecodable` and `too_large`.

1.4 WHEN a plain text file with an unrecognised name is the only unread file in an otherwise clean extension THEN the system turns the would-be clean verdict into "Could not be checked" and says "Some files were not read" because of a file that could have been read.

1.5 WHEN a line contains an identifier with a wallet-secret marker inside it, for example `TSPrivateKeyword` THEN the system matches `private[\s_-]?key` inside the identifier and quotes it as a wallet keyword in the chain references.

1.6 WHEN a file contains such an identifier and also has a `raw_ip` or `tunnel_service` signal THEN the system raises a high `wallet_secret_with_outbound` signal whose evidence quotes the identifier.

### Expected Behavior (Correct)

2.1 WHEN an archive entry is not an image or font, does not have a native binary extension (`.exe`, `.dll`, `.node`, `.wasm`, `.so`, `.dylib`), has no NUL byte, decodes as UTF-8, and is under the size cap THEN the system SHALL read it as text and scan it like any other text file, whatever its name or extension.

2.2 WHEN an entry has a native binary extension (`.exe`, `.dll`, `.node`, `.wasm`, `.so`, `.dylib`), or contains a NUL byte and is not a file with a known text extension, THEN the system SHALL keep it as bytes, SHALL NOT scan it as text, and SHALL label it `binary` ("binary file").

2.3 WHEN an entry is not read because it is over the size cap THEN the system SHALL label it `too_large` ("too large to read"). WHEN it is not read because it is not valid UTF-8 and has no NUL byte THEN the system SHALL label it `undecodable` ("could not be decoded"). The system SHALL NOT call undecodable or oversized text "binary", and SHALL raise the existing `scan_error` signal (marked `could_not_be_checked`) for these two cases for every entry, not only for known text extensions.

2.4 WHEN any file is unread for any reason (`binary`, `too_large` or `undecodable`) and nothing else was found THEN the system SHALL NOT give a clean verdict. The verdict SHALL be "Could not be checked" (`unscanned`, written `could_not_be_checked` in JSON), and the card SHALL list the file under "Files not read" with its accurate label.

2.5 WHEN a text file with an unrecognised name was read and scanned and no other file is unread THEN the system SHALL list no unread files for it, and a harmless extension SHALL be able to reach a clean verdict, which still means only "nothing was found in the parts that were read".

2.6 WHEN a line contains a wallet-secret marker (`private key`, `private_key`, `private-key`, `privateKey`, `PRIVATE_KEY`, `seed phrase`, `seed_phrase`, `mnemonic`, `keystore`) only as part of a longer identifier or word, for example `TSPrivateKeyword`, THEN the system SHALL NOT match it as a wallet keyword and SHALL NOT quote it in chain references or in a `wallet_secret_with_outbound` signal.

2.7 WHEN a line contains a wallet-secret marker as a whole word or as an exact marker THEN the system SHALL match it and quote the line verbatim as before. A marker written in camelCase or snake_case as a whole identifier or as a whole word inside a longer identifier (for example `walletPrivateKey`, `MY_PRIVATE_KEY`) is a whole-word match. A marker followed by more letters in the same word (`PrivateKeyword`) is not.

### Unchanged Behavior (Regression Prevention)

3.1 WHEN an entry has a known text extension (`TEXT_EXTENSIONS`) and is valid UTF-8 and under the size cap THEN the system SHALL CONTINUE TO decode it as text, including when it contains a NUL byte, and scan it as before. The NUL rule in 2.2 applies only to entries without a known text extension.

3.2 WHEN an entry is an image or font (`IMAGE_FONT_EXTENSIONS`) THEN the system SHALL CONTINUE TO keep it as bytes, leave it off the unread list, and apply the disguised-file checks as before.

3.3 WHEN an entry is a packaging file (`extension.vsixmanifest`, `[Content_Types].xml`) THEN the system SHALL CONTINUE TO leave it out of the unread list and out of the readable-source check.

3.4 WHEN an extension has only unread binary files and no readable source THEN the system SHALL CONTINUE TO report "No readable source files found" and the verdict SHALL CONTINUE TO be "Could not be checked".

3.5 WHEN a known text file is over the size cap or is not valid UTF-8 THEN the system SHALL CONTINUE TO report it as `too_large` or `undecodable` with the same labels ("too large to read", "could not be decoded") and the same `scan_error` signal.

3.6 WHEN an archive contains a malicious or suspicious pattern THEN the system SHALL CONTINUE TO detect it with the same signals, verdicts and cited lines, and every existing malicious-detection test SHALL CONTINUE TO pass without a loosened assertion.

3.7 WHEN a file contains a wallet-secret marker as a whole word and also has a `raw_ip` or `tunnel_service` signal THEN the system SHALL CONTINUE TO raise one high `wallet_secret_with_outbound` signal for that file. A bare marker, a bare address, or `approve(` alone SHALL CONTINUE TO raise no signal.

3.8 WHEN a file contains an EVM address, `eth_sendTransaction`, `setApprovalForAll` or `approve(` THEN the system SHALL CONTINUE TO list it in the informational chain references exactly as before. Their patterns do not change.

3.9 WHEN any other rule, the Judge, the X-Ray Card wording of other lines, the measurement manifest (`measurements/manifest.json`) or any stored migration is involved THEN the system SHALL CONTINUE TO behave as before. No other rule changes.
