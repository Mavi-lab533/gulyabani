# Filter failure reporting: does the Judge see every failure?

Scope: `gulyabani/filter/` (all 9 modules), `FilterRunner` (defined in `gulyabani/filter/__init__.py`), the consumer in `gulyabani/pipeline.py`, and the Judge in `gulyabani/court/judge.py`.
Method: read-only (file reading and search tools only; no shell command). Line numbers were confirmed by re-reading the files with offset reads, because the search tool's context-line labels were sometimes off by one.
Per the user's request this report states findings only. It contains no patches and no recommendations.

## 1. Summary answer

No, not every failure path reports to the Judge. Most do, but some do not.

- Any exception that escapes a check is caught by `FilterRunner.__call__` and becomes a low `scan_error` signal with `could_not_be_checked = True`. The Judge turns that into "unscanned" (could not be checked), never "clean".
- Skips on purpose and some handled failures (Evil Twin, name collision, fingerprint, Possession, version diff) are written to `FilterRunner.notes`. The pipeline copies the notes into `skipped_checks`, and the Judge treats any `skipped_checks` entry as "uncertain".
- Unreadable text files (not valid UTF-8, or too large) are reported by `static_rules.py` as a `scan_error` signal with `could_not_be_checked = True`.
- Gaps found:
  - `popular.py` 115-117 swallows a failed refresh of the popular-extensions list when old cached rows exist. Nothing is reported.
  - `static_rules.py` skips non-text entries whose `unread_reason` is `"binary"` (or `None`) without a signal or note. Whether the Judge sees them through `coverage` was not verified.
  - Several parse helpers swallow `ValueError` and return an empty result without a note (section 3).
  - `ai_patterns.py`, `archive_shape.py`, `campaign_memory.py` and `chain_refs.py` skip entries that are not decoded text and report nothing themselves. `ai_patterns.py` says in its docstring that `static_rules` reports them.

## 2. Per filter: where the failure is reported

### 2.1 `FilterRunner` and the failure signal (`gulyabani/filter/__init__.py`)

- Failure signal factory, line 79: `        {"check": check_name, "could_not_be_checked": True},` (inside `check_failed_signal`, def at line 70; signal type `"scan_error"`, severity `"low"`).
- A raising check, lines 138-140:
  ```
              except Exception as exc:  # one broken check must not stop the others
                  log.warning("Stage 1 check '%s' failed: %s", name, exc)
                  signals.append(check_failed_signal(name, exc))
  ```
- Version diff failure (`_compute_added_lines`), lines 149, 151, 152:
  ```
          except Exception as exc:
              context.notes.append("Possession lines could not be located: the version diff failed.")
              return [check_failed_signal("version diff", exc)]
  ```
  (Line 150 is `            context.added_lines = []`.)
- Notes list: line 112 `        self.notes: list[str] = []`; line 132 `        self.notes = context.notes`.

### 2.2 `identity.py`
Found no failure path in this module. It has no `try`, no `except` and no I/O. All functions are pure (`publisher_change`, `trusted_publishing_dropped`, `github_owner_mismatch`, `name_collision`, `low_version_signal`). Failures around it are reported by the runner:
- Name collision, popular list could not be loaded, `__init__.py` line 194: `            context.notes.append(f"Name collision check skipped: the popular-extensions list could not be loaded ({exc}).")`
- Name collision, empty list and no network client, line 188-189: `                    context.notes.append(` / `                        "Name collision check skipped: the popular-extensions list is empty and no network client was given."`
- Any other exception from the identity check (for example `sqlite3.Error` from `load_popular`) goes to lines 138-140.

### 2.3 `marketplace.py` (Evil Twin)
- Line 160-161:
  ```
      except IngestError as exc:
          return TwinResult(None, f"Evil Twin check skipped: the Marketplace could not be reached ({exc})")
  ```
- The runner stores that note, `__init__.py` line 178: `                context.notes.append(twin.note)`.
- No-network-client case, `__init__.py` line 171: `                context.notes.append("Evil Twin check skipped: no network client was given.")`
- The parse helpers raise `IngestError` (lines 79, 97, 111), which line 160 catches. Example, line 111: `            raise IngestError("The Marketplace returned invalid JSON.") from None`
- Only `IngestError` is caught at line 160. Anything else goes to `__init__.py` 138-140.
- Timeouts: `marketplace.py` sets `MARKETPLACE_TIMEOUT_S = 10` (line 21). `ingester.py` line 243 catches `httpx.TransportError` and line 246 raises `IngestError`. I did not read `post_json` or confirm that a timeout is a `TransportError`, so I could not verify that a timeout reaches line 160 as `IngestError`.

### 2.4 `popular.py`
- Parse failure, line 82-83: `    except (ValueError, KeyError, TypeError) as exc:` / `        raise IngestError(f"Open VSX search returned an unexpected response: {exc}") from None`.
- Reported by the runner at `__init__.py` line 193-194 (note, then `return None` at 195) when no cached rows exist. When cached rows exist, nothing is reported (section 3, item 14).

### 2.5 `fingerprint.py` (fingerprint and Possession)
- Conversion to a failure, lines 340-343:
  ```
      except Exception as exc:  # keep the promise: never return a partial fingerprint
          raise FingerprintError(
              f"Could not compute the fingerprint of {extension_id}: {type(exc).__name__}: {exc}"
          ) from None
  ```
- Manifest read failure, lines 277-278: `    except (UnicodeDecodeError, ValueError):` / `        raise FingerprintError(f"The archive's {MANIFEST_PATH} is not valid JSON.") from None`.
- Caught and returned as an error value, lines 615-617:
  ```
      except FingerprintError as exc:
          log.warning("Fingerprint failed for %s: %s", version_id, exc)
          return FingerprintResult(version_id, None, error=str(exc))
  ```
- Reported through notes, `__init__.py` line 235: `            context.notes.append(f"Fingerprint of {outcome.version_id} could not be computed: {outcome.error}")`.
- Possession skips, `__init__.py` line 207: `            context.notes.append("Possession check skipped: the earlier version could not be downloaded.")` and line 211: `            context.notes.append("Possession check skipped: a fingerprint could not be computed.")`.
- This module reports through notes only. It has no `could_not_be_checked` signal of its own.

### 2.6 `static_rules.py`
- Unreadable file, lines 472-473:
  ```
      extra = {"reason": reason, "could_not_be_checked": True}
      return Signal("scan_error", "low", path, None, clip_head(text, EVIDENCE_MAX_CHARS), extra)
  ```
- Where it is raised, lines 540-541:
  ```
              if reason in ("undecodable", "too_large"):
                  signals.append(_scan_error(path, reason, settings.max_text_file_bytes))
  ```
- Reason `"binary"` (and `None`) produce no signal and no note (line 542, `            continue`). See section 3, item 10.
- The module has no other failure reporting. Exceptions raised inside `scan_archive` go to `__init__.py` 138-140.

### 2.7 `ai_patterns.py`
- Found no line that reports a failure.
- It skips non-text entries, lines 130-131: `        if not archive.entries[path].is_text:` / `            continue`.
- Its docstring, lines 120-121, says: ``    `extra["matches_on_line"]`. Entries kept as bytes are skipped here; the static`` / ``    rules already report them as `scan_error`.``
- Exceptions go to `__init__.py` 138-140.

### 2.8 `archive_shape.py`
- Found no line that reports a failure.
- Non-text SVG entries are skipped, lines 169-170: `        if extension_of(path) != ".svg" or not archive.entries[path].is_text:` / `            continue`.
- Exceptions go to `__init__.py` 138-140.

### 2.9 `campaign_memory.py`
- Found no line that reports a failure.
- Non-text entries are skipped for endpoints, lines 221-222: `        if not archive.entries[path].is_text:` / `            continue`. (They are still hashed, line 218.)
- Database errors from `lookup` (`conn.execute`, line 164) are not caught here. They go to `__init__.py` 138-140.

### 2.10 `chain_refs.py` (not a `FilterRunner` check)
- Found no line that reports a failure inside the module.
- It is called by the pipeline, which reports a failure, `pipeline.py` lines 508-510:
  ```
          signals += wallet_secret_signals(archive, signals)
      except Exception as error:  # a failed check is said, never silent
          skipped.append(f"wallet secret check could not run ({type(error).__name__})")
  ```
- `find_chain_references` (used in `with_chain_references`, around `pipeline.py` line 553) is called without a `try`. I did not trace what happens if it raises.
- Non-text skips at lines 56-57 and 89-90 are plain `continue` statements.

## 3. Exceptions swallowed or empty results returned without reporting

Items 1-9 are exception handlers that swallow or convert an error without a note or a `could_not_be_checked` signal. Items 10-12 are skips that are not exceptions. Some of these are normal "not a match" handling, but all are listed as requested.

1. `filter/__init__.py` lines 89-90 (in `_manifest`; also line 86 `        return {}` for a non-text manifest):
   ```
       except ValueError:
           return {}
   ```
2. `filter/static_rules.py` lines 200-201 (in `_manifest_dict`; also line 197 `        return {}`):
   ```
       except ValueError:
           return {}
   ```
3. `filter/static_rules.py` lines 209-210 (in `_host_of`): `    except ValueError:` / `        host = None`.
4. `filter/static_rules.py` lines 233-234 (in `_is_ip`): `    except ValueError:` / `        return False`.
5. `filter/static_rules.py` lines 170-171 (in `_File.locate`): `        except ValueError:` / `            return None`. The caller drops the hit at lines 451-452: `        if where is None:` / `            continue`.
6. `filter/static_rules.py` lines 334-335 (in `ip_hits`): `        except ValueError:` / `            continue`.
7. `filter/campaign_memory.py` lines 72-73 (in `_is_ip`): `    except ValueError:` / `        return False`; and lines 90-91 (in `_split_endpoint`): `        except ValueError:` / `            return None`.
8. `filter/archive_shape.py` lines 117-118 (in `_looks_like_text`): `    except UnicodeDecodeError:` / `        return False`.
9. `filter/fingerprint.py` lines 439-441 (stored fingerprint unreadable): log only, then recompute:
   ```
       except (ValueError, TypeError):
           log.warning("The stored fingerprint of %s is unreadable and will be recomputed.", version_id)
           return None
   ```
10. `filter/popular.py` lines 64-65 (`cache_is_fresh`): `    except (ValueError, TypeError):` / `        return False`. The effect is a new download, with no note.
11. `filter/popular.py` lines 115-117 (stale-cache fallback): a failed refresh is swallowed when old rows exist.
    ```
            except IngestError:
                if not load_popular(conn):
                    raise
    ```
    The function then returns `load_popular(conn)` (line 128). The docstring line 109 says: `    If the refresh fails and old rows exist, the old rows are kept and used.` No note is added, so the Judge never sees that the list was stale.
12. `filter/static_rules.py` lines 539-542: an entry with `is_text` false whose `unread_reason` is `"binary"` or `None` gets no signal and no note (`            continue`, line 542).

Skips with no exception, listed for completeness (entries that are not decoded text):
- `ai_patterns.py` 130-131, `archive_shape.py` 169-170, `campaign_memory.py` 221-222, `chain_refs.py` 56-57 and 89-90, each shown in section 2.

## 4. How `FilterRunner` turns a failure into notes or signals, and where the Judge reads them

1. Each check runs inside `try/except Exception` and a failure becomes a `scan_error` signal (`filter/__init__.py` 138-140, quoted in 2.1). The signal carries `{"check": check_name, "could_not_be_checked": True}` (line 79).
2. Handled failures and deliberate skips are appended to `context.notes`, and the runner exposes them as `self.notes` (line 132: `        self.notes = context.notes`).
3. The pipeline consumes both, `pipeline.py` lines 504-506:
   ```
       runner = FilterRunner(ctx.settings, ctx.conn, http=http)
       signals = [*runner(archive, prior, result), *ctx.ml_signals]
       skipped = [*runner.notes, *ctx.extra_skipped]
   ```
   The signals go to the Judge as `signals`. The notes become `skipped`, and are passed to the Judge:
   - Court path, line 536: `        court = run_court(bundle, signals, adapter, ctx.settings, skipped_checks=skipped)` (I did not read `run_court`, so I did not verify that it forwards `skipped_checks` to `judge`.)
   - Non-court path, lines 542-543: `        verdict = judge(GulyabaniGrimoire(excerpts=[]), None, None, signals, hard_proof=False, settings=ctx.settings,` / `                        coverage=coverage, skipped_checks=skipped)`
4. The Judge (`gulyabani/court/judge.py`):
   - Line 307: `    return bool(signal.extra.get("could_not_be_checked"))` (inside `_is_failure`, def at line 306).
   - Line 563: `    uncertain = bool(skipped_checks) or any(_is_failure(s) for s in signals) or unread` (line 562 is `    unread = coverage is not None and bool(coverage.unread_files)`).
   - Failure signals are excluded from findings, lines 333-334: `    real = [s for s in signals if not _is_failure(s)]` / `    failed = len(real) != len(signals)`.
   - Lines 342-344 (`stage1_mapping`):
     ```
         if failed or uncertain:
             return Verdict("unscanned", 0.0, [UNCHECKED_REASON, *extra_reasons], [], "stage1")
         return Verdict("clean", 1.0, list(extra_reasons), [], "stage1")
     ```
   - Line 570 applies the cap: `    capped = _apply_uncertainty_cap(capped, uncertain)`. Lines 473 and 475: `    if v.verdict != "clean" or not uncertain:` / `    return Verdict("unscanned", 0.0, [UNCHECKED_REASON], [], v.stage)` (line 474 is `        return v`).
   - Lines 532-533 list them in the reasons:
     ```
         lines = [COULD_NOT_BE_CHECKED + s.evidence_text for s in signals if _is_failure(s)]
         lines += [COULD_NOT_BE_CHECKED + note for note in skipped_checks]
     ```
5. Effect: a `scan_error` signal or any `notes` entry blocks "clean" and appears in the verdict reasons as "Could not be checked: ...". A `scan_error` signal alone never creates "suspicious", because it is removed from `real` (line 333). Failures in section 3 (items 1-12) are not reported and therefore cannot make the Judge uncertain.

## 5. What I did not read or could not verify

- Not fully read: `fingerprint.py` (only lines 265-345, 430-445, 535-545 and 580-620), `archive_shape.py` (only lines 100-220), `ai_patterns.py` (lines 117-133 plus search hits), `chain_refs.py` (lines 54-92 plus search hits), `campaign_memory.py` (lines 62-126, 156-248). `marketplace.py` lines 118-182 were seen only through search hits plus lines 156-163. `popular.py` was read except lines 128 onward.
- Not read: `run_court` (whether it passes `skipped_checks` to `judge`), `compute_coverage` (whether it reports unread binary entries to the Judge), `SafeHttp.post_json` and `SafeHttp.get` (whether a timeout becomes `IngestError`), `version_diff.compute_added_lines`, and `with_chain_references` internals.
- No code was run and no tests were executed. Nothing here was verified by running the code.
- Search-tool context labels were inconsistent by one line in places. Every cited line number was confirmed by an offset read or by a search match whose text is the cited line.
