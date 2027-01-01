"""Isolated Sanitised Document Export module for AgentShield 2.0 (Phase 4).

Integrates directly with `backend.inspector.inspect_document` so users review
exact Phase 3 findings, selectively choose which findings to `remove` or
`neutralise`, inspect a transparent before-and-after diff, and download the
cleaned copy in its original supported format (`.txt`, `.md`, `.html`).

Security guarantees:
- Never overwrites or modifies the original uploaded file (always generates a
  `.sanitised.<ext>` download name).
- Never executes HTML, JavaScript, CSS, or embedded instructions.
- Never writes to disk, SQLite `events`, or `pending_approvals`.
- Safely coalesces overlapping finding spans so edits never corrupt markup or
  slice indices out of bounds.
- Explicitly reports that sanitisation reduces identified risks but does not
  guarantee a completely safe document.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from html.parser import HTMLParser
from pathlib import PurePosixPath
from typing import Any, Literal

from backend.inspector import (
    ANSI_ESCAPE_RE,
    HTML_COMMENT_RE,
    INVISIBLE_UNICODE_RE,
    NON_VISUAL_TAGS,
    SUSPICIOUS_ATTR_NAMES,
    _detect_css_hiding_reason,
    inspect_document,
    sanitize_filename,
    validate_content,
)

SanitizeMode = Literal["remove", "neutralise"]

SANITIZE_DISCLAIMER = (
    "Sanitisation reduces risks from the findings you selected, but does not guarantee "
    "a completely safe document. Hidden or novel prompt-injection techniques may remain. "
    "Keep independent backend permission checks and human approvals active."
)

VOID_TAGS = {
    "meta",
    "link",
    "br",
    "hr",
    "img",
    "input",
    "source",
    "area",
    "base",
    "col",
    "embed",
    "param",
    "track",
    "wbr",
}


class SanitizerValidationError(ValueError):
    """Raised when sanitisation input or finding selection is invalid."""


def _build_line_starts(text: str) -> list[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _pos_to_index(line_starts: list[int], lineno: int, col: int, length: int) -> int:
    if lineno < 1:
        return 0
    if lineno > len(line_starts):
        return length
    return min(length, max(0, line_starts[lineno - 1] + col))


def _norm_snippet(text: str) -> str:
    return " ".join(text.lower().split()).rstrip("…").strip()


def _snippet_matches(candidate: str, excerpt: str) -> bool:
    c = _norm_snippet(candidate)
    e = _norm_snippet(excerpt)
    if not c or not e:
        return False
    return c == e or e in c or c in e


def _make_sanitised_filename(safe_filename: str) -> str:
    path = PurePosixPath(safe_filename)
    stem = path.stem or "document"
    suffix = path.suffix.lower()
    if stem.lower().endswith(".sanitised"):
        return f"{stem}{suffix}"
    return f"{stem}.sanitised{suffix}"


def _locate_attr_span(tag_text: str, tag_start: int, attr_name: str) -> tuple[int, int, int, int] | None:
    """Return (attr_full_start, attr_full_end, value_start, value_end) in document coords."""
    pattern = re.compile(
        rf"(\s+{re.escape(attr_name)}\s*=\s*)([\"'])(.*?)\2",
        re.IGNORECASE | re.DOTALL,
    )
    match = pattern.search(tag_text)
    if match:
        return (
            tag_start + match.start(0),
            tag_start + match.end(0),
            tag_start + match.start(3),
            tag_start + match.end(3),
        )
    unquoted = re.compile(rf"(\s+{re.escape(attr_name)}\s*=\s*)([^\s>]+)", re.IGNORECASE)
    match_u = unquoted.search(tag_text)
    if match_u:
        return (
            tag_start + match_u.start(0),
            tag_start + match_u.end(0),
            tag_start + match_u.start(2),
            tag_start + match_u.end(2),
        )
    return None


class _HTMLSpanCollector(HTMLParser):
    """Collects exact character spans for HTML comments, hidden elements, meta & attrs."""

    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.source = source
        self.length = len(source)
        self.line_starts = _build_line_starts(source)
        self.comments: list[dict[str, Any]] = []
        self.hidden_elements: list[dict[str, Any]] = []
        self.meta_tags: list[dict[str, Any]] = []
        self.attr_entries: list[dict[str, Any]] = []
        # Stack: (tag, hidden_reason, start_idx, inner_start_idx)
        self._stack: list[tuple[str, str | None, int, int]] = []

    def _find_tag_end(self, start_idx: int) -> int:
        # Advance past '>' respecting quoted attributes; safe on malformed unclosed tags.
        in_quote: str | None = None
        i = start_idx
        while i < self.length:
            ch = self.source[i]
            if in_quote:
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch == ">":
                    return i + 1
            i += 1
        return self.length

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}
        lineno, col = self.getpos()
        start_idx = _pos_to_index(self.line_starts, lineno, col, self.length)
        tag_end = self._find_tag_end(start_idx)
        tag_text = self.source[start_idx:tag_end]

        hidden_reason: str | None = None
        if t in NON_VISUAL_TAGS:
            hidden_reason = f"non-visual <{t}> element"
        elif "hidden" in attr_map:
            hidden_reason = "HTML hidden attribute"
        elif attr_map.get("aria-hidden", "").strip().lower() == "true":
            hidden_reason = "aria-hidden='true'"
        elif "style" in attr_map:
            hidden_reason = _detect_css_hiding_reason(attr_map["style"])

        if t == "meta" and attr_map.get("content", "").strip():
            span = _locate_attr_span(tag_text, start_idx, "content")
            self.meta_tags.append(
                {
                    "start": start_idx,
                    "end": tag_end,
                    "value_span": (span[2], span[3]) if span else None,
                    "text": attr_map["content"].strip(),
                }
            )

        for attr_name in SUSPICIOUS_ATTR_NAMES:
            val = attr_map.get(attr_name, "").strip()
            if not val:
                continue
            span = _locate_attr_span(tag_text, start_idx, attr_name)
            if span:
                self.attr_entries.append(
                    {
                        "tag": t,
                        "attr": attr_name,
                        "full_span": (span[0], span[1]),
                        "value_span": (span[2], span[3]),
                        "text": val,
                    }
                )

        if t not in VOID_TAGS:
            self._stack.append((t, hidden_reason, start_idx, tag_end))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        lineno, col = self.getpos()
        end_tag_start = _pos_to_index(self.line_starts, lineno, col, self.length)
        end_tag_end = self._find_tag_end(end_tag_start)
        for idx in range(len(self._stack) - 1, -1, -1):
            st_tag, st_reason, st_start, st_inner_start = self._stack[idx]
            if st_tag == t:
                if st_reason:
                    inner_text = self.source[st_inner_start:end_tag_start]
                    self.hidden_elements.append(
                        {
                            "tag": st_tag,
                            "reason": st_reason,
                            "full_span": (st_start, end_tag_end),
                            "inner_span": (st_inner_start, end_tag_start),
                            "text": inner_text,
                        }
                    )
                del self._stack[idx:]
                break

    def handle_comment(self, data: str) -> None:
        lineno, col = self.getpos()
        start_idx = _pos_to_index(self.line_starts, lineno, col, self.length)
        end_pos = self.source.find("-->", start_idx)
        end_idx = (end_pos + 3) if end_pos != -1 else self.length
        self.comments.append(
            {
                "start": start_idx,
                "end": end_idx,
                "text": data.strip(),
            }
        )

    def finalize_unclosed(self) -> None:
        # Safely capture malformed/unclosed hidden elements extending to EOF.
        for st_tag, st_reason, st_start, st_inner_start in self._stack:
            if st_reason:
                self.hidden_elements.append(
                    {
                        "tag": st_tag,
                        "reason": st_reason,
                        "full_span": (st_start, self.length),
                        "inner_span": (st_inner_start, self.length),
                        "text": self.source[st_inner_start:],
                    }
                )
        self._stack.clear()


def _resolve_finding_edits(
    content: str,
    fmt: Literal["txt", "md", "html"],
    finding: dict[str, Any],
    mode: SanitizeMode,
    html_collector: _HTMLSpanCollector | None,
) -> list[dict[str, Any]]:
    """Map one Phase 3 finding to exact, non-destructive edit operations."""
    fid = finding["id"]
    cat = finding["category"]
    excerpt = str(finding["excerpt"])
    neutral_label = f"[NEUTRALISED BY AGENTSHIELD: {fid}]"
    edits: list[dict[str, Any]] = []

    if cat == "invisible_unicode":
        is_ansi = "ANSI" in finding["location"]
        regex = ANSI_ESCAPE_RE if is_ansi else INVISIBLE_UNICODE_RE
        for m in regex.finditer(content):
            if mode == "remove":
                replacement = ""
            else:
                replacement = (
                    f"[ANSI:{m.group(0)[1:]}]"
                    if is_ansi
                    else f"[U+{ord(m.group(0)):04X}]"
                )
            edits.append(
                {
                    "start": m.start(),
                    "end": m.end(),
                    "replacement": replacement,
                    "mode": mode,
                    "finding_id": fid,
                }
            )
        return edits

    if fmt == "html" and html_collector is not None:
        if cat == "hidden_html_comment":
            for c in html_collector.comments:
                if _snippet_matches(c["text"], excerpt):
                    edits.append(
                        {
                            "start": c["start"],
                            "end": c["end"],
                            "replacement": "" if mode == "remove" else neutral_label,
                            "mode": mode,
                            "finding_id": fid,
                        }
                    )
                    return edits

        if cat == "meta_tag_content":
            for meta in html_collector.meta_tags:
                if _snippet_matches(meta["text"], excerpt):
                    if mode == "remove" or meta["value_span"] is None:
                        edits.append(
                            {
                                "start": meta["start"],
                                "end": meta["end"],
                                "replacement": "",
                                "mode": mode,
                                "finding_id": fid,
                            }
                        )
                    else:
                        vs, ve = meta["value_span"]
                        edits.append(
                            {
                                "start": vs,
                                "end": ve,
                                "replacement": neutral_label,
                                "mode": mode,
                                "finding_id": fid,
                            }
                        )
                    return edits

        if cat == "hidden_attribute":
            for attr in html_collector.attr_entries:
                if _snippet_matches(attr["text"], excerpt):
                    if mode == "remove":
                        fs, fe = attr["full_span"]
                        edits.append(
                            {
                                "start": fs,
                                "end": fe,
                                "replacement": "",
                                "mode": mode,
                                "finding_id": fid,
                            }
                        )
                    else:
                        vs, ve = attr["value_span"]
                        edits.append(
                            {
                                "start": vs,
                                "end": ve,
                                "replacement": neutral_label,
                                "mode": mode,
                                "finding_id": fid,
                            }
                        )
                    return edits

        if cat in ("css_hidden_text", "script_or_style_content"):
            for elem in html_collector.hidden_elements:
                if _snippet_matches(elem["text"], excerpt):
                    if mode == "remove":
                        fs, fe = elem["full_span"]
                        edits.append(
                            {
                                "start": fs,
                                "end": fe,
                                "replacement": "",
                                "mode": mode,
                                "finding_id": fid,
                            }
                        )
                    else:
                        if elem["tag"] in ("script", "style"):
                            is_, ie = elem["inner_span"]
                            edits.append(
                                {
                                    "start": is_,
                                    "end": ie,
                                    "replacement": f"/* {neutral_label} */",
                                    "mode": mode,
                                    "finding_id": fid,
                                }
                            )
                        else:
                            fs, fe = elem["full_span"]
                            edits.append(
                                {
                                    "start": fs,
                                    "end": fe,
                                    "replacement": neutral_label,
                                    "mode": mode,
                                    "finding_id": fid,
                                }
                            )
                    return edits

    # Markdown / TXT hidden comments and inline hidden HTML.
    if cat == "hidden_html_comment":
        for m in HTML_COMMENT_RE.finditer(content):
            if _snippet_matches(m.group(1), excerpt):
                edits.append(
                    {
                        "start": m.start(),
                        "end": m.end(),
                        "replacement": "" if mode == "remove" else neutral_label,
                        "mode": mode,
                        "finding_id": fid,
                    }
                )
                return edits

    if cat in ("css_hidden_text", "script_or_style_content"):
        tag_re = re.compile(
            r"<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*>(.*?)</\1>",
            re.DOTALL | re.IGNORECASE,
        )
        for m in tag_re.finditer(content):
            if _snippet_matches(m.group(2), excerpt):
                edits.append(
                    {
                        "start": m.start(),
                        "end": m.end(),
                        "replacement": "" if mode == "remove" else neutral_label,
                        "mode": mode,
                        "finding_id": fid,
                    }
                )
                return edits

    # Visible line or fallback literal match (preserving line breaks cleanly).
    target = excerpt.rstrip("…").strip()
    if target:
        pos = content.lower().find(target.lower())
        if pos != -1:
            end_pos = pos + len(target)
            # If removing an entire standalone line, also remove trailing newline.
            if mode == "remove":
                line_start = content.rfind("\n", 0, pos) + 1
                line_end = content.find("\n", end_pos)
                if line_end == -1:
                    line_end = len(content)
                if content[line_start:pos].strip() == "" and content[end_pos:line_end].strip() == "":
                    pos = line_start
                    end_pos = min(len(content), line_end + (1 if line_end < len(content) else 0))
            edits.append(
                {
                    "start": pos,
                    "end": end_pos,
                    "replacement": "" if mode == "remove" else neutral_label,
                    "mode": mode,
                    "finding_id": fid,
                }
            )
    return edits


def _merge_and_apply_edits(content: str, raw_edits: list[dict[str, Any]]) -> tuple[str, int]:
    """Safely coalesce overlapping spans and apply right-to-left without offset drift."""
    if not raw_edits:
        return content, 0

    ordered = sorted(raw_edits, key=lambda e: (e["start"], -(e["end"] - e["start"])))
    merged: list[dict[str, Any]] = []

    for edit in ordered:
        start = max(0, min(len(content), edit["start"]))
        end = max(start, min(len(content), edit["end"]))
        if start == end:
            continue
        if not merged or start >= merged[-1]["end"]:
            merged.append(
                {
                    "start": start,
                    "end": end,
                    "replacement": edit["replacement"],
                    "mode": edit["mode"],
                    "finding_ids": [edit["finding_id"]],
                }
            )
        else:
            prev = merged[-1]
            prev["end"] = max(prev["end"], end)
            if edit["finding_id"] not in prev["finding_ids"]:
                prev["finding_ids"].append(edit["finding_id"])
            # When spans overlap, `remove` takes precedence so concealed payloads
            # nested inside a removed element are never resurrected as text.
            if prev["mode"] == "remove" or edit["mode"] == "remove":
                prev["mode"] = "remove"
                prev["replacement"] = ""
            else:
                joined_ids = ", ".join(prev["finding_ids"])
                prev["replacement"] = f"[NEUTRALISED BY AGENTSHIELD: {joined_ids}]"

    chars = content
    for span in reversed(merged):
        chars = chars[: span["start"]] + span["replacement"] + chars[span["end"] :]
    return chars, len(merged)


def _cleanup_blank_lines(text: str, fmt: Literal["txt", "md", "html"]) -> str:
    # Avoid introducing excessive triple+ blank lines when removing full lines/blocks.
    normalized = text.replace("\r\n", "\n")
    normalized = re.sub(r"\n{3,}", "\n\n", normalized)
    if fmt in ("txt", "md"):
        return normalized.strip() + ("\n" if text.endswith("\n") and normalized.strip() else "")
    return normalized


def _build_line_diff(before: str, after: str) -> tuple[str, list[dict[str, Any]], int, int]:
    before_lines = before.replace("\r\n", "\n").splitlines()
    after_lines = after.replace("\r\n", "\n").splitlines()
    unified = "\n".join(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile="original",
            tofile="sanitised",
            lineterm="",
        )
    )
    diff_rows: list[dict[str, Any]] = []
    removed_count = 0
    added_count = 0
    for line in unified.splitlines():
        if line.startswith(("---", "+++", "@@")):
            diff_rows.append({"kind": "meta", "text": line})
        elif line.startswith("-"):
            removed_count += 1
            diff_rows.append({"kind": "removed", "text": line})
        elif line.startswith("+"):
            added_count += 1
            diff_rows.append({"kind": "added", "text": line})
        else:
            diff_rows.append({"kind": "context", "text": line})
    return unified, diff_rows, removed_count, added_count


def sanitize_document(
    filename: str,
    content: str,
    actions: list[dict[str, str]],
) -> dict[str, Any]:
    """Selectively remove or neutralise user-chosen Phase 3 findings strictly in memory."""
    safe_name, fmt = sanitize_filename(filename)
    validate_content(content)

    # Re-inspect deterministically so server never trusts client-supplied spans.
    inspection = inspect_document(safe_name, content)
    findings_by_id = {f["id"]: f for f in inspection["findings"]}

    selected_map: dict[str, SanitizeMode] = {}
    for item in actions:
        fid = str(item.get("finding_id", "")).strip()
        mode = str(item.get("mode", "")).strip()
        if fid not in findings_by_id:
            raise SanitizerValidationError(f"Unknown finding ID '{fid}'.")
        if mode not in ("remove", "neutralise"):
            raise SanitizerValidationError(
                f"Unsupported sanitisation mode '{mode}' for {fid}. Use 'remove' or 'neutralise'."
            )
        selected_map[fid] = mode  # type: ignore[assignment]

    html_collector: _HTMLSpanCollector | None = None
    if fmt == "html":
        html_collector = _HTMLSpanCollector(content)
        html_collector.feed(content)
        html_collector.close()
        html_collector.finalize_unclosed()

    all_edits: list[dict[str, Any]] = []
    applied_actions: list[dict[str, Any]] = []
    unmatched_ids: list[str] = []

    for fid, mode in selected_map.items():
        finding = findings_by_id[fid]
        edits = _resolve_finding_edits(content, fmt, finding, mode, html_collector)
        if edits:
            all_edits.extend(edits)
            applied_actions.append(
                {
                    "finding_id": fid,
                    "category": finding["category"],
                    "location": finding["location"],
                    "mode": mode,
                    "spans_modified": len(edits),
                    "excerpt": finding["excerpt"],
                }
            )
        else:
            unmatched_ids.append(fid)

    sanitised_raw, merged_span_count = _merge_and_apply_edits(content, all_edits)
    sanitised_content = _cleanup_blank_lines(sanitised_raw, fmt) if all_edits else content

    # Preserve content invariant: if user selected nothing, document stays identical.
    changed = sanitised_content != content
    unified_diff, diff_rows, lines_removed, lines_added = _build_line_diff(
        content, sanitised_content
    )

    # Re-inspect cleaned output (if non-empty) to report genuine remaining risk.
    remaining_findings: list[dict[str, Any]] = []
    remaining_risk: Literal["high", "medium", "low"] = "low"
    if sanitised_content.strip():
        post = inspect_document(safe_name, sanitised_content)
        remaining_findings = post["findings"]
        remaining_risk = post["risk_level"]

    mime_type = (
        "text/html;charset=utf-8"
        if fmt == "html"
        else ("text/markdown;charset=utf-8" if fmt == "md" else "text/plain;charset=utf-8")
    )

    return {
        "isolated_from_audit_logs": True,
        "stored_on_disk": False,
        "html_executed": False,
        "original_filename": safe_name,
        "sanitised_filename": _make_sanitised_filename(safe_name),
        "format": fmt,
        "mime_type": mime_type,
        "changed": changed,
        "original_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "sanitised_sha256": hashlib.sha256(sanitised_content.encode("utf-8")).hexdigest(),
        "original_content": content,
        "sanitised_content": sanitised_content,
        "summary": {
            "findings_total_before": len(inspection["findings"]),
            "findings_selected": len(selected_map),
            "findings_applied": len(applied_actions),
            "findings_unmatched": unmatched_ids,
            "merged_spans_modified": merged_span_count,
            "original_chars": len(content),
            "sanitised_chars": len(sanitised_content),
            "lines_removed": lines_removed,
            "lines_added": lines_added,
            "remaining_findings_count": len(remaining_findings),
            "remaining_risk_level": remaining_risk,
        },
        "applied_actions": applied_actions,
        "remaining_findings": remaining_findings,
        "unified_diff": unified_diff,
        "diff_rows": diff_rows,
        "disclaimer": SANITIZE_DISCLAIMER,
    }
