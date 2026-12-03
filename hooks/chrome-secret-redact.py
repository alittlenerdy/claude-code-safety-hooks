#!/usr/bin/env python3
"""PostToolUse hook: redact secret-looking values from browser-automation tool output.

Why: an agent driving a browser (for example Claude in Chrome's find / get_page_text tools) that opens
a vendor's API-key or integrations page reads the key straight into its transcript. Transcripts
persist, and rotating the key does not redact the history. This hook rewrites the tool output before
the model sees it. It happened twice in one afternoon in our own setup before this existed.

How: replaces the tool output via hookSpecificOutput.updatedMCPToolOutput (Claude Code hooks docs).
Text blocks are redacted; other blocks (images) pass through unchanged. No match -> no output, so the
original output is kept.

Rules:
  1. Known key prefixes anywhere (sbp_, sk-, ghp_, github_pat_, xox?-, AKIA, AIza, pk_/sk_ live/test, re_).
  2. Long hex runs (32+) anywhere.
  3. On an API/token/key page (a URL in the output matches KEY_PAGE), any mixed-case alphanumeric
     token of 20-128 chars that has letters and digits.

A screenshot still shows the key: pair this with a rule never to screenshot key pages.
Self-test: python3 hooks/chrome-secret-redact.py --self-test   (fixtures are synthetic)
"""
import json, re, sys

PREFIX = re.compile(
    r"(sbp_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|[ps]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|re_[A-Za-z0-9_]{20,})"
)
HEX = re.compile(r"(?<![0-9A-Fa-f])[0-9a-fA-F]{32,}(?![0-9A-Fa-f])")
KEY_PAGE = re.compile(r"https?://\S*(api[-_]?key|/api\b|/api[/?#]|tokens?\b|/keys?\b|integrations|credential|secret|developer|access-token)", re.I)
GENERIC = re.compile(r"(?<![A-Za-z0-9_\-/.=])([A-Za-z0-9_\-]{20,128})(?![A-Za-z0-9_\-/.])")

def _looks_secret(tok: str) -> bool:
    return bool(re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok)) or \
        (bool(re.search(r"\d", tok)) and bool(re.search(r"[A-Za-z]", tok)) and len(tok) >= 24 and "-" not in tok and "_" not in tok[:3])

def redact(text: str):
    n = 0
    def sub(m):
        nonlocal n; n += 1
        return f"[redacted:{len(m.group(0))}ch]"
    text = PREFIX.sub(sub, text)
    text = HEX.sub(sub, text)
    if KEY_PAGE.search(text):
        def gsub(m):
            nonlocal n
            tok = m.group(1)
            if _looks_secret(tok):
                n += 1
                return f"[redacted:{len(tok)}ch]"
            return tok
        text = GENERIC.sub(gsub, text)
    return text, n

def process(resp):
    """Return (new_blocks_or_None, count)."""
    total = 0
    if isinstance(resp, str):
        t, n = redact(resp)
        return ([{"type": "text", "text": t}] if n else None), n
    blocks = resp
    if isinstance(resp, dict):
        blocks = resp.get("content", resp.get("result", None))
        if blocks is None:
            t, n = redact(json.dumps(resp))
            return ([{"type": "text", "text": t}] if n else None), n
    if isinstance(blocks, str):
        return process(blocks)
    if not isinstance(blocks, list):
        return None, 0
    out = []
    for b in blocks:
        if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str):
            t, n = redact(b["text"]); total += n
            out.append({**b, "text": t})
        elif isinstance(b, str):
            t, n = redact(b); total += n
            out.append({"type": "text", "text": t})
        else:
            out.append(b)
    return (out if total else None), total

def self_test():
    cases = [
        ("URL: https://dashboard.example-vendor.com/api\nAPI keys\nmy_key\nqWzRt8KpLm3NvB7xYcD2fGhJa\nEdit", True),
        ('ref_180 button "0f1e2d3c4b5a69788796a5b4c3d2e1f0"\nTab: https://app.example.com/settings?s=integrations', True),
        ("token sbp_0123456789abcdefABCDEF0123", True),
        ("URL: https://mail.example.com/inbox\nopt-out link vs reply line", False),
        ("URL: https://www.example.com/blog\nOrder ord_Ab3dEfGh5jKlMn7p is live", False),
    ]
    ok = True
    for text, want in cases:
        _, n = redact(text)
        got = n > 0
        print(("PASS" if got == want else "FAIL"), want, n, text[:50].replace("\n", " | "))
        ok &= got == want
    return 0 if ok else 1

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        sys.exit(self_test())
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)
    resp = data.get("tool_response")
    new, n = process(resp)
    if not new:
        sys.exit(0)
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": new,
                                             "additionalContext": f"chrome-secret-redact: {n} secret-looking value(s) redacted from this output."}}))
    sys.exit(0)

if __name__ == "__main__":
    main()
