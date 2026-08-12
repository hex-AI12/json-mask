#!/usr/bin/env python3
"""
json-mask — redact sensitive fields from JSON before logging or sharing.

Usage:
    echo '{"password":"secret","user":"alice"}' | python3 mask.py
    cat payload.json | python3 mask.py --fields password,token,secret
    python3 mask.py payload.json --replacement "[REDACTED]"
    python3 mask.py payload.json --pattern ".*key$" --replacement "***"
    python3 mask.py payload.json --dry-run

Exit codes:
    0  success
    1  invalid JSON
    2  usage error
"""

import argparse
import json
import re
import sys
from typing import Any

# Defaults: case-insensitive substring match against key names
DEFAULT_PATTERNS = [
    r"password",
    r"passwd",
    r"secret",
    r"token",
    r"api[_\-]?key",
    r"auth",
    r"credential",
    r"private[_\-]?key",
    r"access[_\-]?key",
    r"session[_\-]?id",
    r"ssn",
    r"credit[_\-]?card",
    r"cvv",
    r"pin\b",
]

DEFAULT_REPLACEMENT = "[REDACTED]"


def build_matcher(patterns: list[str]) -> re.Pattern:
    combined = "|".join(f"(?:{p})" for p in patterns)
    return re.compile(combined, re.IGNORECASE)


def exact_field_pattern(field: str) -> str:
    """Return a regex that matches a field name exactly."""
    return f"^{re.escape(field)}$"


def mask_value(value: Any, replacement: str) -> Any:
    """Return a safe representation of a redacted value."""
    if value is None:
        return replacement
    if isinstance(value, bool):
        return replacement
    if isinstance(value, (int, float)):
        return 0
    if isinstance(value, str):
        if len(value) <= 4:
            return replacement
        # Show first 2 chars + mask + last 2 chars for long strings
        visible = min(2, len(value) // 4)
        return value[:visible] + replacement + value[-visible:]
    # For lists/dicts nested under a sensitive key, fully replace
    return replacement


def redact(
    obj: Any,
    matcher: re.Pattern,
    replacement: str,
    path: str = "",
    stats: dict | None = None,
) -> Any:
    """Recursively walk obj and redact fields whose keys match matcher."""
    if stats is None:
        stats = {}

    if isinstance(obj, dict):
        result = {}
        for key, val in obj.items():
            key_path = f"{path}.{key}" if path else key
            if matcher.search(str(key)):
                result[key] = mask_value(val, replacement)
                stats[key_path] = type(val).__name__
            else:
                result[key] = redact(val, matcher, replacement, key_path, stats)
        return result
    elif isinstance(obj, list):
        return [
            redact(item, matcher, replacement, f"{path}[{i}]", stats)
            for i, item in enumerate(obj)
        ]
    else:
        return obj


def process_stream(
    stream,
    matcher: re.Pattern,
    replacement: str,
    pretty: bool,
    dry_run: bool,
    quiet: bool,
) -> tuple[int, int]:
    """Process a stream of newline-delimited JSON objects. Returns (ok, errors)."""
    ok = 0
    errors = 0
    indent = 2 if pretty else None
    separators = None if pretty else (",", ":")

    for lineno, line in enumerate(stream, 1):
        line = line.rstrip("\n")
        if not line.strip():
            print()
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            print(f"[json-mask] line {lineno}: invalid JSON — {e}", file=sys.stderr)
            errors += 1
            # Pass through unchanged so pipeline doesn't silently drop lines
            print(line)
            continue

        stats: dict = {}
        masked = redact(obj, matcher, replacement, stats=stats)
        ok += 1

        if dry_run:
            if stats:
                print(f"[dry-run] Would redact {len(stats)} field(s):", file=sys.stderr)
                for k in stats:
                    print(f"  - {k} ({stats[k]})", file=sys.stderr)
            else:
                print("[dry-run] No sensitive fields found.", file=sys.stderr)
            print(line)
        else:
            if stats and not quiet:
                print(
                    f"[json-mask] redacted {len(stats)} field(s): {', '.join(stats.keys())}",
                    file=sys.stderr,
                )
            print(json.dumps(masked, indent=indent, separators=separators))

    return ok, errors


def process_file_or_stdin(
    path: str | None,
    matcher: re.Pattern,
    replacement: str,
    pretty: bool,
    dry_run: bool,
    quiet: bool,
) -> tuple[int, int]:
    """Process a file (or stdin if path is None). Handles both NDJSON and single JSON."""
    def run(stream):
        content = stream.read()
        # Try single JSON first
        try:
            obj = json.loads(content)
            stats: dict = {}
            masked = redact(obj, matcher, replacement, stats=stats)
            indent = 2 if pretty else None
            separators = None if pretty else (",", ":")
            if dry_run:
                if stats:
                    print(
                        f"[dry-run] Would redact {len(stats)} field(s):", file=sys.stderr
                    )
                    for k in stats:
                        print(f"  - {k} ({stats[k]})", file=sys.stderr)
                else:
                    print("[dry-run] No sensitive fields found.", file=sys.stderr)
                print(content, end="" if content.endswith("\n") else "\n")
            else:
                if stats and not quiet:
                    print(
                        f"[json-mask] redacted {len(stats)} field(s): {', '.join(stats.keys())}",
                        file=sys.stderr,
                    )
                print(json.dumps(masked, indent=indent, separators=separators))
            return 1, 0
        except json.JSONDecodeError:
            pass

        # Fall back to NDJSON line-by-line
        import io
        return process_stream(
            io.StringIO(content),
            matcher,
            replacement,
            pretty,
            dry_run,
            quiet,
        )

    if path:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return run(f)
        except OSError as e:
            print(f"[json-mask] cannot open {path}: {e}", file=sys.stderr)
            sys.exit(2)
    else:
        return run(sys.stdin)


def main():
    parser = argparse.ArgumentParser(
        prog="json-mask",
        description="Redact sensitive fields from JSON objects.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  echo '{"password":"s3cr3t","user":"alice"}' | python3 mask.py
  cat log.ndjson | python3 mask.py --fields api_key,token
  python3 mask.py payload.json --pattern ".*secret.*" --replacement "***"
  python3 mask.py payload.json --dry-run
  python3 mask.py payload.json --list-defaults
""",
    )
    parser.add_argument("file", nargs="?", help="JSON file to process (default: stdin)")
    parser.add_argument(
        "--fields",
        help="Comma-separated exact field names to redact (appended to defaults)",
    )
    parser.add_argument(
        "--pattern",
        help="Regex pattern to match keys (appended to defaults)",
    )
    parser.add_argument(
        "--only",
        action="store_true",
        help="Use only --fields/--pattern, not defaults",
    )
    parser.add_argument(
        "--replacement",
        default=DEFAULT_REPLACEMENT,
        help=f"Replacement value (default: {DEFAULT_REPLACEMENT!r})",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print output with 2-space indent",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be redacted without modifying output",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stderr info messages",
    )
    parser.add_argument(
        "--list-defaults",
        action="store_true",
        help="Print default field patterns and exit",
    )

    args = parser.parse_args()

    if args.list_defaults:
        print("Default patterns (case-insensitive key match):")
        for p in DEFAULT_PATTERNS:
            print(f"  {p}")
        sys.exit(0)

    # Build pattern list
    if args.only:
        patterns = []
    else:
        patterns = list(DEFAULT_PATTERNS)

    if args.fields:
        for f in args.fields.split(","):
            f = f.strip()
            if f:
                # Exact key name match (anchored)
                patterns.append(exact_field_pattern(f))

    if args.pattern:
        patterns.append(args.pattern)

    if not patterns:
        print("[json-mask] no patterns specified and --only set. Nothing to redact.", file=sys.stderr)
        sys.exit(2)

    try:
        matcher = build_matcher(patterns)
    except re.error as e:
        print(f"[json-mask] invalid regex pattern: {e}", file=sys.stderr)
        sys.exit(2)

    ok, errors = process_file_or_stdin(
        args.file,
        matcher,
        args.replacement,
        args.pretty,
        args.dry_run,
        args.quiet,
    )

    if errors > 0 and ok == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
