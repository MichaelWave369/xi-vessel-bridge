"""Bounded read-only Phi seat discovery. No posting or persistent raw capture."""
import argparse
import getpass
import http.client
import json
import os
import re
import ssl
import sys
import warnings

HOST = "room.xi-field.com"
PATH = "/table-seat/phi/events"
MAX_BYTES = 512 * 1024
MAX_PAGES = 3
LIMIT = 5
TIMEOUT = 10
FIELDS = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class Refused(Exception):
    pass


def require(ok):
    if not ok:
        raise Refused("Discovery refused; no response details retained")


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out)
        out[key] = value
    return out


def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_BYTES)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                          parse_constant=lambda _: require(False))
    except (ValueError, UnicodeError, RecursionError):
        raise Refused("Invalid JSON") from None


def is_cursor(value):
    return type(value) is int and 0 <= value < 2**63


def field_shape(value, depth=0):
    if depth >= 6:
        return "depth-limited"
    if type(value) is dict:
        require(len(value) <= 100)
        # Keys can themselves be private content. Only conventional field names
        # are shown; the resulting report is still local and requires review.
        return {k: field_shape(v, depth + 1) for k, v in value.items()
                if FIELDS.fullmatch(k)}
    if type(value) is list:
        variants = {}
        for item in value[:LIMIT]:
            shape = field_shape(item, depth + 1)
            variants[json.dumps(shape, sort_keys=True)] = shape
        return {"array_item_shapes": list(variants.values())}
    return {str: "string", int: "integer", float: "number",
            bool: "boolean", type(None): "null"}.get(type(value), "unknown")


def summarize(page, after):
    require(type(page) is dict)
    events = page.get("messages", page.get("events"))
    next_cursor, latest = page.get("next_cursor"), page.get("latest_id")
    more = page.get("has_more")
    # No assumption that latest equals next or that IDs are contiguous.
    recognized = is_cursor(next_cursor) and is_cursor(latest) and type(more) is bool
    own_fields = set()
    if type(events) is list:
        for event in events[:LIMIT]:
            if type(event) is not dict:
                continue
            for key, value in event.items():
                if FIELDS.fullmatch(key) and type(value) is str and value.strip().casefold() in (
                    "phi", "φ", "phi · xi-vessel-bridge (mikey)"):
                    own_fields.add(key)
    return {
        "shape": field_shape(page),
        "event_count": len(events) if type(events) is list else None,
        "cursor_fields_recognized": recognized,
        "next_equals_latest": next_cursor == latest if recognized else None,
        "next_less_than_latest": next_cursor < latest if recognized else None,
        "cursor_advances": next_cursor > after if recognized else None,
        "has_more": more if recognized else None,
        "possible_phi_display_fields": sorted(own_fields),
        "stable_author_identity_verified": False,
    }


class ReadOnlyHTTPS:
    """Fixed direct TLS destination, no proxy, redirects, POST or automatic retry."""
    def __init__(self, key):
        require(type(key) is str and 16 <= len(key) <= 512 and
                re.fullmatch(r"[A-Za-z0-9_-]+", key) is not None)
        self._key = key

    def get(self, after):
        require(is_cursor(after))
        require(not os.environ.get("SSLKEYLOGFILE"))
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(HOST, 443, timeout=TIMEOUT, context=context)
        try:
            conn.request("GET", f"{PATH}?after={after}&limit={LIMIT}",
                         headers={"Authorization": "Bearer " + self._key,
                                  "Accept": "application/json", "Accept-Encoding": "identity"})
            response = conn.getresponse()
            require(response.status == 200)
            require(response.getheader("Content-Type", "").split(";")[0].strip().lower() == "application/json")
            require(response.getheader("Content-Encoding", "identity").lower() == "identity")
            length = response.getheader("Content-Length")
            if length is not None:
                require(length.isascii() and length.isdecimal() and len(length) <= 9 and int(length) <= MAX_BYTES)
            return decode(response.read(MAX_BYTES + 1))
        except (OSError, http.client.HTTPException, ValueError):
            raise Refused("HTTPS discovery failed") from None
        finally:
            conn.close()


def discover(transport, pages=1, after=0):
    require(type(pages) is int and 1 <= pages <= MAX_PAGES and is_cursor(after))
    report = []
    for _ in range(pages):
        page = transport.get(after)
        summary = summarize(page, after)
        report.append(summary)
        if (not summary["cursor_fields_recognized"] or not summary["has_more"]
                or not summary["cursor_advances"] or not summary["next_less_than_latest"]):
            break
        after = page["next_cursor"]
    return {"schema": "PhiXi.FirstContact.Structure.v1",
            "pages": report, "raw_content_retained": False,
            "posting_authority": False, "stable_author_identity_verified": False,
            "review_before_sharing": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-read", action="store_true", help="explicitly authorize bounded GET only")
    parser.add_argument("--old-key-revoked", action="store_true")
    parser.add_argument("--pages", type=int, default=1, choices=range(1, MAX_PAGES + 1))
    parser.add_argument("--after", type=int, default=0)
    args = parser.parse_args(argv)
    try:
        require(args.live_read and args.old_key_revoked and is_cursor(args.after))
        # Refuse fallback to echoed input; do not accept key on command line or env.
        require(sys.stdin.isatty())
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass("Replacement Phi seat key (masked): ")
        transport = ReadOnlyHTTPS(key)
        del key
        result = discover(transport, args.pages, args.after)
        del transport
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (Refused, getpass.GetPassWarning, EOFError, KeyboardInterrupt, OSError, ValueError):
        print("First Contact stopped; no raw response or credential printed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
