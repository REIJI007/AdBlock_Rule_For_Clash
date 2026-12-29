#!/usr/bin/env python3
"""Build FlClash-compatible Surge modules from the upstream ABP collections.

The compiler keeps network filters that can be projected to routing rules.
Browser-only cosmetics, allowlist exceptions and response transformations are
reported rather than silently rewritten as unconditional REJECT rules.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

SOURCES = {
    "full": (
        "https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION.txt",
        "adblock_mitm_full.txt",
        "AdBlock Rule Collection Full",
    ),
    "lite": (
        "https://raw.githubusercontent.com/REIJI007/Adblock-Rule-Collection/main/ADBLOCK_RULE_COLLECTION_Lite.txt",
        "adblock_mitm_lite.txt",
        "AdBlock Rule Collection Lite",
    ),
}

KNOWN_OPTIONS = {
    "1p", "3p", "all", "app", "badfilter", "cookie", "csp", "denyallow",
    "document", "domain", "elemhide", "empty", "extension", "font",
    "generichide", "genericblock", "header", "image", "important", "match-case",
    "media", "method", "mp4", "network", "object", "object-subrequest",
    "other", "permissions", "ping", "popup", "popunder", "redirect",
    "redirect-rule", "removeparam", "replace", "rewrite", "script", "sitekey",
    "specifichide", "stealth", "stylesheet", "subdocument", "third-party",
    "first-party", "to", "from", "urlskip", "urltransform", "webrtc",
    "websocket", "xmlhttprequest", "jsonprune",
}
NON_BLOCKING_ACTIONS = {
    "redirect", "redirect-rule", "csp", "removeparam", "replace", "header",
    "urltransform", "urlskip", "permissions", "jsonprune", "cookie", "rewrite",
}
SAFE_OPTIONS = {"important", "match-case"}
COSMETIC_MARKERS = ("##", "#@#", "#$#", "#?#", "#%#")
DOMAIN_ONLY_RE = re.compile(r"^\|\|([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\^$")
HOST_ANCHOR_RE = re.compile(r"^([A-Za-z0-9*._-]+)(.*)$")
OPTION_ATOM_RE = re.compile(r"^~?[A-Za-z0-9][A-Za-z0-9_-]*(?:=[^,$]*)?$")

# Bound generated logical-rule size when exceptions overlap a blocking filter.
MAX_EXCEPTION_CONDITIONS_PER_BLOCK = 64

# Resource types whose HTTPS request context has a direct Fetch Metadata equivalent.
# Requests without these headers are deliberately not widened into unconditional blocks.
REQUEST_TYPE_OPTIONS = {
    "document", "font", "image", "media", "object", "object-subrequest",
    "other", "ping", "popup", "script", "stylesheet", "subdocument",
    "webbundle", "websocket", "webrtc", "xmlhttprequest", "mp4",
}
FETCH_DEST_VALUES = {
    "document": frozenset({"document"}),
    "font": frozenset({"font"}),
    "image": frozenset({"image"}),
    "media": frozenset({"audio", "video"}),
    "object": frozenset({"object", "embed"}),
    "script": frozenset({"script"}),
    "stylesheet": frozenset({"style"}),
    "subdocument": frozenset({"frame", "iframe"}),
}


def option_key(option: str) -> str:
    key = option.split("=", 1)[0].strip().lower()
    return key[1:] if key.startswith("~") else key


def request_scope_predicates(
    options: list[str],
    *,
    exception: bool = False,
) -> tuple[tuple[frozenset[str] | None, frozenset[str]], tuple[frozenset[str] | None, frozenset[str]]]:
    """Return exact finite/inverted predicates for resource type and HTTP method.

    An absent or unrecognized predicate is represented as unrestricted. For
    $document exceptions this is intentional: ABP treats them as page-wide
    allowlists, not merely as requests with Sec-Fetch-Dest: document.
    """
    type_options = [option for option in options if option_key(option) in REQUEST_TYPE_OPTIONS]
    type_allow: set[str] = set()
    type_exclude: set[str] = set()
    has_positive_type = False
    type_unknown = False

    if exception and any(option_key(option) == "document" for option in options):
        type_options = []
        type_unknown = True

    # Keep ABP resource-type identities for exception intersection even when
    # this particular type cannot be identified by FlClash's HTTP metadata.
    # Some legacy modifiers are aliases/subtypes of a broader ABP request type.
    overlap_type_aliases = {
        "object-subrequest": "object",
        "mp4": "media",
    }
    for option in type_options:
        key = option_key(option)
        if key not in REQUEST_TYPE_OPTIONS:
            type_unknown = True
            continue
        identity = overlap_type_aliases.get(key, key)
        values = {identity}
        if option.strip().startswith("~"):
            type_exclude.update(values)
        else:
            has_positive_type = True
            type_allow.update(values)

    if type_unknown:
        type_predicate = (None, frozenset())
    elif has_positive_type:
        type_predicate = (frozenset(type_allow - type_exclude), frozenset())
    else:
        type_predicate = (None, frozenset(type_exclude))

    method_options = [option for option in options if option_key(option) == "method"]
    method_allow: set[str] = set()
    method_exclude: set[str] = set()
    method_unknown = len(method_options) > 1

    if len(method_options) == 1:
        option = method_options[0]
        if "=" not in option:
            method_unknown = True
        else:
            raw_value = option.split("=", 1)[1].strip()
            tokens = raw_value.split("|")
            value_negated = bool(tokens) and all(token.startswith("~") for token in tokens)
            mixed_negation = any(token.startswith("~") for token in tokens) and not value_negated
            negated = option.strip().startswith("~") or value_negated
            if (
                not raw_value
                or mixed_negation
                or (option.strip().startswith("~") and value_negated)
            ):
                method_unknown = True
            else:
                normalized = [token[1:] if value_negated else token for token in tokens]
                if any(not re.fullmatch(r"[!#$%&'*+.^_`~0-9A-Za-z-]+", token) for token in normalized):
                    method_unknown = True
                elif negated:
                    method_exclude.update(token.upper() for token in normalized)
                else:
                    method_allow.update(token.upper() for token in normalized)

    if method_unknown:
        method_predicate = (None, frozenset())
    elif method_allow:
        method_predicate = (frozenset(method_allow), frozenset())
    else:
        method_predicate = (None, frozenset(method_exclude))

    return type_predicate, method_predicate



def exception_to_rewrite(
    pattern: str,
    options: list[str] | None,
) -> tuple[str, str | None] | None:
    """Compile an allow exception into an identity URL rewrite or refuse it.

    Concord selects the first matching URL rewrite. Replacing the matched URL
    substring with $0 is an identity operation, so an exception placed before
    the matching blocker lets the request continue without changing its URL.
    """
    if options is None:
        return None
    option_names = {option_key(option) for option in options}
    allowed = SAFE_OPTIONS | REQUEST_TYPE_OPTIONS | {"method", "all"}
    if any(name not in allowed for name in option_names):
        return None

    type_options = [
        option for option in options if option_key(option) in REQUEST_TYPE_OPTIONS
    ]
    method_options = [
        option for option in options if option_key(option) == "method"
    ]
    type_predicate, method_predicate = request_scope_predicates(
        options, exception=True
    )
    type_allow, _ = type_predicate
    method_allow, _ = method_predicate

    destinations = None
    if type_options:
        if type_allow is None or not type_allow:
            return None
        if any(resource_type not in FETCH_DEST_VALUES for resource_type in type_allow):
            return None
        destinations = frozenset(
            destination
            for resource_type in type_allow
            for destination in FETCH_DEST_VALUES[resource_type]
        )
    if method_options and (method_allow is None or not method_allow):
        return None

    expression = abp_to_regex(pattern, "match-case" in option_names)
    if expression is None:
        return None
    if not type_options and not method_options:
        return expression, None

    head = request_head_pattern(
        method_allow if method_options else None,
        destinations,
    )
    return (expression, head) if head else None


def predicates_are_disjoint(
    left: tuple[frozenset[str] | None, frozenset[str]],
    right: tuple[frozenset[str] | None, frozenset[str]],
) -> bool:
    """Prove two finite/cofinite predicates cannot both match."""
    left_allow, left_exclude = left
    right_allow, right_exclude = right
    if left_allow is not None and right_allow is not None:
        return left_allow.isdisjoint(right_allow)
    if left_allow is not None:
        return left_allow.issubset(right_exclude)
    if right_allow is not None:
        return right_allow.issubset(left_exclude)
    return False


def request_head_pattern(
    methods: frozenset[str] | None,
    destinations: frozenset[str] | None,
) -> str:
    """Build a Concord request-head regex for exact method/destination predicates."""
    method_prefix = ""
    if methods is not None:
        alternatives = "|".join(re.escape(item) for item in sorted(methods))
        method_prefix = "^(?:" + alternatives + r")\s"

    destination_condition = ""
    if destinations is not None:
        alternatives = "|".join(re.escape(item) for item in sorted(destinations))
        destination_condition = r"Sec-Fetch-Dest:[ \t]*(?:" + alternatives + r")"

    if method_prefix and destination_condition:
        # The header may be followed by other fields; match its CRLF terminator.
        return "(?is)" + method_prefix + r"[\s\S]*?\r\n" + destination_condition + r"(?:\r\n|$)"
    if method_prefix:
        return "(?i)" + method_prefix
    if destination_condition:
        return "(?im)^" + destination_condition + r"\r?$"
    return ""

def parse_options(suffix: str) -> list[str] | None:
    """Parse a recognizable ABP option suffix; return None for unknown syntax."""
    if not suffix:
        return None
    options = [item.strip() for item in suffix.split(",")]
    if not options or any(not item or not OPTION_ATOM_RE.fullmatch(item) for item in options):
        return None
    for option in options:
        if option_key(option) not in KNOWN_OPTIONS:
            return None
        if "=" in option and not option.split("=", 1)[1].strip():
            return None
    return options


def split_filter(line: str) -> tuple[str, list[str], bool]:
    """Return pattern, parsed options and an invalid-option-suffix flag.

    A syntactically option-like but unknown suffix must not be treated as part
    of the URL pattern; doing so would emit a bogus URL-REGEX rule.
    """
    marker = line.rfind("$")
    if marker > 0:
        suffix = line[marker + 1 :]
        atoms = [item.strip() for item in suffix.split(",")]
        if atoms and all(OPTION_ATOM_RE.fullmatch(item) for item in atoms):
            options = parse_options(suffix)
            if options is None:
                return line[:marker], [], True
            return line[:marker], options, False
    return line, [], False


def canonical_badfilter_key(pattern: str, options: list[str]) -> tuple[str, tuple[str, ...]]:
    """Normalize option case/order so a badfilter disables the matching rule."""
    normalized = tuple(sorted(option.strip().lower() for option in options if option_key(option) != "badfilter"))
    match_case = any(option_key(option) == "match-case" for option in options)
    return (pattern if match_case else pattern.casefold()), normalized


def collect_badfilters(path: Path) -> set[tuple[str, tuple[str, ...]]]:
    disabled: set[tuple[str, tuple[str, ...]]] = set()
    with path.open("r", encoding="utf-8-sig", errors="replace") as stream:
        for raw in stream:
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            pattern, options, invalid_options = split_filter(line)
            if not invalid_options and any(option_key(option) == "badfilter" for option in options):
                disabled.add(canonical_badfilter_key(pattern, options))
    return disabled

def literal_host_anchor(pattern: str) -> str | None:
    """Return a provable literal host for a host- or scheme-anchored ABP pattern.

    Patterns without a literal host (regular expressions, unanchored substrings,
    wildcard hosts, malformed anchors) return None. None must be treated as
    potentially overlapping every blocking rule in strict mode.
    """
    target = pattern
    if target.startswith("||"):
        target = target[2:]
    elif target.startswith("|"):
        target = target[1:]
        scheme = re.match(r"^https?://", target, re.IGNORECASE)
        if not scheme:
            return None
        target = target[scheme.end():]
    else:
        return None

    match = re.match(r"^([A-Za-z0-9.-]+)(?::[0-9]+)?(?=$|[\\/^*])", target)
    if not match:
        return None
    # A wildcard immediately after the apparent hostname may consume more
    # hostname labels (e.g. example.com*.evil), so it is not a safe DNS anchor.
    if target[match.end():].startswith("*"):
        return None
    return normalize_domain(match.group(1))


def collect_exceptions(
    path: Path,
    disabled: set[tuple[str, tuple[str, ...]]],
) -> list[tuple[str, list[str] | None]]:
    """Collect active ABP network exceptions, retaining unparsed ones as global conflicts.

    A module's DIRECT exception would bypass the user's later profile rules.
    Therefore the compiler does not emit exceptions as routing actions. Instead,
    it excludes any non-important block filter that may overlap an exception.
    This is intentionally conservative: uncertain overlap means the block rule
    is omitted rather than risking an extra block not present upstream.
    """
    exceptions: list[tuple[str, list[str] | None]] = []
    seen: set[tuple[str, tuple[str, ...]] | tuple[str, None]] = set()
    with path.open("r", encoding="utf-8-sig", errors="replace") as stream:
        for raw in stream:
            line = raw.strip()
            if not line.startswith("@@"):
                continue
            pattern, options, invalid_options = split_filter(line[2:])
            if invalid_options:
                key = (pattern.casefold(), None)
                if key not in seen:
                    seen.add(key)
                    exceptions.append((pattern, None))
                continue
            key = canonical_badfilter_key(pattern, options)
            if key in disabled or (key[0], key[1]) in seen:
                continue
            seen.add((key[0], key[1]))
            exceptions.append((pattern, options))
    return exceptions


def literal_anchored_url_prefix(pattern: str) -> str | None:
    """Return a provable literal path/query prefix after an ABP || host anchor."""
    if not pattern.startswith("||") or (len(pattern) >= 2 and pattern.startswith("/")):
        return None
    target = pattern[2:]
    match = re.match(r"^([A-Za-z0-9.-]+)(?::[0-9]+)?(?=$|[\\/^*])", target)
    if not match or target[match.end():].startswith("*"):
        return None
    rest = target[match.end():]
    if not rest or rest.startswith("^"):
        return ""
    if not rest.startswith(("/", "?")):
        return None

    prefix: list[str] = []
    index = 0
    while index < len(rest):
        char = rest[index]
        if char in "*^":
            break
        if char == chr(92):
            # Escaped ABP syntax is not interpreted here; keep the overlap conservative.
            return None
        if char == "|":
            break
        prefix.append(char)
        index += 1
    return "".join(prefix)


def url_patterns_may_overlap(blocking_pattern: str, exception_pattern: str) -> bool:
    """Disprove overlap only when both patterns require incompatible literal path prefixes."""
    blocking_prefix = literal_anchored_url_prefix(blocking_pattern)
    exception_prefix = literal_anchored_url_prefix(exception_pattern)
    if blocking_prefix is None or exception_prefix is None:
        return True
    if not blocking_prefix or not exception_prefix:
        return True
    block = blocking_prefix.casefold()
    exception = exception_prefix.casefold()
    return block.startswith(exception) or exception.startswith(block)


def build_exception_host_index(
    entries: list[tuple[
        str | None,
        str,
        tuple[frozenset[str] | None, frozenset[str]],
        tuple[frozenset[str] | None, frozenset[str]],
    ]],
) -> tuple[dict, list[tuple]]:
    """Index exception scopes by reversed DNS labels and retain URL/type/method predicates."""
    root = {"children": {}, "entries": [], "subtree": []}
    global_entries: list[tuple] = []
    for host, pattern, type_predicate, method_predicate in entries:
        entry = (pattern, type_predicate, method_predicate)
        if host is None:
            global_entries.append(entry)
            continue
        root["subtree"].append(entry)
        node = root
        for label in reversed(host.split(".")):
            node = node["children"].setdefault(
                label, {"children": {}, "entries": [], "subtree": []}
            )
            node["subtree"].append(entry)
        node["entries"].append(entry)
    return root, global_entries


def exception_may_overlap(
    blocking_pattern: str,
    blocking_scope: tuple[
        tuple[frozenset[str] | None, frozenset[str]],
        tuple[frozenset[str] | None, frozenset[str]],
    ],
    exception_index: tuple[dict, list[tuple]],
) -> bool:
    """Return true only when host, resource type and method scopes may intersect."""
    root, global_entries = exception_index
    candidates = list(global_entries)
    block_host = literal_host_anchor(blocking_pattern)
    if block_host is None:
        candidates.extend(root["subtree"])
    else:
        node = root
        labels = list(reversed(block_host.split(".")))
        for position, label in enumerate(labels):
            child = node["children"].get(label)
            if child is None:
                break
            node = child
            if position < len(labels) - 1:
                # Exceptions on parent hosts also cover this blocking host.
                candidates.extend(node["entries"])
        else:
            # Exact-host and descendant-host exceptions can overlap a suffix rule.
            candidates.extend(node["subtree"])

    block_type, block_method = blocking_scope
    for exception_pattern, exception_type, exception_method in candidates:
        if not url_patterns_may_overlap(blocking_pattern, exception_pattern):
            continue
        if predicates_are_disjoint(block_type, exception_type):
            continue
        if predicates_are_disjoint(block_method, exception_method):
            continue
        return True
    return False


def pattern_to_condition(pattern: str, match_case: bool) -> str | None:
    """Translate one ABP network pattern into a Concord logical-rule operand."""
    domain_match = DOMAIN_ONLY_RE.fullmatch(pattern)
    if domain_match:
        domain = normalize_domain(domain_match.group(1))
        if domain:
            return f"DOMAIN-SUFFIX,{domain}"

    expression = abp_to_regex(pattern, match_case)
    if expression is None:
        return None
    # Quoting preserves commas inside URL-REGEX. Escape literal quotes as regex hex.
    expression = expression.replace('"', r"\x22")
    return 'URL-REGEX,"' + expression + '"'


def build_condition_host_index(
    entries: list[tuple[str | None, str]],
) -> tuple[dict, list[str]]:
    """Index safe exception conditions by reversed DNS labels."""
    root = {"children": {}, "conditions": [], "subtree": []}
    global_conditions: list[str] = []
    for host, condition in entries:
        if host is None:
            global_conditions.append(condition)
            continue
        # Keep a root-level count/list so hostless blocking regexes can know
        # whether any host-scoped exception may overlap them.
        root["subtree"].append(condition)
        node = root
        for label in reversed(host.split(".")):
            child = node["children"].setdefault(
                label, {"children": {}, "conditions": [], "subtree": []}
            )
            node = child
            node["subtree"].append(condition)
        node["conditions"].append(condition)
    return root, sorted(set(global_conditions))


def conditions_for_host(
    host: str,
    index: tuple[dict, list[str]],
) -> list[str]:
    """Return exceptions whose host patterns can overlap this host or its subdomains."""
    root, global_conditions = index
    found = list(global_conditions)
    node = root
    labels = list(reversed(host.split(".")))
    for position, label in enumerate(labels):
        child = node["children"].get(label)
        if child is None:
            return sorted(set(found))
        node = child
        if position < len(labels) - 1:
            found.extend(node["conditions"])
    # A DOMAIN-SUFFIX blocking rule also covers all descendant hosts.
    found.extend(node["subtree"])
    return sorted(set(found))


def all_conditions(index: tuple[dict, list[str]]) -> list[str]:
    """Return every exception condition, for a block pattern with no host anchor."""
    root, global_conditions = index
    return sorted(set(global_conditions) | set(root["subtree"]))


def subtract_exception_conditions(
    blocking_condition: str,
    exceptions: list[str],
) -> str:
    """Build block AND NOT(OR(exceptions)), chunked to bound logical-rule size."""
    unique = sorted(set(exceptions))
    if not unique:
        return blocking_condition

    negated_groups: list[str] = []
    # Several bounded OR groups avoid a single enormous nested logical operand.
    for offset in range(0, len(unique), 64):
        group = unique[offset:offset + 64]
        if len(group) == 1:
            negated_groups.append(f"NOT,(({group[0]}))")
        else:
            alternatives = ",".join(f"({condition})" for condition in group)
            disjunction = f"OR,({alternatives})"
            negated_groups.append(f"NOT,(({disjunction}))")

    operands = [f"({blocking_condition})"]
    operands.extend(f"({condition})" for condition in negated_groups)
    return "AND,(" + ",".join(operands) + ")"


def regex_supported_by_concord(expression: str) -> bool:
    """Reject constructs not supported by the Concord core's Rust regex engine."""
    unsupported = (
        r"\(\?(?:[=!]|<[=!])",     # look-ahead / look-behind
        r"\\(?:[1-9]|k[<{'])",     # numeric or named backreference
        r"\(\?(?:R|0|[1-9]|\()",   # recursion / subroutine / conditional group
    )
    if any(re.search(fragment, expression) for fragment in unsupported):
        return False
    try:
        re.compile(expression)
    except re.error:
        return False
    return True


def abp_to_regex(pattern: str, match_case: bool) -> str | None:
    """Translate common ABP wildcards/anchors into a URL regular expression."""
    if not pattern:
        return None
    if len(pattern) >= 2 and pattern.startswith("/") and pattern.endswith("/"):
        expression = pattern[1:-1]
        if not regex_supported_by_concord(expression):
            return None
        return expression if match_case else "(?i)" + expression

    prefix = ""
    host_boundary = ""
    rest = pattern
    if rest.startswith("||"):
        rest = rest[2:]
        host_match = HOST_ANCHOR_RE.match(rest)
        if not host_match:
            return None
        host, rest = host_match.groups()
        if "*" not in host:
            prefix = r"^https?://(?:[^/?#]+\.)*" + re.escape(host)
        else:
            prefix = r"^https?://(?:[^/?#]+\.)*" + re.escape(host).replace(r"\*", ".*")
        # Keep the host boundary as regex syntax, not escaped ABP literal text.
        # Without this, ||example.com would match example.com.attacker.invalid.
        if not rest:
            host_boundary = r"(?:[:/?#]|$)"
    elif rest.startswith("|"):
        prefix = "^"
        rest = rest[1:]

    suffix = ""
    if rest.endswith("|"):
        suffix = "$"
        rest = rest[:-1]

    pieces: list[str] = []
    index = 0
    while index < len(rest):
        char = rest[index]
        if char == "*":
            pieces.append(".*")
        elif char == "^":
            pieces.append(r"(?:[^A-Za-z0-9_.%-]|$)")
        elif char == "\\":
            if index + 1 < len(rest):
                pieces.append("\\" + rest[index + 1])
                index += 1
            else:
                pieces.append(r"\\")
        elif char in ".+?(){}[]|$":
            pieces.append("\\" + char)
        else:
            pieces.append(char)
        index += 1

    expression = prefix + "".join(pieces) + host_boundary + suffix
    if not expression or len(expression) > 12_000 or not regex_supported_by_concord(expression):
        return None
    return expression if match_case else "(?i)" + expression


def normalize_domain(domain: str) -> str | None:
    domain = domain.strip().rstrip(".").lower()
    if not domain or "*" in domain or "/" in domain or ":" in domain:
        return None
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(domain) > 253 or "." not in domain:
        return None
    labels = domain.split(".")
    if any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return None
    return domain


def classify_rule(line: str, stats: Counter[str]) -> tuple[str, str, bool] | None:
    """Return (kind, value, important), or None when not safely translatable."""
    if not line:
        stats["empty"] += 1
        return None
    if line.startswith(("!", "[")):
        stats["comments"] += 1
        return None
    if any(marker in line for marker in COSMETIC_MARKERS):
        stats["cosmetic"] += 1
        return None
    if line.startswith("@@"):
        stats["exceptions"] += 1
        return None

    # Accept hosts-style lines too, although these upstream files are ABP lists.
    parts = line.split()
    if len(parts) > 1 and parts[0] in {"0.0.0.0", "127.0.0.1", "::", "::1"}:
        domains = [normalize_domain(item) for item in parts[1:]]
        valid = [domain for domain in domains if domain]
        if valid:
            stats["hosts_entries"] += len(valid)
            return "domain", "|".join(valid), False

    pattern, options, invalid_options = split_filter(line)
    if invalid_options:
        stats["unsupported_option_suffix"] += 1
        return None

    option_names = {option_key(option) for option in options}
    skipped_actions = option_names & NON_BLOCKING_ACTIONS
    if "badfilter" in option_names:
        stats["badfilter"] += 1
        return None
    if skipped_actions:
        stats["non_blocking_actions"] += 1
        for name in sorted(skipped_actions):
            stats[f"non_blocking_{name}"] += 1
        return None

    important = "important" in option_names
    method_options = [option for option in options if option_key(option) == "method"]
    type_options = [
        option for option in options if option_key(option) in REQUEST_TYPE_OPTIONS
    ]
    context_options = [
        option for option in options
        if option_key(option) not in SAFE_OPTIONS
        and option_key(option) not in REQUEST_TYPE_OPTIONS
        and option_key(option) != "method"
    ]
    if context_options:
        stats["context_modifier_rules_skipped"] += 1
        for option in context_options:
            stats[f"context_modifier_{option_key(option)}_skipped"] += 1
            if option.strip().startswith("~"):
                stats["negated_context_modifier_rules_skipped"] += 1
        return None

    type_predicate, method_predicate = request_scope_predicates(options)
    type_allow, _ = type_predicate
    method_allow, _ = method_predicate

    if type_options:
        unsupported_types = [
            option for option in type_options
            if option_key(option) not in FETCH_DEST_VALUES
        ]
        if unsupported_types or type_allow is None or not type_allow:
            stats["context_modifier_rules_skipped"] += 1
            for option in type_options:
                if option_key(option) not in FETCH_DEST_VALUES:
                    stats[f"context_modifier_{option_key(option)}_skipped"] += 1
            if any(option.strip().startswith("~") for option in type_options) and type_allow is None:
                stats["negated_context_modifier_rules_skipped"] += 1
            return None

    if method_options and (method_allow is None or not method_allow):
        stats["unsupported_method_modifier"] += 1
        return None

    if type_options or method_options:
        expression = abp_to_regex(pattern, "match-case" in option_names)
        if expression is None:
            stats["unsupported"] += 1
            return None

        if method_options and not type_options:
            methods = "|".join(sorted(method_allow))
            return "method", expression + "\t" + methods, important

        destinations = None
        if type_options:
            destinations = frozenset(
                destination
                for resource_type in type_allow
                for destination in FETCH_DEST_VALUES[resource_type]
            )
        head = request_head_pattern(
            method_allow if method_options else None,
            destinations,
        )
        if method_options and type_options:
            stats["method_and_type_conditioned_rules_seen"] += 1
        if type_options:
            stats["resource_type_conditioned_rules_seen"] += 1
        return "request_head", expression + "\t" + head, important

    domain_match = DOMAIN_ONLY_RE.fullmatch(pattern)
    if domain_match:
        domain = normalize_domain(domain_match.group(1))
        if domain:
            return "domain", domain, important

    expression = abp_to_regex(pattern, "match-case" in option_names)
    if expression is None:
        stats["unsupported"] += 1
        return None
    return "url", expression, important

def parse_source(path: Path) -> tuple[dict[str, set[str]], dict[str, int | str]]:
    disabled = collect_badfilters(path)
    exceptions = collect_exceptions(path, disabled)

    # Context-free exceptions can be subtracted as native URL conditions.
    # Context-dependent or unparseable exceptions are not guessed; blockers
    # with a possibly overlapping destination host are omitted to avoid
    # over-blocking where an ABP exception may apply.
    safe_entries: list[tuple[str | None, str]] = []
    important_safe_entries: list[tuple[str | None, str]] = []
    unsafe_exception_entries: list[tuple] = []
    important_unsafe_exception_entries: list[tuple] = []
    all_exception_entries: list[tuple] = []
    important_all_exception_entries: list[tuple] = []
    exception_keys: set[tuple[str, tuple[str, ...]]] = set()
    priority_exception_keys: set[tuple[str, tuple[str, ...]]] = set()
    exception_rules_with_condition = 0
    document_exception_count = 0
    document_exception_ignored_count = 0
    ignored_exception_count = 0
    important_exception_count = 0

    for pattern, options in exceptions:
        host = literal_host_anchor(pattern) if options is not None else None
        if options is None:
            unrestricted = (None, frozenset())
            descriptor = (host, pattern, unrestricted, unrestricted)
            all_exception_entries.append(descriptor)
            important_all_exception_entries.append(descriptor)
            unsafe_exception_entries.append(descriptor)
            important_unsafe_exception_entries.append(descriptor)
            ignored_exception_count += 1
            continue

        option_names = {option_key(option) for option in options}
        is_document = "document" in option_names
        is_important = "important" in option_names
        has_context = any(name not in SAFE_OPTIONS for name in option_names)
        type_predicate, method_predicate = request_scope_predicates(
            options, exception=True
        )
        descriptor = (host, pattern, type_predicate, method_predicate)
        all_exception_entries.append(descriptor)

        if is_important:
            important_all_exception_entries.append(descriptor)
        if is_document:
            document_exception_count += 1
        if is_important:
            important_exception_count += 1

        condition = None if has_context else pattern_to_condition(
            pattern, "match-case" in option_names
        )
        if condition is None:
            ignored_exception_count += 1
            unsafe_exception_entries.append(descriptor)
            if is_important:
                important_unsafe_exception_entries.append(descriptor)
            if is_document:
                document_exception_ignored_count += 1
            continue

        key = canonical_badfilter_key(pattern, options)
        exception_keys.add(key)
        if is_important:
            priority_exception_keys.add(key)

        safe_entries.append((host, condition))
        exception_rules_with_condition += 1
        if is_important:
            important_safe_entries.append((host, condition))

    safe_index = build_condition_host_index(safe_entries)
    important_safe_index = build_condition_host_index(important_safe_entries)
    unsafe_exception_index = build_exception_host_index(unsafe_exception_entries)
    important_unsafe_exception_index = build_exception_host_index(
        important_unsafe_exception_entries
    )
    all_exception_index = build_exception_host_index(all_exception_entries)
    important_all_exception_index = build_exception_host_index(
        important_all_exception_entries
    )

    stats: Counter[str] = Counter()
    stats["exception_rules_unique"] = len(exceptions)
    stats["exception_rules_with_literal_host"] = sum(
        literal_host_anchor(pattern) is not None
        for pattern, options in exceptions
        if options is not None
    )
    stats["exception_rules_unbounded_or_unparsed"] = sum(
        options is None or literal_host_anchor(pattern) is None
        for pattern, options in exceptions
    )
    stats["exception_rules_compiled_as_conditions"] = exception_rules_with_condition
    stats["document_exception_rules"] = document_exception_count
    stats["important_exception_rules"] = important_exception_count
    stats["exact_exception_keys"] = len(exception_keys)
    stats["priority_exception_keys"] = len(priority_exception_keys)
    stats["document_exception_rules_ignored"] = document_exception_ignored_count
    stats["exceptions_ignored_untranslatable"] = ignored_exception_count
    for counter_name in (
        "disabled_by_exact_exception",
        "disabled_by_important_exception",
        "skipped_due_to_exception_overlap",
        "skipped_due_to_unbounded_block_with_exceptions",
        "rules_rewritten_with_exceptions",
        "exception_conditions_applied",
        "skipped_due_to_untranslatable_exception_overlap",
        "method_conditioned_rules_translated",
        "method_conditioned_rules_skipped_due_to_exception_overlap",
        "resource_type_conditioned_rules_seen",
        "resource_type_conditioned_rules_translated",
        "method_and_type_conditioned_rules_seen",
        "method_and_type_conditioned_rules_translated",
        "request_head_rules_skipped_due_to_exception_overlap",
    ):
        stats.setdefault(counter_name, 0)

    rules = {
        "important_domain": set(),
        "important_url": set(),
        "domain": set(),
        "url": set(),
        "method": set(),
        "request_head": set(),
    }
    metadata: dict[str, int | str] = {"generated": "", "declared_rules": 0}

    def add_block(
        kind: str,
        value: str,
        important: bool,
        source_pattern: str,
        options: list[str],
        invalid_options: bool,
    ) -> None:
        filter_key = (
            canonical_badfilter_key(source_pattern, options)
            if not invalid_options else None
        )
        active_exception_keys = (
            priority_exception_keys if important else exception_keys
        )
        if filter_key is not None and filter_key in active_exception_keys:
            if important:
                stats["disabled_by_important_exception"] += 1
            else:
                stats["disabled_by_exact_exception"] += 1
            return

        blocking_scope = request_scope_predicates(options)
        if kind in {"method", "request_head"}:
            # URL Rewrite rules cannot subtract an allow predicate from a different
            # URL pattern. Keep them only when every active exception is provably
            # disjoint by host, HTTP method or Fetch Metadata destination.
            active_all_index = (
                important_all_exception_index if important else all_exception_index
            )
            if exception_may_overlap(source_pattern, blocking_scope, active_all_index):
                if kind == "method":
                    stats["method_conditioned_rules_skipped_due_to_exception_overlap"] += 1
                else:
                    stats["request_head_rules_skipped_due_to_exception_overlap"] += 1
                return
            rules[kind].add(value)
            if kind == "method":
                stats["method_conditioned_rules_translated"] += 1
            elif kind == "request_head":
                stats["resource_type_conditioned_rules_translated"] += 1
                if any(option_key(option) == "method" for option in options):
                    stats["method_and_type_conditioned_rules_translated"] += 1
            return

        # Plain URL/domain blockers must be omitted when an untranslatable
        # exception could apply; supported exceptions are subtracted below.
        active_unsafe_index = (
            important_unsafe_exception_index if important else unsafe_exception_index
        )
        unrestricted_scope = ((None, frozenset()), (None, frozenset()))
        if exception_may_overlap(source_pattern, unrestricted_scope, active_unsafe_index):
            stats["skipped_due_to_untranslatable_exception_overlap"] += 1
            return

        host = literal_host_anchor(source_pattern)
        active_safe_index = important_safe_index if important else safe_index
        exception_root, global_conditions = active_safe_index
        if host is None:
            # An unanchored URL pattern can overlap every exception host. Expanding
            # a large exception set into every such rule causes multiplicative
            # output growth (multi-gigabyte modules). Keep exact translation for
            # small sets; otherwise omit this blocker rather than widening it.
            possible_exclusion_count = len(exception_root["subtree"]) + len(global_conditions)
            if possible_exclusion_count > MAX_EXCEPTION_CONDITIONS_PER_BLOCK:
                stats["skipped_due_to_unbounded_block_with_exceptions"] += 1
                return
            exclusions = all_conditions(active_safe_index)
        else:
            exclusions = conditions_for_host(host, active_safe_index)
            if len(exclusions) > MAX_EXCEPTION_CONDITIONS_PER_BLOCK:
                # A broad host anchor can overlap a very large exception subtree.
                # Skipping this one blocker bounds both output size and semantics.
                stats["skipped_due_to_exception_overlap"] += 1
                return
        if kind == "domain":
            blocking_condition = f"DOMAIN-SUFFIX,{value}"
        else:
            expression = value.replace('"', r"\x22")
            blocking_condition = 'URL-REGEX,"' + expression + '"'

        output_condition = subtract_exception_conditions(
            blocking_condition, exclusions
        )
        bucket = ("important_" if important else "") + kind
        rules[bucket].add(output_condition)
        if exclusions:
            stats["rules_rewritten_with_exceptions"] += 1
            stats["exception_conditions_applied"] += len(exclusions)

    with path.open("r", encoding="utf-8-sig", errors="replace") as stream:
        for raw in stream:
            line = raw.strip()
            if line.startswith("! Generated:"):
                metadata["generated"] = line.partition(":")[2].strip()
            elif line.startswith("! Total rules:"):
                try:
                    metadata["declared_rules"] = int(line.partition(":")[2].strip())
                except ValueError:
                    pass
            if not line or line.startswith(("!", "[")):
                continue

            stats["input_rules"] += 1
            pattern, options, invalid_options = split_filter(line)
            if not invalid_options:
                filter_key = canonical_badfilter_key(pattern, options)
                if filter_key in disabled:
                    stats["disabled_by_badfilter"] += 1
                    continue

            result = classify_rule(line, stats)
            if result is None:
                continue
            kind, value, important = result

            if kind == "domain" and "|" in value:
                for domain in value.split("|"):
                    add_block(
                        "domain", domain, important,
                        f"||{domain}^", options, invalid_options
                    )
                continue
            add_block(kind, value, important, pattern, options, invalid_options)

    for kind in ("domain", "url"):
        rules[kind].difference_update(rules["important_" + kind])

    supported = sum(len(values) for values in rules.values())
    stats["supported_unique"] = supported
    stats["domain_unique"] = len(rules["domain"]) + len(rules["important_domain"])
    stats["url_regex_unique"] = len(rules["url"]) + len(rules["important_url"])
    stats["method_unique"] = len(rules["method"])
    stats["request_head_unique"] = len(rules["request_head"])
    stats["strict_rule_count"] = supported
    return rules, {**metadata, **{key: int(value) for key, value in stats.items()}}


def validate_compilation_yield(variant: str, report: dict[str, int | str]) -> None:
    """Refuse to publish a syntactically valid but behaviorally empty module."""
    supported = int(report.get("supported_unique", 0))
    if supported == 0:
        document_exceptions = int(report.get("document_exception_rules", 0))
        raise RuntimeError(
            f"{variant} compilation produced zero effective blocking rules. "
            f"The source contains {document_exceptions:,} document-level exceptions; "
            "the current module format cannot evaluate browser page initiators exactly. "
            "Refusing to overwrite the last known module with an empty one."
        )


def quote_module_field(value: str) -> str:
    """Quote one Surge module field without changing regex backslashes."""
    return '"' + value.replace('"', r'\"') + '"'


def write_module(
    output: Path,
    source_url: str,
    title: str,
    source_metadata: dict[str, int | str],
    source_sha256: str,
    rules: dict[str, set[str]],
    report: dict[str, int | str],
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(f"#!name={title}\n")
        stream.write("#!desc=ABP filters for all-host HTTPS MITM on FlClash.\n")
        stream.write("#!author=REIJI007\n")
        stream.write("#!homepage=https://github.com/REIJI007/AdBlock_Rule_For_Clash\n")
        stream.write("#!category=AdBlock\n")
        stream.write(f"# Source: {source_url}\n")
        stream.write("# Upstream project: https://github.com/REIJI007/Adblock-Rule-Collection\n")
        stream.write("# License references: GPL-3.0 and CC BY-NC-SA 4.0; retain upstream attribution.\n")
        stream.write(f"# Source generated: {source_metadata.get('generated', 'unknown')}\n")
        stream.write(f"# Source declared rule count: {source_metadata.get('declared_rules', 0)}\n")
        stream.write(f"# Source SHA256: {source_sha256}\n")
        stream.write(f"# Translated unique domain rules: {report.get('domain_unique', 0)}\n")
        stream.write(f"# Translated unique URL-REGEX rules: {report.get('url_regex_unique', 0)}\n")
        stream.write(f"# Translated unique method-conditioned URL Rewrite rules: {report.get('method_unique', 0)}\n")
        stream.write(f"# Translated unique request-head rules: {report.get('request_head_unique', 0)}\n")
        stream.write(f"# Resource-type-conditioned filters translated: {report.get('resource_type_conditioned_rules_translated', 0)}\n")
        stream.write(f"# Method plus resource-type filters translated: {report.get('method_and_type_conditioned_rules_translated', 0)}\n")
        stream.write(
            "# Conversion mode: exact supported subset. A filter with an overlapping "
            "untranslatable exception is omitted rather than over-blocked.\n"
        )
        stream.write(
            "# Page/initiator conditions, unsupported resource types, response-header predicates "
            "and cosmetic filters are omitted rather than approximated.\n"
        )
        stream.write(
            "# Supported resource types are matched against Sec-Fetch-Dest in decrypted "
            "HTTP request headers; missing metadata never becomes a generic block.\n"
        )
        stream.write(
            f"# Strict translated unique rules: {report.get('strict_rule_count', report.get('supported_unique', 0))}\n"
        )
        stream.write(
            "# MITM scope: ALL HTTPS HOSTS, inserted before existing host exclusions. Install and trust the FlClash CA; "
            "review the security and compatibility implications before enabling.\n\n"
        )
        stream.write("[Rule]\n")
        for bucket in ("important_domain", "important_url", "domain", "url"):
            for value in sorted(rules[bucket], key=str.casefold):
                if not value.startswith((
                    "DOMAIN-SUFFIX,", "URL-REGEX,", "AND,", "OR,", "NOT,"
                )):
                    raise RuntimeError(f"Unexpected compiled rule expression: {value[:120]!r}")
                # Conditions are fully serialized by the compiler. URL-REGEX
                # payloads are quoted, and logical rules retain their structure.
                stream.write(f"{value},REJECT\n")
        if rules.get("method") or rules.get("request_head"):
            stream.write("\n[URL Rewrite]\n")
            for value in sorted(rules.get("method", set()), key=str.casefold):
                expression, method = value.rsplit("\t", 1)
                methods = method.split("|")
                if not methods or any(
                    not re.fullmatch(r"[!#$%&'*+.^_\x60~0-9A-Za-z-]+", token)
                    for token in methods
                ):
                    raise RuntimeError(f"Unexpected HTTP method token: {method!r}")
                head_pattern = request_head_pattern(frozenset(methods), None)
                stream.write(
                    f'{quote_module_field(expression)} '
                    f'{quote_module_field(head_pattern)} url-and-header reject\n'
                )
            for value in sorted(rules.get("request_head", set()), key=str.casefold):
                expression, head_pattern = value.split("\t", 1)
                stream.write(
                    f'{quote_module_field(expression)} '
                    f'{quote_module_field(head_pattern)} url-and-header reject\n'
                )
        stream.write("\n[MITM]\n")
        stream.write("hostname = %INSERT% *\n")

    size = output.stat().st_size
    if size >= 95 * 1024 * 1024:
        raise RuntimeError(f"{output} is {size} bytes; exceeds the safe GitHub file-size threshold.")
    report["output_bytes"] = size
    report["mitm_hostname_scope"] = "all hosts (insert-first)"
    report["output_path"] = str(output)


def download(url: str, destination: Path) -> str:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "AdBlock-Rule-For-Clash-FlClash-Builder/1.1",
            "Accept": "text/plain,*/*",
            "Cache-Control": "no-cache",
        },
    )
    last_error: Exception | None = None
    for attempt in range(1, 5):
        digest = hashlib.sha256()
        total = 0
        try:
            with urllib.request.urlopen(request, timeout=240) as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status} while downloading {url}")
                with destination.open("wb") as out:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > 90 * 1024 * 1024:
                            raise RuntimeError(f"Source unexpectedly exceeds 90 MiB: {url}")
                        digest.update(chunk)
                        out.write(chunk)
            if total < 100:
                raise RuntimeError(f"Downloaded source is unexpectedly small ({total} bytes): {url}")
            return digest.hexdigest()
        except Exception as exc:
            last_error = exc
            destination.unlink(missing_ok=True)
            if attempt < 4:
                time.sleep(attempt * 3)
    raise RuntimeError(f"Failed to download {url}: {last_error}")


def self_test() -> None:
    tests = [
        ("||ads.example.com^", ("domain", "ads.example.com")),
        ("||cdn.example.com/banner/*", ("url", r"(?i)^https?://(?:[^/?#]+\.)*cdn\.example\.com/banner/.*")),
        ("|https://example.com/track|", ("url", r"(?i)^https://example\.com/track$")),
        (r"/ads[0-9]+\.js/", ("url", r"(?i)ads[0-9]+\.js")),
    ]
    for source, expected in tests:
        result = classify_rule(source, Counter())
        if result is None or result[:2] != expected:
            raise AssertionError(f"Unexpected conversion for {source!r}: {result!r}")

    stats: Counter[str] = Counter()
    if classify_rule("@@||allow.example.com^", stats) is not None or stats["exceptions"] != 1:
        raise AssertionError("Exception filter was not safely classified.")
    stats = Counter()
    if classify_rule("example.com##.ad", stats) is not None or stats["cosmetic"] != 1:
        raise AssertionError("Cosmetic filter was not classified.")
    stats = Counter()
    if classify_rule("||ads.example.com^$future-option", stats) is not None or stats["unsupported_option_suffix"] != 1:
        raise AssertionError("Unknown ABP options must not be emitted as URL text.")
    if abp_to_regex("/foo(?=bar)/", False) is not None:
        raise AssertionError("Unsupported look-around regex was not rejected.")
    print("Self-test passed: anchors, regex, unknown options, exceptions and cosmetics.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--variant", choices=tuple(SOURCES), help="Build only the selected source variant.")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0

    reports: dict[str, dict[str, int | str]] = {}
    with TemporaryDirectory(prefix="flclash-mitm-") as temporary:
        temporary_path = Path(temporary)
        selected_sources = {args.variant: SOURCES[args.variant]} if args.variant else SOURCES
        for variant, (url, filename, title) in selected_sources.items():
            source_path = temporary_path / f"{variant}.txt"
            source_sha = download(url, source_path)
            rules, report = parse_source(source_path)
            input_count = int(report.get("input_rules", 0))
            declared_count = int(report.get("declared_rules", 0))
            supported_count = int(report.get("supported_unique", 0))
            # Strict mode may legitimately retain fewer than 100 rules when
            # unrepresentable ABP exceptions overlap the remaining candidates.
            # Validate source completeness independently from conversion yield.
            if input_count < 1000:
                raise RuntimeError(
                    f"{variant} source failed sanity checks: only {input_count:,} "
                    "input rules were read."
                )
            if declared_count and input_count < int(declared_count * 0.99):
                raise RuntimeError(
                    f"{variant} source appears incomplete: read {input_count:,} rules, "
                    f"upstream declares {declared_count:,}; refusing to publish a partial module."
                )
            validate_compilation_yield(variant, report)
            report["source_bytes"] = source_path.stat().st_size
            report["source_sha256"] = source_sha
            report["source_url"] = url
            write_module(
                args.output_dir / filename,
                url,
                title,
                {"generated": report.get("generated", "unknown"), "declared_rules": declared_count},
                source_sha,
                rules,
                report,
            )
            reports[variant] = report

    print(json.dumps({
        "compiled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "outputs": reports,
        "note": (
            "Exact supported subset. Blocking rules with unsupported request-context modifiers are skipped. "
            "Context-free exceptions are encoded as AND/NOT conditions. Context-dependent or unparseable "
            "exceptions (including $document) are reported and ignored rather than approximated. "
            "Because the target rule engine lacks browser page/document context, ignored exceptions can "
            "make the generated subset differ from upstream for those pages; full parity is not claimed. "
            "A zero-rule result is a build error and cannot overwrite the last known module."
        ),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
