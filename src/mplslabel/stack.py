"""MPLS label stack parsing, validation and forwarding.

The forwarding plane decodes every four-byte stack entry, rejects reserved and
duplicate labels, enforces the configured depth limits, honours the
bottom-of-stack bit and keeps batch items independent.
"""

from __future__ import annotations

LABEL_MAX = (1 << 20) - 1
RESERVED_MAX = 15
TTL_MAX = 255
DEFAULT_MAX_DEPTH = 8
DEFAULT_MIN_DEPTH = 1

_BYTES_TYPES = (bytes, bytearray, memoryview)


def _as_bytes(raw):
    """Normalise a bytes-like object or hexadecimal text into ``bytes``."""
    if isinstance(raw, _BYTES_TYPES):
        return bytes(raw)
    if isinstance(raw, str):
        text = "".join(raw.split()).replace(":", "")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError("stack must be hex text") from None
    raise TypeError("stack must be bytes-like or hex text")


def parse_stack(raw):
    """Decode a label stack into a list of entry dictionaries.

    Each four-byte entry is read big-endian as a twenty-bit label, a
    three-bit traffic class, a one-bit bottom-of-stack flag and an eight-bit
    TTL.  Empty payloads and payloads that are not a positive multiple of
    four bytes are rejected without echoing the payload.
    """
    data = _as_bytes(raw)
    if not data or len(data) % 4 != 0:
        raise ValueError("stack length must be a positive multiple of 4")
    stack = []
    for offset in range(0, len(data), 4):
        word = int.from_bytes(data[offset:offset + 4], "big")
        stack.append(
            {
                "label": word >> 12,
                "tc": (word >> 9) & 0x7,
                "s": bool((word >> 8) & 0x1),
                "ttl": word & 0xFF,
            }
        )
    return stack


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check_stack(stack, policy=None):
    """Return the sorted problems seen in a decoded label stack."""
    policy = dict(policy or {})
    if not stack:
        return ["stack-empty"]

    allow_reserved = bool(policy.get("allow_reserved", False))
    require_bottom = bool(policy.get("require_bottom", True))
    max_depth = policy.get("max_depth")
    if max_depth is None:
        max_depth = DEFAULT_MAX_DEPTH
    min_depth = policy.get("min_depth")
    if min_depth is None:
        min_depth = DEFAULT_MIN_DEPTH

    problems = []
    depth = len(stack)
    if depth < min_depth:
        problems.append("stack-too-shallow")
    if depth > max_depth:
        problems.append("stack-too-deep")

    counts = {}
    for index, entry in enumerate(stack):
        label = entry.get("label")
        tc = entry.get("tc")
        if _is_int(label):
            counts[label] = counts.get(label, 0) + 1
            if 0 <= label <= RESERVED_MAX and not allow_reserved:
                problems.append("reserved-label:%d" % label)
        if not _is_int(tc) or not 0 <= tc <= 7:
            problems.append("bad-tc")

        bottom = bool(entry.get("s"))
        if index < depth - 1:
            if bottom:
                problems.append("unexpected-bottom-of-stack")
        elif require_bottom and not bottom:
            problems.append("missing-bottom-of-stack")

    for label, count in counts.items():
        if count > 1:
            problems.append("duplicate-label:%d" % label)

    return sorted(problems)


def forward(stack, table):
    """Return the outgoing stack after resolving the top label.

    A table value of ``None`` pops the top entry; an unknown label, an
    out-of-range output label or a reserved output label is rejected.
    The input stack is never modified.
    """
    if not stack:
        raise ValueError("empty stack")
    table = table or {}
    top = stack[0]
    label = top.get("label")
    if label not in table:
        raise ValueError("unknown label")

    mapped = table[label]
    if mapped is None:
        return [dict(entry) for entry in stack[1:]]
    if not _is_int(mapped) or not 0 <= mapped <= LABEL_MAX:
        raise ValueError("bad out label")
    if mapped <= RESERVED_MAX:
        raise ValueError("reserved out label")

    outgoing = [dict(entry) for entry in stack]
    outgoing[0]["label"] = mapped
    return outgoing


def check_ttl(ttl):
    """Validate and return one MPLS TTL value."""
    if not _is_int(ttl):
        raise ValueError("ttl must be an integer")
    if ttl < 1:
        raise ValueError("ttl must be positive")
    if ttl > TTL_MAX:
        raise ValueError("ttl out of range")
    return ttl


def batch_check(items):
    """Check several independent ``(raw_stack, policy)`` items."""
    results = []
    for item in items:
        if isinstance(item, (tuple, list)) and len(item) == 2:
            raw, policy = item
        else:
            raw, policy = item, None
        stack = parse_stack(raw)
        results.append(check_stack(stack, policy))
    return results
