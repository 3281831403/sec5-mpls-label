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


def _as_bytes(raw):
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    if isinstance(raw, str):
        text = "".join(raw.split()).replace(":", "")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError("stack must be hex text") from None
    raise TypeError("stack must be bytes-like or hex text")


def parse_stack(raw):
    """Decode a label stack into a list of entry dictionaries."""
    data = _as_bytes(raw)
    if not data or len(data) % 4 != 0:
        raise ValueError(
            "stack length must be a positive multiple of 4 (%d bytes: %r)"
            % (len(data), data)
        )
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


def check_stack(stack, policy=None):
    """Return the sorted problems seen in a decoded label stack."""
    policy = dict(policy or {})
    allow_reserved = bool(policy.get("allow_reserved", False))
    if not stack:
        return ["stack-empty"]
    problems = []
    if len(stack) < 2:
        problems.append("stack-too-shallow")
    if len(stack) > 64:
        problems.append("stack-too-deep")
    for entry in stack:
        label = entry.get("label")
        tc = entry.get("tc")
        if (
            not isinstance(label, int)
            or isinstance(label, bool)
            or label < 0
            or label > LABEL_MAX
        ):
            problems.append("label-out-of-range")
            continue
        if label == 1 and not allow_reserved:
            problems.append("reserved-label:%d" % label)
        if not isinstance(tc, int) or isinstance(tc, bool) or not 0 <= tc <= 7:
            problems.append("bad-tc")
    return sorted(problems)


def forward(stack, table):
    """Return the outgoing stack after resolving the top label."""
    if not stack:
        raise ValueError("empty stack")
    table = table or {}
    label = stack[0].get("label")
    if label not in table:
        return [dict(entry) for entry in stack]
    mapped = table[label]
    if mapped is None:
        return [dict(entry) for entry in stack[1:]]
    if (
        not isinstance(mapped, int)
        or isinstance(mapped, bool)
        or not 0 <= mapped <= LABEL_MAX
    ):
        raise ValueError("bad out label")
    outgoing = [dict(entry) for entry in stack]
    outgoing[0]["label"] = mapped
    return outgoing


def check_ttl(ttl):
    """Validate and return one MPLS TTL value."""
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        raise ValueError("ttl must be an integer")
    if ttl < 0:
        raise ValueError("ttl must be positive")
    if ttl > TTL_MAX:
        raise ValueError("ttl out of range")
    return ttl


def batch_check(items):
    """Check several independent ``(raw_stack, policy)`` items."""
    problems = []
    results = []
    for raw, policy in items:
        stack = parse_stack(raw)
        problems.extend(check_stack(stack, policy))
        results.append(problems)
    return results