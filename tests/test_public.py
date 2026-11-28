"""Public smoke tests for MPLS label stack validation."""

from __future__ import annotations

import pytest

from mplslabel import batch_check, check_stack, check_ttl


def _entry(label: int, tc: int = 0, s: int = 0, ttl: int = 64) -> dict:
    return {"label": label, "tc": tc, "s": bool(s), "ttl": ttl}


def _raw(*entries: dict) -> bytes:
    return b"".join(
        (
            (entry["label"] << 12)
            | (entry["tc"] << 9)
            | (int(entry["s"]) << 8)
            | entry["ttl"]
        ).to_bytes(4, "big")
        for entry in entries
    )


def test_single_label_stack_is_accepted() -> None:
    assert check_stack([_entry(100, s=1)]) == []


def test_reserved_label_is_rejected() -> None:
    assert check_stack([_entry(3, s=1)]) == ["reserved-label:3"]


def test_stack_depth_is_capped() -> None:
    stack = [_entry(100 + index, s=index == 8) for index in range(9)]
    assert check_stack(stack) == ["stack-too-deep"]


def test_zero_ttl_is_rejected() -> None:
    with pytest.raises(ValueError):
        check_ttl(0)
    assert check_ttl(64) == 64


def test_batch_items_are_independent() -> None:
    items = [(_raw(_entry(100, s=1)), {}), (_raw(_entry(5, s=1)), {})]
    assert batch_check(items) == [[], ["reserved-label:5"]]