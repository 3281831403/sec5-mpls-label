"""Public interface for the sec5-mpls-label exercise."""

from .stack import (
    batch_check,
    check_stack,
    check_ttl,
    forward,
    parse_stack,
)

__all__ = [
    "parse_stack",
    "check_stack",
    "forward",
    "check_ttl",
    "batch_check",
]