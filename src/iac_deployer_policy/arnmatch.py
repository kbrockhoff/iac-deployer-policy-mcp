"""IAM wildcard matching for ARN patterns ('*' any string, '?' any one character).

IAM applies wildcards within each ARN segment, so '*' never spans the colons between
partition, service, region, account and resource.
"""

from functools import cache


def segments(arn: str) -> list[str] | None:
    """ARN segments (partition, service, region, account, resource); None if not an ARN.

    IAM matches wildcards within each segment, so '*' never spans the colons between
    them; the resource segment is the remainder and may itself contain colons."""
    parts = arn.split(":", 5)
    return parts[1:] if len(parts) == 6 and parts[0] == "arn" else None


def covers(pattern: str, required: str) -> bool:
    """Does policy resource `pattern` match every ARN that `required` can match?

    Exact containment for IAM wildcards ('*' any string, '?' any one character) per ARN
    segment: the required pattern's wildcards are treated as arbitrary input, so
    'role/app-?' does not cover 'role/app-*' (which also matches 'role/app-long-name')."""
    if pattern == "*":
        return True
    ps, qs = segments(pattern), segments(required)
    if ps is None or qs is None:
        return contains(pattern, required)
    return all(contains(p, q) for p, q in zip(ps, qs, strict=True))


def overlaps(a: str, b: str) -> bool:
    """Could some ARN match both patterns? (exact wildcard intersection per segment)"""
    if a == "*" or b == "*":
        return True
    sa, sb = segments(a), segments(b)
    if sa is None or sb is None:
        return intersects(a, b)
    return all(intersects(x, y) for x, y in zip(sa, sb, strict=True))


@cache
def contains(p: str, q: str) -> bool:
    """L(q) is a subset of L(p) for glob patterns over '*' and '?'."""
    if not q:
        return all(c == "*" for c in p)
    if not p:
        return False
    if p[0] == "*":
        # p's '*' matches nothing more, or absorbs q's first symbol (whatever it matches).
        return contains(p[1:], q) or contains(p, q[1:])
    if q[0] == "*":
        return False  # q can produce strings of any length here; only a '*' covers that
    if p[0] == "?":
        return contains(p[1:], q[1:])  # one character, literal or '?'
    if q[0] == "?":
        return False  # q produces any character; a literal does not cover it
    return p[0] == q[0] and contains(p[1:], q[1:])


@cache
def intersects(a: str, b: str) -> bool:
    """Some string matches both glob patterns over '*' and '?'."""
    if not a:
        return all(c == "*" for c in b)
    if not b:
        return all(c == "*" for c in a)
    if a[0] == "*":
        return intersects(a[1:], b) or intersects(a, b[1:])
    if b[0] == "*":
        return intersects(a, b[1:]) or intersects(a[1:], b)
    if a[0] == "?" or b[0] == "?" or a[0] == b[0]:
        return intersects(a[1:], b[1:])
    return False
