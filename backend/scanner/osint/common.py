"""Shared helpers for OSINT modules."""


class CheckUnavailable(Exception):
    """A source did not give a usable answer (blocked, rate-limited, down).

    Raised instead of returning an empty result, so that "could not check" is
    never shown to the user as "nothing found".
    """


def require_status(response, *allowed: int) -> None:
    """Raise CheckUnavailable unless the response has one of the allowed codes."""
    if response.status not in allowed:
        raise CheckUnavailable(f"HTTP {response.status}")
