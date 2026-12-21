"""Canonical interface-name helpers for multi-vendor drift comparison.

Different vendors (and different config revisions) spell the same physical
port in different ways: ``GigabitEthernet1/0/1``, ``GigabitEthernet 1/0/1``,
``GE1/0/1`` and ``Gi1/0/1`` all refer to the same port.  The helpers here
normalise those spellings to one lowercase form while keeping Juniper's
hyphenated naming (``ge-0/0/0``) distinct from ``GE0/0/0``.
"""
from __future__ import annotations

# Longest / most specific prefixes first: "xgigabitethernet" must win over
# "gigabitethernet", "eth-trunk" over "eth", "vlan-interface" over "vlan".
_ALIASES: tuple[tuple[str, str], ...] = (
    ("xgigabitethernet", "xge"),
    ("tengigabitethernet", "xge"),
    ("10gigabitethernet", "xge"),
    ("bridge-aggregation", "agg"),
    ("gigabitethernet", "ge"),
    ("fastethernet", "fe"),
    ("vlan-interface", "vlanif"),
    ("port-channel", "agg"),
    ("eth-trunk", "agg"),
    ("10ge", "xge"),
    ("ethernet", "eth"),
    ("loopback", "loopback"),
    ("vlanif", "vlanif"),
    ("xge", "xge"),
    ("vlan", "vlanif"),
    ("eth", "eth"),
    ("ge", "ge"),
    ("gi", "ge"),
    ("te", "xge"),
    ("fe", "fe"),
    ("fa", "fe"),
    ("po", "agg"),
)

# An alias only applies at an interface-name boundary (i.e. followed by a
# number or separator).  "-" is deliberately excluded so that Juniper names
# such as "ge-0/0/0" are left untouched and never collide with "ge0/0/0".
_BOUNDARY = frozenset("0123456789/_:")


def canonical_ifname(name: str | None) -> str:
    """Return a canonical lowercase interface name.

    Whitespace is removed and common vendor abbreviations are folded to one
    form (``ge`` / ``xge`` / ``fe`` / ``eth`` / ``agg`` / ``vlanif`` /
    ``loopback``).  Sub-interface suffixes and numbers are preserved.
    Unknown names are only lowercased and stripped of whitespace.
    ``None`` and blank input yield ``""``.
    """
    if name is None:
        return ""
    if not isinstance(name, str):
        name = str(name)
    compact = "".join(name.split()).lower()
    if not compact:
        return ""
    for alias, repl in _ALIASES:
        if compact.startswith(alias):
            rest = compact[len(alias):]
            if not rest or rest[0] in _BOUNDARY:
                return repl + rest
    return compact


def canonical_interface_map(interfaces: dict | None) -> dict[str, str]:
    """Map canonical interface names to the actual names in ``interfaces``.

    ``interfaces`` is the ``interfaces`` mapping produced by the device
    parsers (actual name -> details dict).  Iteration order decides ties:
    the first actual name for a canonical key wins.  Non-dict inputs and
    entries whose value is not a dict are skipped.
    """
    if not isinstance(interfaces, dict):
        return {}
    out: dict[str, str] = {}
    for actual, details in interfaces.items():
        if not isinstance(details, dict) or not isinstance(actual, str):
            continue
        canon = canonical_ifname(actual)
        if canon and canon not in out:
            out[canon] = actual
    return out

