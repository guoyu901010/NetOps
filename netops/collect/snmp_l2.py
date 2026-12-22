"""Best-effort BRIDGE-MIB / Q-BRIDGE-MIB enrichment for SNMP evidence.

The SNMP collector normally only walks IF-MIB.  This module adds optional
layer-2 semantics from the standard bridge MIBs, mapped onto the existing
``netops.device-evidence.v1`` structure (aligned with the CLI config parsers):

* ``interfaces[name]['pvid']``       <- ``dot1qPvid`` (Q-BRIDGE-MIB)
* ``interfaces[name]['allow_pass']`` <- ``dot1qVlanStaticEgressPorts`` bitmaps
* ``interfaces[name]['stp']``        <- ``dot1dStpPortEnable`` / ``dot1dStpPortState``
* top-level ``vlans`` / ``vlan_details`` / ``stp.disabled_ports``

OIDs (all under 1.3.6.1.2.1.17):

* ``dot1dBasePortIfIndex`` (1.3.6.1.2.1.17.1.4.1.2): bridge port -> ifIndex.
  Every bridge-port-indexed table below is mapped through this column; if it
  is unavailable nothing is guessed from port numbers.
* ``dot1dStpPortEnable`` (1.3.6.1.2.1.17.2.15.1.2): enabled(1) / disabled(2).
* ``dot1dStpPortState`` (1.3.6.1.2.1.17.2.15.1.3): disabled(1), blocking(2),
  listening(3), learning(4), forwarding(5), broken(6).  Note ``disabled`` is
  state 1 here; the ``2`` in the BRIDGE-MIB is ``dot1dStpPortEnable``'s
  ``disabled(2)``.  A port is mapped to ``stp='disabled'`` when either column
  says disabled, and to ``stp='enabled'`` when enable=1 or the state is one of
  blocking/listening/learning/forwarding; otherwise it stays ``None`` (unknown).
  There is no port-level ``stp`` value for "not participating" beyond these;
  top-level ``stp.mode`` is left ``None`` (BRIDGE-MIB does not expose
  STP/RSTP/MSTP mode).
* ``dot1qPvid`` (1.3.6.1.2.1.17.7.1.4.5.1.1): default VLAN per bridge port.
* ``dot1qVlanStaticEgressPorts`` (1.3.6.1.2.1.17.7.1.4.3.1.2): per VLAN a
  bitmap of bridge ports (MSB of first octet = port 1) allowed to egress ->
  compact ``allow_pass`` tokens (e.g. ``['10-12', '20']``).
* ``dot1qVlanStaticName`` (1.3.6.1.2.1.17.7.1.4.3.1.1): VLAN name ->
  ``vlan_details[str(vlan)]['description']``.

Every table is optional: a failed walk (exception / timeout / SNMP error) is
recorded as a warning dict (``section='snmp.l2'``) and the remaining tables
still run; IF-MIB interfaces are never discarded.  ``link_type`` is left
untouched (``None``): the static bridge tables cannot reliably tell access
from trunk (a trunk's native VLAN is untagged as well), so no access/trunk
rule is inferred from SNMP L2 data.
"""
from __future__ import annotations

from typing import Any, Callable

from ..device.common import compact_vlan_set

OID_DOT1D_BASE_PORT_IFINDEX = '1.3.6.1.2.1.17.1.4.1.2'
OID_DOT1D_STP_PORT_ENABLE = '1.3.6.1.2.1.17.2.15.1.2'
OID_DOT1D_STP_PORT_STATE = '1.3.6.1.2.1.17.2.15.1.3'
OID_DOT1Q_PVID = '1.3.6.1.2.1.17.7.1.4.5.1.1'
OID_DOT1Q_VLAN_STATIC_NAME = '1.3.6.1.2.1.17.7.1.4.3.1.1'
OID_DOT1Q_VLAN_STATIC_EGRESS = '1.3.6.1.2.1.17.7.1.4.3.1.2'

STP_ENABLE_ENABLED = 1
STP_ENABLE_DISABLED = 2
STP_STATE_DISABLED = 1
STP_STATE_BLOCKING = 2
STP_STATE_LISTENING = 3
STP_STATE_LEARNING = 4
STP_STATE_FORWARDING = 5
STP_STATE_BROKEN = 6

MIN_VLAN_ID = 1
MAX_VLAN_ID = 4094


def row_index(oid: str, base_oid: str) -> int | None:
    '''Parse the single numeric table index from ``base_oid.<index>`'''
    prefix = base_oid + '.'
    if not isinstance(oid, str) or not oid.startswith(prefix):
        return None
    suffix = oid[len(prefix):]
    if not suffix or not suffix.isascii() or not suffix.isdigit():
        return None
    return int(suffix)


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text and text.isascii() and text.isdigit():
            return int(text)
    return None


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value).decode('utf-8', 'replace')
    elif isinstance(value, str):
        text = value
    else:
        return None
    text = text.replace('\x00', '').strip()
    return text or None


def parse_bitmap(value: Any) -> bytes | None:
    '''Return the raw OCTET STRING bytes of a decoded bitmap value.

    The SNMP walk decodes valid UTF-8 OCTET STRINGs to ``str`` and leaves
    other bytes as ``bytes``; ``str.encode('utf-8')`` recovers the exact wire
    bytes in both cases.  Anything else (int / None / OID) is not a bitmap.
    '''
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode('utf-8')
    return None


def bitmap_has_port(bitmap: bytes, port: int) -> bool:
    '''Whether 1-based bridge ``port`` is set in an RFC 2674 port bitmap.

    The first octet holds ports 1..8 with the MSB (0x80) for the lowest port;
    octets beyond the supplied length are treated as zero bits.
    '''
    if port < 1 or not bitmap:
        return False
    octet_index = (port - 1) // 8
    if octet_index >= len(bitmap):
        return False
    mask = 0x80 >> ((port - 1) % 8)
    return bool(bitmap[octet_index] & mask)


def stp_state_value(enable: Any, state: Any) -> str | None:
    '''Map ``(dot1dStpPortEnable, dot1dStpPortState)`` -> disabled/enabled/None.'''
    enable_value = _as_int(enable)
    state_value = _as_int(state)
    if enable_value == STP_ENABLE_DISABLED or state_value == STP_STATE_DISABLED:
        return 'disabled'
    if enable_value == STP_ENABLE_ENABLED:
        return 'enabled'
    if state_value in (STP_STATE_BLOCKING, STP_STATE_LISTENING,
                       STP_STATE_LEARNING, STP_STATE_FORWARDING):
        return 'enabled'
    return None


def _indexed_rows(rows: list[tuple[str, Any]] | None, base_oid: str) -> dict[int, Any]:
    out: dict[int, Any] = {}
    for oid, value in rows or []:
        index = row_index(oid, base_oid)
        if index is not None:
            out[index] = value
    return out


def collect_l2(walk: Callable[[str], list[tuple[str, Any]]],
               interfaces: dict[str, dict[str, Any]],
               *, warnings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    '''Walk bridge/Q-BRIDGE tables and enrich ``interfaces`` in place.

    ``walk(oid)`` returns ``[(row_oid, value)]`` (usually
    :func:`netops.collect.snmp.snmp_walk_column`) and may raise on failure;
    failures are converted to warning dicts appended to ``warnings`` (or a
    new list).  Returns ``{'vlans', 'vlan_details', 'stp', 'warnings'}`` with
    evidence-shaped values.  ``interfaces`` keeps its existing fields; only
    ``pvid`` / ``allow_pass`` / ``stp`` are filled where the MIBs provide
    reliable data.
    '''
    warn_list = warnings if warnings is not None else []
    tables = [
        ('bridge_map', OID_DOT1D_BASE_PORT_IFINDEX, 'dot1dBasePortIfIndex'),
        ('stp_enable', OID_DOT1D_STP_PORT_ENABLE, 'dot1dStpPortEnable'),
        ('stp_state', OID_DOT1D_STP_PORT_STATE, 'dot1dStpPortState'),
        ('pvid', OID_DOT1Q_PVID, 'dot1qPvid'),
        ('vlan_name', OID_DOT1Q_VLAN_STATIC_NAME, 'dot1qVlanStaticName'),
        ('vlan_egress', OID_DOT1Q_VLAN_STATIC_EGRESS, 'dot1qVlanStaticEgressPorts'),
    ]
    rows: dict[str, list[tuple[str, Any]] | None] = {}
    for key, oid, label in tables:
        try:
            rows[key] = list(walk(oid))
        except Exception as exc:  # a missing/broken L2 MIB never kills IF-MIB data
            rows[key] = None
            warn_list.append({
                'section': 'snmp.l2', 'oid': oid,
                'error': f'{label} walk 失败: {type(exc).__name__}: {exc}',
            })

    name_by_ifindex: dict[int, str] = {}
    for name, info in interfaces.items():
        if not isinstance(info, dict):
            continue
        if_index = _as_int(info.get('if_index'))
        if if_index is not None and if_index not in name_by_ifindex:
            name_by_ifindex[if_index] = name

    port_to_ifindex: dict[int, int] = {}
    for port, value in _indexed_rows(rows.get('bridge_map'), OID_DOT1D_BASE_PORT_IFINDEX).items():
        if_index = _as_int(value)
        if port >= 1 and if_index is not None and if_index >= 1:
            port_to_ifindex[port] = if_index

    def name_for_port(port: int) -> str | None:
        if_index = port_to_ifindex.get(port)
        if if_index is None:
            return None
        return name_by_ifindex.get(if_index)

    stp_enable = _indexed_rows(rows.get('stp_enable'), OID_DOT1D_STP_PORT_ENABLE)
    stp_state = _indexed_rows(rows.get('stp_state'), OID_DOT1D_STP_PORT_STATE)
    pvid_rows = _indexed_rows(rows.get('pvid'), OID_DOT1Q_PVID)
    vlan_name_rows = _indexed_rows(rows.get('vlan_name'), OID_DOT1Q_VLAN_STATIC_NAME)
    egress_rows = _indexed_rows(rows.get('vlan_egress'), OID_DOT1Q_VLAN_STATIC_EGRESS)

    need_port_map = bool(stp_enable or stp_state or pvid_rows or egress_rows)
    if need_port_map and not port_to_ifindex:
        if rows.get('bridge_map') is not None:
            warn_list.append({
                'section': 'snmp.l2',
                'oid': OID_DOT1D_BASE_PORT_IFINDEX,
                'error': (
                    'dot1dBasePortIfIndex 无有效映射行，无法把 STP/PVID/VLAN 位图'
                    '映射到接口；已跳过接口级 VLAN/STP 字段（vlans 列表仍尽量保留）'
                ),
            })

    # ---- STP port state ------------------------------------------------
    for port in sorted(set(stp_enable) | set(stp_state)):
        value = stp_state_value(stp_enable.get(port), stp_state.get(port))
        if value is None:
            continue
        name = name_for_port(port)
        if name is not None and isinstance(interfaces.get(name), dict):
            interfaces[name]['stp'] = value

    # ---- PVID -----------------------------------------------------------
    for port, raw in pvid_rows.items():
        vlan = _as_int(raw)
        if vlan is None or not (MIN_VLAN_ID <= vlan <= MAX_VLAN_ID):
            continue
        name = name_for_port(port)
        if name is not None and isinstance(interfaces.get(name), dict):
            interfaces[name]['pvid'] = vlan

    # ---- VLAN list / names / egress bitmaps ----------------------------
    vlan_names: dict[int, str] = {}
    for vlan, raw in vlan_name_rows.items():
        if not (MIN_VLAN_ID <= vlan <= MAX_VLAN_ID):
            continue
        text = _as_text(raw)
        if text:
            vlan_names[vlan] = text
    egress: dict[int, bytes] = {}
    for vlan, raw in egress_rows.items():
        if not (MIN_VLAN_ID <= vlan <= MAX_VLAN_ID):
            continue
        bitmap = parse_bitmap(raw)
        if bitmap is not None:
            egress[vlan] = bitmap

    if egress:
        for port, _if_index in port_to_ifindex.items():
            name = name_for_port(port)
            if name is None or not isinstance(interfaces.get(name), dict):
                continue
            allowed = {vlan for vlan, bitmap in egress.items()
                       if bitmap_has_port(bitmap, port)}
            interfaces[name]['allow_pass'] = compact_vlan_set(allowed)

    vlans = sorted(set(vlan_names) | set(egress))
    vlan_details = {str(vlan): {'description': vlan_names[vlan]}
                    for vlan in sorted(vlan_names)}
    disabled_ports = sorted(
        name for name, info in interfaces.items()
        if isinstance(info, dict) and info.get('stp') == 'disabled'
    )
    return {
        'vlans': vlans,
        'vlan_details': vlan_details,
        'stp': {'mode': None, 'disabled_ports': disabled_ports},
        'warnings': warn_list,
    }


__all__ = [
    'OID_DOT1D_BASE_PORT_IFINDEX',
    'OID_DOT1D_STP_PORT_ENABLE',
    'OID_DOT1D_STP_PORT_STATE',
    'OID_DOT1Q_PVID',
    'OID_DOT1Q_VLAN_STATIC_NAME',
    'OID_DOT1Q_VLAN_STATIC_EGRESS',
    'STP_ENABLE_ENABLED',
    'STP_ENABLE_DISABLED',
    'STP_STATE_DISABLED',
    'STP_STATE_BLOCKING',
    'STP_STATE_LISTENING',
    'STP_STATE_LEARNING',
    'STP_STATE_FORWARDING',
    'STP_STATE_BROKEN',
    'row_index',
    'parse_bitmap',
    'bitmap_has_port',
    'stp_state_value',
    'collect_l2',
]
