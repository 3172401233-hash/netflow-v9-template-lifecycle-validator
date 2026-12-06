"""Minimal offline NetFlow v9 datagram parser and test builder.

This module parses the wire structures needed by the lifecycle state machine.
It does not perform network I/O; every input byte string is an offline sample.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .fields import FieldSpec, coerce_bytes


class WireError(ValueError):
    """Raised when an offline NetFlow v9 datagram is malformed."""


@dataclass
class TemplateWireRecord:
    template_id: int
    fields: List[FieldSpec]
    scope_fields: List[FieldSpec] = field(default_factory=list)
    kind: str = "template"


@dataclass
class FlowSet:
    flow_set_id: int
    length: int
    offset: int
    payload: bytes
    templates: List[TemplateWireRecord] = field(default_factory=list)


@dataclass
class Datagram:
    version: int
    count: int
    sys_uptime: int
    unix_seconds: int
    sequence: int
    source_id: int
    raw: bytes
    flowsets: List[FlowSet]


def _unpack_u16(data: bytes, offset: int) -> Tuple[int, int]:
    if offset + 2 > len(data):
        raise WireError("truncated uint16 at offset {}".format(offset))
    return struct.unpack_from(">H", data, offset)[0], offset + 2


def _read_field_definitions(payload: bytes, pos: int, end: int, role: str) -> Tuple[List[FieldSpec], int]:
    specs: List[FieldSpec] = []
    while pos < end:
        field_type, pos = _unpack_u16(payload, pos)
        length, pos = _unpack_u16(payload, pos)
        specs.append(FieldSpec(type=field_type, length=length, role=role))
    if pos != end:
        raise WireError("field definitions cross their declared length")
    return specs, pos


def _parse_template_flowset(payload: bytes) -> List[TemplateWireRecord]:
    records: List[TemplateWireRecord] = []
    pos = 0
    while pos < len(payload):
        template_id, pos = _unpack_u16(payload, pos)
        field_count, pos = _unpack_u16(payload, pos)
        fields: List[FieldSpec] = []
        for _ in range(field_count):
            field_type, pos = _unpack_u16(payload, pos)
            length, pos = _unpack_u16(payload, pos)
            fields.append(FieldSpec(type=field_type, length=length, role="field"))
        records.append(
            TemplateWireRecord(
                template_id=template_id,
                fields=fields,
                scope_fields=[],
                kind="template",
            )
        )
    return records


def _parse_options_flowset(payload: bytes) -> List[TemplateWireRecord]:
    if len(payload) < 6:
        raise WireError("options template record needs a 6-byte fixed header")
    template_id, scope_length, option_length = struct.unpack_from(">HHH", payload, 0)
    scope_end = 6 + scope_length
    option_end = scope_end + option_length
    if option_end > len(payload):
        raise WireError("options template lengths exceed FlowSet payload")

    scope_fields, pos = _read_field_definitions(payload, 6, scope_end, "scope")
    option_fields, pos = _read_field_definitions(payload, pos, option_end, "field")
    return [
        TemplateWireRecord(
            template_id=template_id,
            fields=option_fields,
            scope_fields=scope_fields,
            kind="options_template",
        )
    ]


def parse_datagram(data: Union[bytes, bytearray, str, List[int]]) -> Datagram:
    """Parse one complete NetFlow v9 datagram from offline bytes."""
    raw = coerce_bytes(data)
    if len(raw) < 20:
        raise WireError("NetFlow v9 header is 20 bytes, got {}".format(len(raw)))

    version, count, sys_uptime, unix_seconds, sequence, source_id = struct.unpack_from(
        ">HHIIII", raw, 0
    )
    if version != 9:
        raise WireError("expected NetFlow version 9, got version {}".format(version))

    flowsets: List[FlowSet] = []
    pos = 20
    while pos < len(raw):
        flow_set_id, length = struct.unpack_from(">HH", raw, pos)
        if length < 4:
            raise WireError("FlowSet at offset {} has invalid length {}".format(pos, length))
        end = pos + length
        if end > len(raw):
            raise WireError("FlowSet at offset {} exceeds datagram".format(pos))

        payload = raw[pos + 4 : end]
        templates: List[TemplateWireRecord] = []
        if flow_set_id == 0:
            templates = _parse_template_flowset(payload)
        elif flow_set_id == 1:
            templates = _parse_options_flowset(payload)

        flowsets.append(
            FlowSet(
                flow_set_id=flow_set_id,
                length=length,
                offset=pos,
                payload=payload,
                templates=templates,
            )
        )
        pos = end

    return Datagram(
        version=version,
        count=count,
        sys_uptime=sys_uptime,
        unix_seconds=unix_seconds,
        sequence=sequence,
        source_id=source_id,
        raw=raw,
        flowsets=flowsets,
    )


def _field_definition_bytes(spec: Union[FieldSpec, Dict[str, Any], Sequence[Any]]) -> bytes:
    field_spec = FieldSpec.from_input(spec)
    return struct.pack(">HH", field_spec.type, field_spec.length)


def build_template_flowset(
    template_id: int,
    fields: Sequence[Union[FieldSpec, Dict[str, Any], Sequence[Any]]],
    kind: str = "template",
    scope_fields: Optional[Sequence[Union[FieldSpec, Dict[str, Any], Sequence[Any]]]] = None,
) -> bytes:
    """Build a Template FlowSet (ID 0) or Options Template FlowSet (ID 1)."""
    option_specs = [FieldSpec.from_input(item, role="field") for item in fields]
    scope_specs = [FieldSpec.from_input(item, role="scope") for item in (scope_fields or [])]

    if kind == "options_template" or scope_fields is not None:
        record = struct.pack(
            ">HHH",
            template_id,
            4 * len(scope_specs),
            4 * len(option_specs),
        )
        record += b"".join(_field_definition_bytes(item) for item in scope_specs)
        record += b"".join(_field_definition_bytes(item) for item in option_specs)
        flow_set_id = 1
    else:
        record = struct.pack(">HH", template_id, len(option_specs))
        record += b"".join(_field_definition_bytes(item) for item in option_specs)
        flow_set_id = 0

    padding_length = (-(4 + len(record))) % 4
    total_length = 4 + len(record) + padding_length
    return struct.pack(">HH", flow_set_id, total_length) + record + b"\x00" * padding_length


def build_data_flowset(
    template_id: int,
    records: Union[bytes, bytearray, Sequence[Union[bytes, bytearray, str, List[int]]]],
    add_padding: bool = True,
) -> bytes:
    """Build a Data FlowSet whose FlowSet ID is the template ID."""
    if isinstance(records, (bytes, bytearray, str)):
        record_bytes = [coerce_bytes(records)]
    else:
        record_bytes = [coerce_bytes(record) for record in records]

    body = b"".join(record_bytes)
    padding_length = (-(4 + len(body))) % 4 if add_padding else 0
    total_length = 4 + len(body) + padding_length
    return struct.pack(">HH", template_id, total_length) + body + b"\x00" * padding_length


def build_datagram(
    flowsets: Sequence[bytes],
    sequence: int = 1,
    source_id: int = 0,
    sys_uptime: int = 0,
    unix_seconds: int = 0,
    count: Optional[int] = None,
    version: int = 9,
) -> bytes:
    """Build a complete offline NetFlow v9 datagram."""
    body = b"".join(flowsets)
    if count is None:
        count = len(flowsets)
    header = struct.pack(
        ">HHIIII",
        version,
        count & 0xFFFF,
        sys_uptime & 0xFFFFFFFF,
        unix_seconds & 0xFFFFFFFF,
        sequence & 0xFFFFFFFF,
        source_id & 0xFFFFFFFF,
    )
    return header + body
