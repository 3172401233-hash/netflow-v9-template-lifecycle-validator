"""NetFlow v9 field definitions and big-endian value decoding."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


FIELD_NAMES: Dict[int, str] = {
    1: "IN_BYTES",
    2: "IN_PKTS",
    3: "FLOWS",
    4: "PROTOCOL",
    5: "TOS",
    6: "TCP_FLAGS",
    7: "L4_SRC_PORT",
    8: "IPV4_SRC_ADDR",
    9: "SRC_MASK",
    10: "INPUT_SNMP",
    11: "L4_DST_PORT",
    12: "IPV4_DST_ADDR",
    13: "DST_MASK",
    14: "OUTPUT_SNMP",
    15: "IPV4_NEXT_HOP",
    16: "SRC_AS",
    17: "DST_AS",
    18: "BGP_IPV4_NEXT_HOP",
    19: "MUL_DST_PKTS",
    20: "MUL_DST_BYTES",
    21: "LAST_SWITCHED",
    22: "FIRST_SWITCHED",
    23: "OUT_BYTES",
    24: "OUT_PKTS",
    27: "IPV6_SRC_ADDR",
    28: "IPV6_DST_ADDR",
    29: "IPV6_SRC_MASK",
    30: "IPV6_DST_MASK",
    31: "IPV6_FLOW_LABEL",
    32: "ICMP_TYPE",
    33: "MUL_IGMP_TYPE",
    34: "SAMPLING_INTERVAL",
    35: "SAMPLING_ALGORITHM",
    36: "FLOW_ACTIVE_TIMEOUT",
    37: "FLOW_INACTIVE_TIMEOUT",
    38: "ENGINE_TYPE",
    39: "ENGINE_ID",
    40: "TOTAL_BYTES_EXP",
    41: "TOTAL_PKTS_EXP",
    42: "TOTAL_FLOWS_EXP",
    46: "MPLS_TOP_LABEL_TYPE",
    47: "MPLS_TOP_LABEL_IP_ADDR",
    48: "FLOW_SAMPLER_ID",
    49: "FLOW_SAMPLER_MODE",
    50: "FLOW_SAMPLER_RANDOM_INTERVAL",
    55: "DST_TOS",
    56: "SRC_MAC",
    57: "DST_MAC",
    58: "SRC_VLAN",
    59: "DST_VLAN",
    60: "IP_PROTOCOL_VERSION",
    61: "DIRECTION",
    62: "IPV6_NEXT_HOP",
    63: "BGP_IPV6_NEXT_HOP",
    64: "IPV6_OPTION_HEADERS",
    70: "MPLS_LABEL_1",
    71: "MPLS_LABEL_2",
    72: "MPLS_LABEL_3",
    73: "MPLS_LABEL_4",
    74: "MPLS_LABEL_5",
    75: "MPLS_LABEL_6",
    76: "MPLS_LABEL_7",
    77: "MPLS_LABEL_8",
    78: "MPLS_LABEL_9",
    79: "MPLS_LABEL_10",
}

SCOPE_FIELD_NAMES: Dict[int, str] = {
    1: "SYSTEM",
    2: "INTERFACE",
    3: "LINE_CARD",
    4: "CACHE",
    5: "TEMPLATE",
}

IPV4_ADDRESS_TYPES = frozenset({8, 12, 15, 18, 47})
IPV6_ADDRESS_TYPES = frozenset({27, 28, 62, 63})
MAC_ADDRESS_TYPES = frozenset({56, 57})
IP_PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}


class FieldError(ValueError):
    """Raised when a field specification or encoded value is invalid."""


def coerce_bytes(value: Union[bytes, bytearray, memoryview, str, List[int], Tuple[int, ...], Dict[str, Any], None]) -> bytes:
    """Convert hex strings, integer sequences, and common byte containers."""
    if value is None:
        raise FieldError("byte value is required")
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        text = "".join(value.strip().split())
        if text.lower().startswith("0x"):
            text = text[2:]
        try:
            return bytes.fromhex(text)
        except ValueError as exc:
            raise FieldError("invalid hexadecimal byte string") from exc
    if isinstance(value, dict):
        for key in ("hex", "raw_hex", "record_hex", "data", "bytes"):
            if key in value and value[key] is not None:
                return coerce_bytes(value[key])
    if isinstance(value, (list, tuple)):
        try:
            return bytes(int(item) for item in value)
        except (TypeError, ValueError) as exc:
            raise FieldError("byte sequence must contain integers in [0, 255]") from exc
    raise FieldError("cannot convert {!r} to bytes".format(type(value).__name__))


def hex_text(raw: bytes) -> str:
    return raw.hex()


@dataclass(frozen=True)
class FieldSpec:
    """One NetFlow v9 template field or options scope field."""

    type: int
    length: int
    name: str = ""
    role: str = "field"

    def __post_init__(self) -> None:
        if isinstance(self.type, bool) or not isinstance(self.type, int):
            raise FieldError("field type must be an integer")
        if isinstance(self.length, bool) or not isinstance(self.length, int):
            raise FieldError("field length must be an integer")
        if self.type < 0 or self.type > 65535:
            raise FieldError("field type {} is outside uint16 range".format(self.type))
        if self.length <= 0 or self.length > 65535:
            raise FieldError("field length must be in 1..65535, got {}".format(self.length))
        if self.role not in ("field", "scope"):
            raise FieldError("field role must be 'field' or 'scope'")
        if not self.name:
            if self.role == "scope":
                default_name = SCOPE_FIELD_NAMES.get(self.type, "SCOPE_{}".format(self.type))
            else:
                default_name = FIELD_NAMES.get(self.type, "FIELD_{}".format(self.type))
            object.__setattr__(self, "name", default_name)

    @classmethod
    def from_input(cls, value: Union["FieldSpec", Dict[str, Any], List[Any], Tuple[Any, ...]], role: str = "field") -> "FieldSpec":
        if isinstance(value, FieldSpec):
            return value
        if isinstance(value, (list, tuple)):
            if len(value) == 2:
                return cls(int(value[0]), int(value[1]), role=role)
            if len(value) >= 3:
                field_role = str(value[3]) if len(value) >= 4 else role
                return cls(int(value[0]), int(value[1]), str(value[2]), field_role)
        if isinstance(value, dict):
            field_type = value.get("type", value.get("field_type", value.get("id")))
            length = value.get("length", value.get("field_length", value.get("len")))
            name = value.get("name", value.get("field_name", "")) or ""
            field_role = str(value.get("role", role))
            if field_type is None or length is None:
                raise FieldError("field specification requires type and length: {!r}".format(value))
            return cls(int(field_type), int(length), str(name), field_role)
        raise FieldError("unsupported field specification: {!r}".format(value))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "name": self.name,
            "length": self.length,
            "role": self.role,
        }


@dataclass
class DecodedField:
    type: int
    name: str
    length: int
    value: int
    raw_hex: str
    display: Optional[str] = None
    role: str = "field"

    def to_dict(self, include_raw: bool = True) -> Dict[str, Any]:
        data = {
            "type": self.type,
            "name": self.name,
            "length": self.length,
            "role": self.role,
            "value": self.value,
            "display": self.display,
        }
        if include_raw:
            data["raw_hex"] = self.raw_hex
        return data


def decode_field(spec: FieldSpec, raw: bytes) -> DecodedField:
    if len(raw) != spec.length:
        raise FieldError(
            "field {} expects {} bytes but got {}".format(spec.name, spec.length, len(raw))
        )
    numeric_value = int.from_bytes(raw, byteorder="big", signed=False)
    display: Optional[str] = None

    if spec.role == "field":
        if spec.type in IPV4_ADDRESS_TYPES and spec.length == 4:
            display = socket.inet_ntop(socket.AF_INET, raw)
        elif spec.type in IPV6_ADDRESS_TYPES and spec.length == 16:
            display = socket.inet_ntop(socket.AF_INET6, raw)
        elif spec.type in MAC_ADDRESS_TYPES and spec.length == 6:
            display = ":".join("{:02x}".format(byte) for byte in raw)
        elif spec.type == 4 and spec.length == 1:
            display = IP_PROTOCOL_NAMES.get(numeric_value, str(numeric_value))

    return DecodedField(
        type=spec.type,
        name=spec.name,
        length=spec.length,
        value=numeric_value,
        raw_hex=raw.hex(),
        display=display,
        role=spec.role,
    )


@dataclass
class RecordParse:
    fields: List[DecodedField] = field(default_factory=list)
    missing: List[FieldSpec] = field(default_factory=list)
    consumed: int = 0
    complete: bool = True
    issues: List[str] = field(default_factory=list)

    @property
    def values(self) -> Dict[str, Any]:
        values: Dict[str, Any] = {}
        for decoded in self.fields:
            values[decoded.name] = decoded.display if decoded.display is not None else decoded.value
        return values


def decode_record(raw: bytes, specs: List[FieldSpec]) -> RecordParse:
    """Decode one fixed-layout record using its ordered field specs."""
    result = RecordParse()
    offset = 0

    for index, spec in enumerate(specs):
        if offset + spec.length > len(raw):
            result.complete = False
            available = len(raw) - offset
            result.issues.append(
                "missing field {name} (type={type}) at offset {offset}: "
                "need {needed} byte(s), {available} available".format(
                    name=spec.name,
                    type=spec.type,
                    offset=offset,
                    needed=spec.length,
                    available=available,
                )
            )
            result.missing.append(spec)
            result.missing.extend(specs[index + 1 :])
            break

        chunk = raw[offset : offset + spec.length]
        result.fields.append(decode_field(spec, chunk))
        offset += spec.length

    result.consumed = offset
    if result.complete and offset < len(raw):
        result.issues.append(
            "{} trailing byte(s) remain after the complete template layout".format(
                len(raw) - offset
            )
        )
    return result


def split_fixed_records(
    payload: bytes, specs: List[FieldSpec]
) -> List[Tuple[bytes, int, bool]]:
    """Split a Data FlowSet payload into fixed-size records.

    Returns ``(record_bytes, offset, is_complete)`` tuples.  A final one to
    three zero bytes are treated as FlowSet padding, matching RFC 3954's
    four-byte alignment rule.  A shorter non-padding tail is returned as a
    truncated record.
    """
    record_size = sum(spec.length for spec in specs)
    if record_size <= 0:
        raise FieldError("template has no positive-length fields")

    records: List[Tuple[bytes, int, bool]] = []
    offset = 0
    while offset < len(payload):
        remaining = len(payload) - offset
        if remaining < record_size:
            tail = payload[offset:]
            if remaining <= 3 and all(byte == 0 for byte in tail):
                break
            records.append((bytes(tail), offset, False))
            break

        records.append((bytes(payload[offset : offset + record_size]), offset, True))
        offset += record_size
    return records
