from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from .fields import IP_PROTOCOL_NAMES


BYTE_COUNTER_TYPES: Dict[int, str] = {
    1: "IN_BYTES",
    23: "OUT_BYTES",
    40: "TOTAL_BYTES_EXP",
}
PACKET_COUNTER_TYPES: Dict[int, str] = {
    2: "IN_PKTS",
    24: "OUT_PKTS",
    41: "TOTAL_PKTS_EXP",
}
PORT_FIELD_TYPES: Dict[int, str] = {
    7: "L4_SRC_PORT",
    11: "L4_DST_PORT",
}
PROTOCOL_FIELD_TYPE = 4


class StatisticsAccumulator:
    def __init__(self) -> None:
        self.record_total = 0
        self.records_parsed = 0
        self.records_unparsable = 0
        self.status_counts: Dict[str, int] = defaultdict(int)
        self.parse_status_counts: Dict[str, int] = defaultdict(int)
        self.counter_totals: Dict[int, int] = defaultdict(int)
        self.field_histograms: Dict[int, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
        self.port_pairs: Dict[Tuple[Optional[int], Optional[int], Optional[int]], Dict[str, Any]] = {}
        self.template_attribution: Dict[Tuple[str, int, int, int], Dict[str, Any]] = {}

    def observe(self, result: Any) -> None:
        self.record_total += 1
        self.status_counts[result.status] += 1
        self.parse_status_counts[result.parse_status] += 1

        template = result.usable_template
        template_key = (
            result.exporter,
            result.source_id,
            result.epoch,
            result.template_id,
        )
        template_stats = self.template_attribution.setdefault(
            template_key,
            {
                "exporter": result.exporter,
                "source_id": result.source_id,
                "boot_epoch": result.epoch,
                "template_id": result.template_id,
                "template_version": template.version if template is not None else None,
                "template_checksum": template.checksum if template is not None else None,
                "record_count": 0,
                "parsed_count": 0,
                "unparsable_count": 0,
            },
        )
        template_stats["record_count"] += 1

        if result.status != "parsed":
            self.records_unparsable += 1
            template_stats["unparsable_count"] += 1
            return

        self.records_parsed += 1
        template_stats["parsed_count"] += 1

        values_by_type: Dict[int, int] = {}
        for field in result.fields:
            field_type = int(field["type"])
            value = field.get("value")
            if isinstance(value, bool) or not isinstance(value, int):
                continue
            if field.get("role", "field") != "field":
                continue
            values_by_type[field_type] = value

            if field_type in BYTE_COUNTER_TYPES or field_type in PACKET_COUNTER_TYPES:
                self.counter_totals[field_type] += value
            if field_type in PORT_FIELD_TYPES or field_type == PROTOCOL_FIELD_TYPE:
                self.field_histograms[field_type][value] += 1

        protocol = values_by_type.get(PROTOCOL_FIELD_TYPE)
        source_port = values_by_type.get(7)
        destination_port = values_by_type.get(11)
        if protocol is None and source_port is None and destination_port is None:
            return
        pair_key = (protocol, source_port, destination_port)
        pair = self.port_pairs.setdefault(
            pair_key,
            {
                "protocol": protocol,
                "protocol_name": IP_PROTOCOL_NAMES.get(protocol, "UNKNOWN") if protocol is not None else None,
                "source_port": source_port,
                "destination_port": destination_port,
                "record_count": 0,
                "in_bytes": 0,
                "out_bytes": 0,
                "in_packets": 0,
                "out_packets": 0,
                "byte_total": 0,
                "packet_total": 0,
            },
        )
        pair["record_count"] += 1
        pair["in_bytes"] += values_by_type.get(1, 0)
        pair["out_bytes"] += values_by_type.get(23, 0)
        pair["in_packets"] += values_by_type.get(2, 0)
        pair["out_packets"] += values_by_type.get(24, 0)
        pair["byte_total"] += values_by_type.get(1, 0) + values_by_type.get(23, 0)
        pair["packet_total"] += values_by_type.get(2, 0) + values_by_type.get(24, 0)

    def attribution_summary(self) -> Dict[str, Any]:
        total = self.record_total
        return {
            "records_total": total,
            "attributed_records": self.records_parsed,
            "unattributed_records": self.records_unparsable,
            "attribution_rate": round(self.records_parsed / total, 6) if total else 1.0,
            "status_counts": dict(self.status_counts),
            "parse_status_counts": dict(self.parse_status_counts),
        }

    def to_dict(self) -> Dict[str, Any]:
        counter_names = {**BYTE_COUNTER_TYPES, **PACKET_COUNTER_TYPES}
        counter_totals = [
            {
                "field_type": field_type,
                "name": counter_names.get(field_type, "FIELD_{}".format(field_type)),
                "total": total,
            }
            for field_type, total in sorted(self.counter_totals.items())
        ]

        histograms: Dict[str, Dict[str, int]] = {}
        for field_type, histogram in self.field_histograms.items():
            name = PORT_FIELD_TYPES.get(field_type, "PROTOCOL" if field_type == PROTOCOL_FIELD_TYPE else "FIELD_{}".format(field_type))
            histograms[name] = {str(value): count for value, count in sorted(histogram.items())}

        port_pairs = sorted(
            self.port_pairs.values(),
            key=lambda item: (-item["record_count"], -item["byte_total"], item["protocol"] is None, item["protocol"] or 0, item["source_port"] is None, item["source_port"] or 0, item["destination_port"] is None, item["destination_port"] or 0),
        )
        template_attribution = [
            self.template_attribution[key]
            for key in sorted(self.template_attribution)
        ]
        return {
            "attribution": self.attribution_summary(),
            "counter_totals": counter_totals,
            "field_histograms": histograms,
            "port_pair_statistics": port_pairs,
            "template_attribution": template_attribution,
        }
