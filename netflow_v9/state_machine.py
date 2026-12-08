"""Template cache and record parsing state machine for NetFlow v9.

The processor consumes ordered offline events.  A template cache is keyed by
``(Exporter, Source ID, Template ID)`` because RFC 3954 explicitly states that
template IDs are only unique inside one observation domain.  Restart
boundaries create a new boot generation: templates from the previous generation
are retained as forensic history but are never used for new records.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

from .fields import (
    FieldError,
    FieldSpec,
    coerce_bytes,
    decode_record,
    split_fixed_records,
)
from .wire import WireError, parse_datagram
from .statistics import StatisticsAccumulator


StreamKey = Tuple[str, int]
TemplateCacheKey = Tuple[str, int, int]


class LifecycleError(ValueError):
    """Raised when an event cannot be interpreted by the state machine."""


@dataclass
class TemplateDefinition:
    template_id: int
    fields: List[FieldSpec]
    kind: str = "template"
    scope_fields: List[FieldSpec] = field(default_factory=list)
    epoch: int = 0
    version: int = 1
    status: str = "active"
    event_id: Optional[str] = None
    sequence: Optional[int] = None
    sys_uptime: Optional[int] = None
    received_order: int = 0
    checksum: str = ""
    refreshed: int = 0

    def __post_init__(self) -> None:
        self.fields = [FieldSpec.from_input(item, "field") for item in self.fields]
        self.scope_fields = [FieldSpec.from_input(item, "scope") for item in self.scope_fields]
        if not self.checksum:
            self.checksum = self.compute_checksum(
                self.template_id, self.kind, self.fields, self.scope_fields
            )

    @staticmethod
    def compute_checksum(
        template_id: int,
        kind: str,
        fields: List[FieldSpec],
        scope_fields: List[FieldSpec],
    ) -> str:
        canonical = {
            "template_id": int(template_id),
            "kind": kind,
            "fields": [(spec.type, spec.length, spec.role) for spec in fields],
            "scope_fields": [(spec.type, spec.length, spec.role) for spec in scope_fields],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()[:16]

    @property
    def data_fields(self) -> List[FieldSpec]:
        """Wire order for an options data record: scope fields then options."""
        return list(self.scope_fields) + list(self.fields)

    @property
    def record_size(self) -> int:
        return sum(spec.length for spec in self.data_fields)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "kind": self.kind,
            "epoch": self.epoch,
            "version": self.version,
            "status": self.status,
            "checksum": self.checksum,
            "record_size": self.record_size,
            "fields": [spec.to_dict() for spec in self.fields],
            "scope_fields": [spec.to_dict() for spec in self.scope_fields],
            "event_id": self.event_id,
            "sequence": self.sequence,
            "sys_uptime": self.sys_uptime,
            "received_order": self.received_order,
            "refreshed": self.refreshed,
        }

    def reference_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "kind": self.kind,
            "version": self.version,
            "epoch": self.epoch,
            "status": self.status,
            "checksum": self.checksum,
            "record_size": self.record_size,
            "field_count": len(self.data_fields),
            "event_id": self.event_id,
            "received_order": self.received_order,
        }


@dataclass
class RecordResult:
    record_id: str
    event_id: Optional[str]
    exporter: str
    source_id: int
    template_id: int
    arrival_order: int
    raw_hex: str
    sequence: Optional[int] = None
    sys_uptime: Optional[int] = None
    epoch: int = 0
    suborder: int = 0
    status: str = "pending"
    parse_status: str = "awaiting_template"
    usable_template: Optional[TemplateDefinition] = None
    fields: List[Dict[str, Any]] = field(default_factory=list)
    values: Dict[str, Any] = field(default_factory=dict)
    missing_fields: List[Dict[str, Any]] = field(default_factory=list)
    issues: List[str] = field(default_factory=list)
    resolved_event_id: Optional[str] = None
    resolution: Optional[str] = None
    wrong_template_code: Optional[str] = None
    stale_finding: Optional[Dict[str, Any]] = None
    retained_for_report: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "event_id": self.event_id,
            "exporter": self.exporter,
            "source_id": self.source_id,
            "template_id": self.template_id,
            "arrival_order": self.arrival_order,
            "suborder": self.suborder,
            "sequence": self.sequence,
            "sys_uptime": self.sys_uptime,
            "boot_epoch": self.epoch,
            "status": self.status,
            "parse_status": self.parse_status,
            "resolution": self.resolution,
            "resolved_event_id": self.resolved_event_id,
            "usable_template": self.usable_template.reference_dict() if self.usable_template else None,
            "fields": self.fields,
            "values": self.values,
            "missing_fields": self.missing_fields,
            "issues": self.issues,
            "wrong_template_code": self.wrong_template_code,
            "raw_hex": self.raw_hex,
            "attribution": "attributed" if self.status == "parsed" else "unattributed",
            "attribution_reason": self.parse_status,
        }


@dataclass
class StreamState:
    exporter: str
    source_id: int
    epoch: int = 0
    restart_count: int = 0
    state: str = "NEW"
    current_boot_id: Optional[str] = None
    last_sequence: Optional[int] = None
    last_sys_uptime: Optional[int] = None
    last_unix_seconds: Optional[int] = None
    sequence_rollbacks: int = 0
    uptime_resets: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exporter": self.exporter,
            "source_id": self.source_id,
            "boot_epoch": self.epoch,
            "restart_count": self.restart_count,
            "state": self.state,
            "current_boot_id": self.current_boot_id,
            "last_sequence": self.last_sequence,
            "last_sys_uptime": self.last_sys_uptime,
            "sequence_rollbacks": self.sequence_rollbacks,
            "uptime_resets": self.uptime_resets,
        }


@dataclass
class PendingRecord:
    result: RecordResult
    raw: bytes
    cache_key: TemplateCacheKey
    epoch: int
    is_payload: bool = False


def _metadata(event: Dict[str, Any]) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    header = event.get("header")
    header = header if isinstance(header, dict) else {}

    def pick(*names: str) -> Optional[int]:
        for name in names:
            if event.get(name) is not None:
                return event.get(name)
            if header.get(name) is not None:
                return header.get(name)
        return None

    sequence = pick("sequence", "seq", "SequenceNumber")
    sys_uptime = pick("sys_uptime", "sysUpTime", "uptime", "SystemUptime")
    unix_seconds = pick("unix_seconds", "unixSecs", "unix")
    return (
        int(sequence) if sequence is not None else None,
        int(sys_uptime) if sys_uptime is not None else None,
        int(unix_seconds) if unix_seconds is not None else None,
    )


def _identity(event: Dict[str, Any]) -> Tuple[str, int]:
    exporter = event.get("exporter", event.get("exporter_address", event.get("host")))
    if isinstance(exporter, dict):
        exporter = exporter.get("address") or exporter.get("ip") or exporter.get("host")
    if exporter is None or str(exporter).strip() == "":
        raise LifecycleError("event is missing Exporter")
    source_id = event.get("source_id", event.get("sourceId", event.get("observation_domain_id")))
    if source_id is None:
        source_id = 0
    return str(exporter), int(source_id)


def _is_uint32_sequence_wrap(old_sequence: int, new_sequence: int) -> bool:
    return old_sequence >= 0xFFFFF000 and new_sequence <= 0x00000FFF and old_sequence - new_sequence > 2 ** 31


class LifecycleProcessor:
    """Process a chronological stream of NetFlow v9 lifecycle events."""

    def __init__(
        self,
        record_mode: str = "full",
        sample_limit: int = 0,
        diagnostic_sample_limit: int = 100,
    ) -> None:
        self.event_count = 0
        self.record_count = 0
        self.recovery_sequence = 0
        self.finalized = False
        if record_mode not in ("full", "aggregate"):
            raise LifecycleError("record_mode must be 'full' or 'aggregate'")
        self.record_mode = record_mode
        self.sample_limit = max(0, int(sample_limit))
        self.diagnostic_sample_limit = max(0, int(diagnostic_sample_limit))
        self.sample_results: List[RecordResult] = []
        self.error_results: List[RecordResult] = []
        self.statistics = StatisticsAccumulator()

        self.streams: Dict[StreamKey, StreamState] = {}
        self.exporter_generations: Dict[str, int] = {}
        self.active_templates: Dict[TemplateCacheKey, TemplateDefinition] = {}
        self.template_history: Dict[TemplateCacheKey, List[TemplateDefinition]] = {}
        self.pending_by_key: Dict[TemplateCacheKey, List[PendingRecord]] = {}
        self.results: List[RecordResult] = []
        self.wrong_templates: List[Dict[str, Any]] = []
        self.recovery_order: List[Dict[str, Any]] = []
        self.sequence_events: List[Dict[str, Any]] = []
        self.event_errors: List[Dict[str, Any]] = []
        self.handled_restart_ids: set = set()
        self.stale_groups: Dict[Tuple[TemplateCacheKey, int, int], Dict[str, Any]] = {}
        self.coalesced_recovery: Dict[Any, Dict[str, Any]] = {}
        self.wrong_template_event_count = 0

    def _add_wrong_template_finding(self, finding: Dict[str, Any]) -> None:
        self.wrong_templates.append(finding)
        self.wrong_template_event_count += 1

    def _bounded_sample_ids(self, record_id: str, existing: Optional[List[str]] = None) -> List[str]:
        if self.diagnostic_sample_limit == 0:
            return existing or []
        ids = list(existing or [])
        if len(ids) < self.diagnostic_sample_limit:
            ids.append(record_id)
        return ids

    @property
    def pending_records(self) -> List[PendingRecord]:
        return [pending for queue in self.pending_by_key.values() for pending in queue]

    def _add_pending(self, pending: PendingRecord) -> None:
        self.pending_by_key.setdefault(pending.cache_key, []).append(pending)

    def _settle_result(self, result: RecordResult) -> None:
        self.statistics.observe(result)
        if self.record_mode == "full":
            result.retained_for_report = True
            return
        if result.status == "parsed":
            if self.sample_limit and len(self.sample_results) < self.sample_limit:
                self.sample_results.append(result)
                result.retained_for_report = True
        else:
            self.error_results.append(result)
            result.retained_for_report = True

    def _release_transient_details(self, result: RecordResult) -> None:
        if self.record_mode != "aggregate" or result.retained_for_report:
            return
        result.fields = []
        result.values = {}
        result.missing_fields = []
        result.issues = []
        result.raw_hex = ""

    @staticmethod
    def stream_key(exporter: str, source_id: int) -> StreamKey:
        return str(exporter), int(source_id)

    @staticmethod
    def cache_key(exporter: str, source_id: int, template_id: int) -> TemplateCacheKey:
        return str(exporter), int(source_id), int(template_id)

    def process_event(self, event: Dict[str, Any]) -> Any:
        if not isinstance(event, dict):
            raise LifecycleError("event must be a JSON object/dict")

        self.event_count += 1
        order = self.event_count
        event_type = event.get("type") or event.get("event_type")
        if event_type is None:
            if any(key in event for key in ("datagram", "datagram_hex", "packet", "packet_hex")):
                event_type = "datagram"
            elif "fields" in event or "scope_fields" in event:
                event_type = "template"
            elif any(key in event for key in ("record", "records", "payload", "data")):
                event_type = "data"
            else:
                raise LifecycleError("event {} has no recognizable type".format(event.get("event_id", order)))

        normalized_type = str(event_type).lower().replace("-", "_")
        if normalized_type in ("restart", "restart_event", "exporter_restart"):
            return self._handle_restart(event, order)
        if normalized_type in ("template", "template_flow", "template_flow_set"):
            return self._handle_template(event, order, "template")
        if normalized_type in (
            "option_template",
            "options_template",
            "options_template_flow_set",
        ):
            return self._handle_template(event, order, "options_template")
        if normalized_type in ("data", "data_record", "data_flow", "data_flow_set"):
            return self._handle_data(event, order)
        if normalized_type in ("datagram", "nf9_datagram", "packet"):
            return self._handle_datagram(event, order)
        raise LifecycleError("unsupported event type: {!r}".format(event_type))

    def restart(
        self,
        exporter: str,
        source_id: Optional[int] = None,
        sequence: Optional[int] = None,
        sys_uptime: Optional[int] = None,
        event_id: Optional[str] = None,
        restart_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        event: Dict[str, Any] = {
            "type": "restart",
            "exporter": exporter,
            "event_id": event_id,
            "restart_id": restart_id,
            "sequence": sequence,
            "sys_uptime": sys_uptime,
        }
        if source_id is not None:
            event["source_id"] = source_id
        return self.process_event(event)

    def add_template(
        self,
        exporter: str,
        source_id: int,
        template_id: int,
        fields: List[Dict[str, Any]],
        kind: str = "template",
        scope_fields: Optional[List[Dict[str, Any]]] = None,
        event_id: Optional[str] = None,
        sequence: Optional[int] = None,
        sys_uptime: Optional[int] = None,
    ) -> TemplateDefinition:
        event = {
            "type": kind if kind == "options_template" else "template",
            "exporter": exporter,
            "source_id": source_id,
            "template_id": template_id,
            "fields": fields,
            "scope_fields": scope_fields or [],
            "event_id": event_id,
            "sequence": sequence,
            "sys_uptime": sys_uptime,
        }
        return self.process_event(event)

    def add_data(
        self,
        exporter: str,
        source_id: int,
        template_id: int,
        record: Optional[Union[bytes, str]] = None,
        records: Optional[List[Union[bytes, str, Dict[str, Any]]]] = None,
        payload: Optional[Union[bytes, str]] = None,
        event_id: Optional[str] = None,
        record_id: Optional[str] = None,
        sequence: Optional[int] = None,
        sys_uptime: Optional[int] = None,
    ) -> List[RecordResult]:
        event: Dict[str, Any] = {
            "type": "data",
            "exporter": exporter,
            "source_id": source_id,
            "template_id": template_id,
            "event_id": event_id,
            "sequence": sequence,
            "sys_uptime": sys_uptime,
        }
        if record is not None:
            event["record"] = record
            if record_id is not None:
                event["record_id"] = record_id
        if records is not None:
            event["records"] = records
        if payload is not None:
            event["payload"] = payload
        return self.process_event(event)

    def process_datagram(
        self,
        data: Union[bytes, str],
        exporter: str,
        source_id: Optional[int] = None,
        event_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.process_event(
            {
                "type": "datagram",
                "datagram": data,
                "exporter": exporter,
                "source_id": source_id,
                "event_id": event_id,
            }
        )

    def _add_recovery(
        self,
        action: str,
        code: str,
        message: str,
        event: Optional[Dict[str, Any]] = None,
        order: Optional[int] = None,
        coalesce_key: Any = None,
        **details: Any,
    ) -> Dict[str, Any]:
        self.recovery_sequence += 1
        step: Dict[str, Any] = {
            "order": self.recovery_sequence,
            "code": code,
            "action": action,
            "message": message,
            "event_id": (event or {}).get("event_id"),
            "event_order": order if order is not None else self.event_count,
        }
        step.update(details)
        if coalesce_key is not None and self.record_mode == "aggregate":
            existing = self.coalesced_recovery.get(coalesce_key)
            if existing is not None:
                existing["occurrence_count"] = existing.get("occurrence_count", 1) + 1
                existing["last_event_order"] = step["event_order"]
                record_id = details.get("record_id")
                if record_id is not None:
                    existing["record_ids"] = self._bounded_sample_ids(
                        str(record_id), existing.get("record_ids")
                    )
                return existing
            step["occurrence_count"] = 1
            record_id = details.get("record_id")
            if record_id is not None and "record_ids" not in step:
                step["record_ids"] = [str(record_id)]
            self.coalesced_recovery[coalesce_key] = step
        self.recovery_order.append(step)
        return step

    def _get_stream(self, exporter: str, source_id: int) -> StreamState:
        key = self.stream_key(exporter, source_id)
        state = self.streams.get(key)
        if state is None:
            epoch = self.exporter_generations.get(exporter, 0)
            state = StreamState(
                exporter=exporter,
                source_id=source_id,
                epoch=epoch,
                state="NEW" if epoch == 0 else "AWAITING_NEW_TEMPLATE",
            )
            self.streams[key] = state
        return state

    def _quarantine_stream(
        self,
        state: StreamState,
        epoch: int,
        event: Dict[str, Any],
        order: int,
        reason: str,
    ) -> Dict[str, Any]:
        old_epoch = state.epoch
        state.epoch = epoch
        state.restart_count += 1
        state.state = "AWAITING_NEW_TEMPLATE"
        state.current_boot_id = event.get("boot_id") or event.get("restart_id") or "boot-{}".format(epoch)

        prefix = (state.exporter, state.source_id)
        quarantined: List[Dict[str, Any]] = []
        for key in [key for key in self.active_templates if key[:2] == prefix]:
            template = self.active_templates.pop(key)
            template.status = "quarantined"
            quarantined.append(
                {
                    "template_id": template.template_id,
                    "kind": template.kind,
                    "version": template.version,
                    "epoch": template.epoch,
                    "checksum": template.checksum,
                }
            )

        superseded_record_ids: List[str] = []
        for cache_key, queue in list(self.pending_by_key.items()):
            if cache_key[:2] != prefix:
                continue
            remaining_queue: List[PendingRecord] = []
            for pending in queue:
                pending.result.status = "unparsable"
                pending.result.parse_status = "superseded_by_restart"
                pending.result.issues.append(
                    "Restart boundary at event order {} arrived before template {}.".format(
                        order, pending.cache_key[2]
                    )
                )
                superseded_record_ids.append(pending.result.record_id)
                self._settle_result(pending.result)
                self._mark_stale_finding_superseded(pending.result)
            self.pending_by_key.pop(cache_key, None)

        return {
            "stream": [state.exporter, state.source_id],
            "reason": reason,
            "old_epoch": old_epoch,
            "new_epoch": epoch,
            "boot_id": state.current_boot_id,
            "quarantined_templates": quarantined,
            "superseded_pending_records": superseded_record_ids,
        }

    def _handle_restart(self, event: Dict[str, Any], order: int) -> Dict[str, Any]:
        exporter = str(event.get("exporter", event.get("exporter_address", event.get("host"))))
        if not exporter or exporter == "None":
            raise LifecycleError("restart event is missing Exporter")
        raw_source_id = event.get("source_id", event.get("sourceId"))
        source_id = None if raw_source_id is None else int(raw_source_id)
        sequence, sys_uptime, unix_seconds = _metadata(event)
        restart_id = event.get("restart_id") or event.get("boot_id") or event.get("restart_event_id")

        restart_scope = (exporter, source_id if source_id is not None else "*", restart_id)
        if restart_id and restart_scope in self.handled_restart_ids:
            self._add_recovery(
                "duplicate_restart_ignored",
                "RESTART_DUPLICATE",
                "Duplicate restart identifier {} was ignored.".format(restart_id),
                event,
                order,
                restart_id=restart_id,
            )
            return {"restart_id": restart_id, "duplicate": True}

        generation = self.exporter_generations.get(exporter, 0) + 1
        self.exporter_generations[exporter] = generation
        if restart_id:
            self.handled_restart_ids.add(restart_scope)

        if source_id is None:
            states = [state for state in self.streams.values() if state.exporter == exporter]
        else:
            states = [self._get_stream(exporter, source_id)]

        details = []
        for state in states:
            info = self._quarantine_stream(state, generation, event, order, "restart_event")
            state.last_sequence = sequence
            state.last_sys_uptime = sys_uptime
            state.last_unix_seconds = unix_seconds
            details.append(info)

        self._add_recovery(
            "restart_boundary_established",
            "RESTART_DETECTED",
            "Exporter {} restarted; previous-generation templates are quarantined and new records wait for a current template.".format(
                exporter
            ),
            event,
            order,
            exporter=exporter,
            source_id=source_id,
            boot_epoch=generation,
            restart_id=restart_id,
            streams=details,
            sequence=sequence,
            sys_uptime=sys_uptime,
        )
        self.sequence_events.append(
            {
                "kind": "restart_sequence_reset",
                "event_id": event.get("event_id"),
                "event_order": order,
                "exporter": exporter,
                "source_id": source_id,
                "sequence": sequence,
                "sys_uptime": sys_uptime,
                "boot_epoch": generation,
            }
        )
        return {"restart_id": restart_id, "boot_epoch": generation, "streams": details}

    def _observe_header(
        self,
        state: StreamState,
        sequence: Optional[int],
        sys_uptime: Optional[int],
        unix_seconds: Optional[int],
        event: Dict[str, Any],
        order: int,
    ) -> None:
        if (
            sys_uptime is not None
            and state.last_sys_uptime is not None
            and sys_uptime < state.last_sys_uptime
        ):
            generation = self.exporter_generations.get(state.exporter, 0) + 1
            self.exporter_generations[state.exporter] = generation
            info = self._quarantine_stream(
                state, generation, event, order, "sys_uptime_decrease"
            )
            self._add_recovery(
                "sys_uptime_reset_detected",
                "SYS_UPTIME_RESET",
                "SysUptime decreased from {} to {}; treated as an exporter restart.".format(
                    state.last_sys_uptime, sys_uptime
                ),
                event,
                order,
                stream=[state.exporter, state.source_id],
                details=info,
            )
            self.sequence_events.append(
                {
                    "kind": "sys_uptime_reset",
                    "event_id": event.get("event_id"),
                    "event_order": order,
                    "stream": [state.exporter, state.source_id],
                    "old_sys_uptime": state.last_sys_uptime,
                    "new_sys_uptime": sys_uptime,
                }
            )
            state.last_sys_uptime = sys_uptime
            state.last_sequence = sequence
            state.last_unix_seconds = unix_seconds
            return

        if (
            sequence is not None
            and state.last_sequence is not None
            and sequence < state.last_sequence
        ):
            if _is_uint32_sequence_wrap(state.last_sequence, sequence):
                event_kind = "sequence_wrap"
                code = "SEQUENCE_WRAP"
                message = "Sequence wrapped from {} to {} as a uint32 counter.".format(
                    state.last_sequence, sequence
                )
            else:
                event_kind = "sequence_rollback"
                code = "SEQUENCE_ROLLBACK"
                state.sequence_rollbacks += 1
                message = "Sequence fell back from {} to {}; event is reordered, duplicated, or a reset.".format(
                    state.last_sequence, sequence
                )
                self._add_recovery(
                    "sequence_rollback_observed",
                    code,
                    message,
                    event,
                    order,
                    stream=[state.exporter, state.source_id],
                    previous_sequence=state.last_sequence,
                    sequence=sequence,
                )
            self.sequence_events.append(
                {
                    "kind": event_kind,
                    "event_id": event.get("event_id"),
                    "event_order": order,
                    "stream": [state.exporter, state.source_id],
                    "previous_sequence": state.last_sequence,
                    "sequence": sequence,
                }
            )

        if sequence is not None:
            state.last_sequence = sequence
        if sys_uptime is not None:
            state.last_sys_uptime = sys_uptime
        if unix_seconds is not None:
            state.last_unix_seconds = unix_seconds

    @staticmethod
    def _layout_changes(old: TemplateDefinition, new: TemplateDefinition) -> Dict[str, Any]:
        old_fields = old.data_fields
        new_fields = new.data_fields
        changed: List[Dict[str, Any]] = []
        for index in range(min(len(old_fields), len(new_fields))):
            old_spec = old_fields[index]
            new_spec = new_fields[index]
            differences = {}
            if old_spec.type != new_spec.type:
                differences["type"] = {"old": old_spec.type, "new": new_spec.type}
            if old_spec.length != new_spec.length:
                differences["length"] = {"old": old_spec.length, "new": new_spec.length}
            if old_spec.name != new_spec.name:
                differences["name"] = {"old": old_spec.name, "new": new_spec.name}
            if differences:
                changed.append({"index": index, "old": old_spec.to_dict(), "new": new_spec.to_dict(), "changes": differences})
        return {
            "added_fields": [spec.to_dict() for spec in new_fields[len(old_fields):]],
            "removed_fields": [spec.to_dict() for spec in old_fields[len(new_fields):]],
            "changed_fields": changed,
            "old_record_size": old.record_size,
            "new_record_size": new.record_size,
        }

    def _handle_template(self, event: Dict[str, Any], order: int, forced_kind: str) -> TemplateDefinition:
        exporter, source_id = _identity(event)
        state = self._get_stream(exporter, source_id)
        sequence, sys_uptime, unix_seconds = _metadata(event)
        self._observe_header(state, sequence, sys_uptime, unix_seconds, event, order)

        if event.get("template_id") is None:
            raise LifecycleError("template event {} requires template_id".format(event.get("event_id", order)))
        template_id = int(event["template_id"])
        event_id = event.get("event_id") or "template-{}-{}-{}".format(exporter, source_id, template_id)

        kind = str(event.get("kind") or event.get("template_type") or forced_kind).lower()
        if kind in ("options_template", "options", "option"):
            kind = "options_template"
        else:
            kind = "template"

        try:
            fields = [FieldSpec.from_input(item, "field") for item in (event.get("fields") or [])]
            scope_fields = [
                FieldSpec.from_input(item, "scope")
                for item in (event.get("scope_fields") or event.get("scope") or [])
            ]
        except FieldError as exc:
            raise LifecycleError("invalid template {}: {}".format(template_id, exc)) from exc

        if not fields and not scope_fields:
            raise LifecycleError("template {} contains no fields".format(template_id))

        key = self.cache_key(exporter, source_id, template_id)
        history = self.template_history.setdefault(key, [])
        previous_active = self.active_templates.get(key)
        previous = previous_active or (history[-1] if history else None)
        checksum = TemplateDefinition.compute_checksum(template_id, kind, fields, scope_fields)

        if (
            previous_active is not None
            and previous_active.checksum == checksum
            and previous_active.epoch == state.epoch
        ):
            previous_active.refreshed += 1
            previous_active.event_id = event_id
            previous_active.sequence = sequence
            previous_active.sys_uptime = sys_uptime
            previous_active.received_order = order
            self._add_recovery(
                "template_refreshed",
                "TEMPLATE_REFRESH",
                "Template {} definition unchanged and was refreshed.".format(template_id),
                event,
                order,
                cache_key=list(key),
                version=previous_active.version,
            )
            return previous_active

        version = previous.version + 1 if previous is not None else 1
        if previous_active is not None:
            previous_active.status = "superseded"

        template = TemplateDefinition(
            template_id=template_id,
            fields=fields,
            kind=kind,
            scope_fields=scope_fields,
            epoch=state.epoch,
            version=version,
            status="active",
            event_id=event_id,
            sequence=sequence,
            sys_uptime=sys_uptime,
            received_order=order,
            checksum=checksum,
        )
        self.active_templates[key] = template
        history.append(template)
        was_awaiting_restart_template = state.state == "AWAITING_NEW_TEMPLATE"
        state.state = "TEMPLATE_READY"

        layout_changes = self._layout_changes(previous, template) if previous is not None else None
        reused_across_restart = previous is not None and previous.epoch != template.epoch
        layout_changed = layout_changes is not None and (
            bool(layout_changes["added_fields"])
            or bool(layout_changes["removed_fields"])
            or bool(layout_changes["changed_fields"])
        )

        if layout_changed:
            finding = {
                "kind": "template_overwrite",
                "code": "TEMPLATE_LAYOUT_OVERWRITTEN",
                "severity": "error" if reused_across_restart else "warning",
                "event_id": event_id,
                "event_order": order,
                "exporter": exporter,
                "source_id": source_id,
                "template_id": template_id,
                "reused_template_id_across_restart": reused_across_restart,
                "old_template": previous.to_dict() if previous is not None else None,
                "new_template": template.to_dict(),
                "layout_changes": layout_changes,
                "recovery_action": "Discard the previous definition, activate the new layout, and reparse buffered records.",
            }
            self._add_wrong_template_finding(finding)
            self._add_recovery(
                "template_overwritten",
                "TEMPLATE_OVERWRITTEN",
                "Template ID {} received a changed layout; the old definition was replaced.".format(template_id),
                event,
                order,
                cache_key=list(key),
                old_version=previous.version if previous else None,
                new_version=version,
                layout_changes=layout_changes,
                wrong_template_code=finding["code"],
            )
        elif was_awaiting_restart_template or (
            previous is not None and previous.epoch != template.epoch
        ):
            self._add_recovery(
                "template_activated_after_restart",
                "TEMPLATE_RECOVERED",
                "Current-boot template {} is available; record parsing can recover.".format(template_id),
                event,
                order,
                cache_key=list(key),
                version=version,
                reused_across_restart=reused_across_restart,
            )
        else:
            self._add_recovery(
                "template_cached",
                "TEMPLATE_CACHED",
                "Template {} ({}) cached for Exporter {} Source ID {}.".format(
                    template_id, kind, exporter, source_id
                ),
                event,
                order,
                cache_key=list(key),
                version=version,
            )

        resolved = self._resolve_matching_pending(key, state.epoch, template, event_id, order)
        if resolved:
            resolved_ids = [result.record_id for result in resolved]
            if self.record_mode == "aggregate" and len(resolved_ids) > self.diagnostic_sample_limit:
                recovery_record_ids = resolved_ids[: self.diagnostic_sample_limit]
                record_id_count = len(resolved_ids)
                record_ids_truncated = True
            else:
                recovery_record_ids = resolved_ids
                record_id_count = len(resolved_ids)
                record_ids_truncated = False
            self._add_recovery(
                "late_template_replayed_records",
                "LATE_TEMPLATE_RECOVERY",
                "{} buffered record(s) were decoded after template {} arrived.".format(
                    len(resolved), template_id
                ),
                event,
                order,
                cache_key=list(key),
                template_version=version,
                record_ids=recovery_record_ids,
                record_id_count=record_id_count,
                record_ids_truncated=record_ids_truncated,
            )
        return template

    def _stale_template_finding(
        self,
        result: RecordResult,
        old_template: TemplateDefinition,
        raw: bytes,
    ) -> Dict[str, Any]:
        legacy_parse = decode_record(raw, old_template.data_fields)
        return {
            "kind": "stale_record_misparse_risk",
            "code": "STALE_TEMPLATE_AFTER_RESTART",
            "severity": "error",
            "record_id": result.record_id,
            "event_id": result.event_id,
            "event_order": result.arrival_order,
            "exporter": result.exporter,
            "source_id": result.source_id,
            "template_id": result.template_id,
            "reason": "The record arrived after a restart but the cached template ID belongs to the previous boot epoch; applying that layout would misalign ports and counters.",
            "current_boot_epoch": result.epoch,
            "old_boot_epoch": old_template.epoch,
            "cached_template": old_template.reference_dict(),
            "legacy_field_count": len(legacy_parse.fields),
            "legacy_values": legacy_parse.values,
            "legacy_issues": legacy_parse.issues,
            "safe_action": "Block legacy decoding, buffer the raw record, and wait for a current-generation template.",
            "status": "blocked_pending_new_template",
            "corrected_template": None,
            "corrected_fields": None,
            "corrected_values": None,
        }

    def _apply_template_to_result(
        self,
        result: RecordResult,
        raw: bytes,
        template: TemplateDefinition,
        resolution: str,
        resolved_event_id: Optional[str] = None,
    ) -> None:
        parse = decode_record(raw, template.data_fields)
        result.usable_template = template
        result.fields = [field.to_dict(include_raw=False) for field in parse.fields]
        result.values = parse.values
        result.missing_fields = [spec.to_dict() for spec in parse.missing]
        result.issues = list(parse.issues)
        result.resolution = resolution
        result.resolved_event_id = resolved_event_id
        if parse.missing:
            result.status = "unparsable"
            result.parse_status = "truncated"
        else:
            result.status = "parsed"
            result.parse_status = "complete" if not parse.issues else "complete_with_warnings"
        self._settle_result(result)

    def _attach_correction(self, result: RecordResult) -> None:
        finding = result.stale_finding
        if finding is None:
            return
        if finding.get("kind") == "stale_record_misparse_risk_group":
            if result.status == "parsed":
                finding["recovered_record_count"] += 1
                finding["status"] = "corrected_by_late_template"
                if finding.get("corrected_preview") is None:
                    finding["corrected_preview"] = {
                        "record_id": result.record_id,
                        "template": result.usable_template.reference_dict() if result.usable_template else None,
                        "values": result.values,
                    }
            else:
                finding["unparsable_record_count"] += 1
                finding["status"] = "new_template_but_unparsable"
            return
        finding["status"] = (
            "corrected_by_late_template" if result.status == "parsed" else "new_template_but_unparsable"
        )
        finding["corrected_template"] = (
            result.usable_template.reference_dict() if result.usable_template else None
        )
        finding["corrected_fields"] = result.fields
        finding["corrected_values"] = result.values

    def _mark_stale_finding_superseded(self, result: RecordResult) -> None:
        finding = result.stale_finding
        if finding is None:
            return
        if finding.get("kind") == "stale_record_misparse_risk_group":
            finding["superseded_record_count"] += 1
            finding["status"] = "superseded_by_restart"
            return
        finding["status"] = "superseded_by_restart"

    def _resolve_matching_pending(
        self,
        key: TemplateCacheKey,
        epoch: int,
        template: TemplateDefinition,
        event_id: str,
        order: int,
    ) -> List[RecordResult]:
        resolved: List[RecordResult] = []
        queue = self.pending_by_key.get(key, [])
        if not queue:
            return resolved

        remaining: List[PendingRecord] = []
        for pending in queue:
            if pending.epoch != epoch:
                remaining.append(pending)
                continue

            if not pending.is_payload:
                self._apply_template_to_result(
                    pending.result, pending.raw, template, "late_template", event_id
                )
                self._attach_correction(pending.result)
                self._release_transient_details(pending.result)
                resolved.append(pending.result)
                continue

            chunks = split_fixed_records(pending.raw, template.data_fields)
            if not chunks:
                pending.result.status = "unparsable"
                pending.result.parse_status = "empty_payload"
                pending.result.issues.append("Data FlowSet payload contains no records")
                self._settle_result(pending.result)
                resolved.append(pending.result)
                continue

            first_raw = chunks[0][0]
            pending.result.raw_hex = first_raw.hex()
            self._apply_template_to_result(
                pending.result, first_raw, template, "late_template_payload", event_id
            )
            self._attach_correction(pending.result)
            self._release_transient_details(pending.result)
            resolved.append(pending.result)

            for extra_index, (chunk, _offset, _complete) in enumerate(chunks[1:], start=2):
                extra = RecordResult(
                    record_id="{}:r{:02d}".format(pending.result.record_id, extra_index),
                    event_id=pending.result.event_id,
                    exporter=pending.result.exporter,
                    source_id=pending.result.source_id,
                    template_id=pending.result.template_id,
                    arrival_order=pending.result.arrival_order,
                    suborder=extra_index - 1,
                    raw_hex=chunk.hex(),
                    sequence=pending.result.sequence,
                    sys_uptime=pending.result.sys_uptime,
                    epoch=pending.result.epoch,
                )
                self._store_result(extra)
                self._apply_template_to_result(extra, chunk, template, "late_template_payload", event_id)
                self._release_transient_details(extra)
                resolved.append(extra)

        if remaining:
            self.pending_by_key[key] = remaining
        else:
            self.pending_by_key.pop(key, None)
        return resolved

    def _store_result(self, result: RecordResult) -> None:
        if self.record_mode == "full":
            self.results.append(result)

    def _record_inputs(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        inputs: List[Dict[str, Any]] = []
        if "records" in event and event["records"] is not None:
            records = event["records"]
            if not isinstance(records, list):
                raise LifecycleError("event 'records' must be a list")
            for index, item in enumerate(records):
                if isinstance(item, dict):
                    raw = item.get("data", item.get("record", item.get("hex", item.get("raw"))))
                    record_id = item.get("record_id", item.get("id"))
                else:
                    raw = item
                    record_id = None
                inputs.append({"raw": raw, "record_id": record_id, "is_payload": False, "index": index})
            return inputs

        if "record" in event and event["record"] is not None:
            inputs.append(
                {
                    "raw": event["record"],
                    "record_id": event.get("record_id"),
                    "is_payload": False,
                    "index": 0,
                }
            )
            return inputs

        for payload_key in ("payload", "flow_set_payload", "flowset_payload"):
            if payload_key in event and event[payload_key] is not None:
                inputs.append(
                    {
                        "raw": event[payload_key],
                        "record_id": event.get("record_id"),
                        "is_payload": True,
                        "index": 0,
                    }
                )
                return inputs

        if "data" in event and event["data"] is not None:
            inputs.append(
                {"raw": event["data"], "record_id": event.get("record_id"), "is_payload": False, "index": 0}
            )
            return inputs

        raise LifecycleError("data event {} contains no record bytes".format(event.get("event_id", self.event_count)))

    def _add_record_result(
        self,
        *,
        exporter: str,
        source_id: int,
        template_id: int,
        raw: bytes,
        event_id: Optional[str],
        order: int,
        sequence: Optional[int],
        sys_uptime: Optional[int],
        epoch: int,
        record_id: Optional[str],
        suborder: int,
        is_payload: bool,
    ) -> RecordResult:
        self.record_count += 1
        if not record_id:
            record_id = "record-{:04d}".format(self.record_count)
        result = RecordResult(
            record_id=record_id,
            event_id=event_id,
            exporter=exporter,
            source_id=source_id,
            template_id=template_id,
            arrival_order=order,
            suborder=suborder,
            raw_hex=raw.hex(),
            sequence=sequence,
            sys_uptime=sys_uptime,
            epoch=epoch,
        )
        self._store_result(result)
        key = self.cache_key(exporter, source_id, template_id)
        template = self.active_templates.get(key)

        if template is None:
            result.status = "pending"
            result.parse_status = "awaiting_template"
            self._add_pending(PendingRecord(result, raw, key, epoch, is_payload))
            history = self.template_history.get(key, [])
            old_template = history[-1] if history else None
            if old_template is not None:
                if self.record_mode == "full":
                    finding = self._stale_template_finding(result, old_template, raw)
                    self._add_wrong_template_finding(finding)
                    result.wrong_template_code = finding["code"]
                    result.stale_finding = finding
                else:
                    group_key = (key, epoch, old_template.version)
                    group = self.stale_groups.get(group_key)
                    if group is None:
                        preview = self._stale_template_finding(result, old_template, raw)
                        group = {
                            "kind": "stale_record_misparse_risk_group",
                            "code": "STALE_TEMPLATE_AFTER_RESTART",
                            "severity": "error",
                            "exporter": exporter,
                            "source_id": source_id,
                            "template_id": template_id,
                            "current_boot_epoch": epoch,
                            "old_boot_epoch": old_template.epoch,
                            "cached_template": old_template.reference_dict(),
                            "blocked_record_count": 0,
                            "recovered_record_count": 0,
                            "unparsable_record_count": 0,
                            "superseded_record_count": 0,
                            "sample_record_ids": [],
                            "legacy_preview": {
                                "record_id": preview["record_id"],
                                "legacy_values": preview["legacy_values"],
                                "legacy_issues": preview["legacy_issues"],
                            },
                            "status": "blocked_pending_new_template",
                            "corrected_preview": None,
                        }
                        self.stale_groups[group_key] = group
                        self.wrong_templates.append(group)
                    group["blocked_record_count"] += 1
                    group["sample_record_ids"] = self._bounded_sample_ids(
                        record_id, group["sample_record_ids"]
                    )
                    self.wrong_template_event_count += 1
                    result.wrong_template_code = "STALE_TEMPLATE_AFTER_RESTART"
                    result.stale_finding = group
                self._add_recovery(
                    "stale_template_use_blocked",
                    "STALE_TEMPLATE_BLOCKED",
                    "Record would have used old template v{}; decoding was blocked and bytes were buffered.".format(
                        old_template.version
                    ),
                    {"event_id": event_id},
                    order,
                    record_id=record_id,
                    cache_key=list(key),
                    old_template_version=old_template.version,
                    wrong_template_code="STALE_TEMPLATE_AFTER_RESTART",
                    coalesce_key=("stale_template_blocked", key, epoch, old_template.version),
                )
            else:
                self._add_recovery(
                    "record_buffered_waiting_for_template",
                    "RECORD_BUFFERED",
                    "Record is buffered until template {} is received.".format(template_id),
                    {"event_id": event_id},
                    order,
                    record_id=record_id,
                    cache_key=list(key),
                    coalesce_key=("record_buffered", key, epoch),
                )
            return result

        self._apply_template_to_result(result, raw, template, "immediate")
        if result.status == "unparsable":
            self._add_recovery(
                "malformed_record_rejected",
                "RECORD_UNPARSABLE",
                "Record {} cannot be fully decoded with template v{}.".format(record_id, template.version),
                {"event_id": event_id},
                order,
                record_id=record_id,
                issues=result.issues,
            )
        self._release_transient_details(result)
        return result

    def _handle_data(self, event: Dict[str, Any], order: int) -> List[RecordResult]:
        exporter, source_id = _identity(event)
        state = self._get_stream(exporter, source_id)
        sequence, sys_uptime, _unix = _metadata(event)
        self._observe_header(state, sequence, sys_uptime, _unix, event, order)

        template_id_value = event.get("template_id", event.get("flow_set_id", event.get("template")))
        if template_id_value is None:
            raise LifecycleError("data event {} requires template_id".format(event.get("event_id", order)))
        template_id = int(template_id_value)
        event_id = event.get("event_id") or "data-{}-{}-{}".format(exporter, source_id, template_id)
        key = self.cache_key(exporter, source_id, template_id)
        active_template = self.active_templates.get(key)
        inputs = self._record_inputs(event)

        outputs: List[RecordResult] = []
        for item in inputs:
            raw = coerce_bytes(item["raw"])
            item_index = int(item.get("index", 0))
            base_record_id = item.get("record_id") or "{}-item-{}".format(event_id, item_index + 1)

            if item.get("is_payload") and active_template is not None:
                chunks = split_fixed_records(raw, active_template.data_fields)
                if not chunks:
                    outputs.append(
                        self._add_record_result(
                            exporter=exporter,
                            source_id=source_id,
                            template_id=template_id,
                            raw=b"",
                            event_id=event_id,
                            order=order,
                            sequence=sequence,
                            sys_uptime=sys_uptime,
                            epoch=state.epoch,
                            record_id=base_record_id,
                            suborder=item_index * 1000,
                            is_payload=False,
                        )
                    )
                    continue
                for chunk_index, (chunk, _offset, _complete) in enumerate(chunks):
                    outputs.append(
                        self._add_record_result(
                            exporter=exporter,
                            source_id=source_id,
                            template_id=template_id,
                            raw=chunk,
                            event_id=event_id,
                            order=order,
                            sequence=sequence,
                            sys_uptime=sys_uptime,
                            epoch=state.epoch,
                            record_id="{}:r{:02d}".format(base_record_id, chunk_index + 1),
                            suborder=item_index * 1000 + chunk_index,
                            is_payload=False,
                        )
                    )
                continue

            outputs.append(
                self._add_record_result(
                    exporter=exporter,
                    source_id=source_id,
                    template_id=template_id,
                    raw=raw,
                    event_id=event_id,
                    order=order,
                    sequence=sequence,
                    sys_uptime=sys_uptime,
                    epoch=state.epoch,
                    record_id=item.get("record_id") or event.get("record_id"),
                    suborder=item_index,
                    is_payload=bool(item.get("is_payload")),
                )
            )
        return outputs

    def _handle_datagram(self, event: Dict[str, Any], order: int) -> Dict[str, Any]:
        packet_value = event.get("datagram", event.get("datagram_hex", event.get("packet", event.get("packet_hex"))))
        if packet_value is None:
            raise LifecycleError("datagram event is missing datagram bytes/hex")
        try:
            datagram = parse_datagram(packet_value)
        except WireError as exc:
            raise LifecycleError("invalid NetFlow v9 datagram: {}".format(exc)) from exc

        exporter = event.get("exporter", event.get("exporter_address"))
        if exporter is None:
            raise LifecycleError("datagram event requires Exporter because the wire header has no exporter address")
        exporter = str(exporter)
        source_id_value = event.get("source_id")
        sequence_value = event.get("sequence")
        sys_uptime_value = event.get("sys_uptime")
        unix_seconds_value = event.get("unix_seconds")
        source_id = int(datagram.source_id if source_id_value is None else source_id_value)
        sequence = int(datagram.sequence if sequence_value is None else sequence_value)
        sys_uptime = int(datagram.sys_uptime if sys_uptime_value is None else sys_uptime_value)
        unix_seconds = int(datagram.unix_seconds if unix_seconds_value is None else unix_seconds_value)
        state = self._get_stream(exporter, source_id)
        self._observe_header(state, sequence, sys_uptime, unix_seconds, event, order)

        base_event_id = event.get("event_id") or "datagram-{:04d}".format(order)
        for flow_set_index, flow_set in enumerate(datagram.flowsets):
            common = {
                "exporter": exporter,
                "source_id": source_id,
                "sequence": sequence,
                "sys_uptime": sys_uptime,
                "unix_seconds": unix_seconds,
            }
            if flow_set.flow_set_id in (0, 1):
                for template_index, wire_template in enumerate(flow_set.templates):
                    template_event = dict(common)
                    template_event.update(
                        {
                            "type": "options_template" if flow_set.flow_set_id == 1 else "template",
                            "event_id": "{}:fs{}:t{}".format(base_event_id, flow_set_index, template_index),
                            "template_id": wire_template.template_id,
                            "fields": wire_template.fields,
                            "scope_fields": wire_template.scope_fields,
                        }
                    )
                    self._handle_template(template_event, order, template_event["type"])
            elif flow_set.flow_set_id >= 256:
                data_event = dict(common)
                data_event.update(
                    {
                        "type": "data",
                        "event_id": "{}:fs{}:data".format(base_event_id, flow_set_index),
                        "template_id": flow_set.flow_set_id,
                        "payload": flow_set.payload,
                    }
                )
                self._handle_data(data_event, order)
            else:
                self.event_errors.append(
                    {
                        "event_order": order,
                        "event_id": base_event_id,
                        "flow_set_id": flow_set.flow_set_id,
                        "error": "unsupported reserved FlowSet ID",
                    }
                )

        return {"event_order": order, "datagram": datagram, "flow_sets": len(datagram.flowsets)}

    def finalize(self) -> None:
        if self.finalized:
            return
        unresolved: List[str] = []
        for queue in self.pending_by_key.values():
            for pending in queue:
                result = pending.result
                if result.status != "pending":
                    continue
                result.status = "unparsable"
                result.parse_status = "template_missing"
                result.issues.append("No current-generation template was received before replay ended")
                unresolved.append(result.record_id)
                self._settle_result(result)
        if unresolved:
            if self.record_mode == "aggregate" and len(unresolved) > self.diagnostic_sample_limit:
                unresolved_ids = unresolved[: self.diagnostic_sample_limit]
                unresolved_count = len(unresolved)
                unresolved_truncated = True
            else:
                unresolved_ids = unresolved
                unresolved_count = len(unresolved)
                unresolved_truncated = False
            self._add_recovery(
                "replay_incomplete",
                "RECOVERY_INCOMPLETE",
                "Records still cannot be parsed because no usable template arrived.",
                None,
                self.event_count,
                record_ids=unresolved_ids,
                record_id_count=unresolved_count,
                record_ids_truncated=unresolved_truncated,
            )
        self.finalized = True

    def report(self) -> Dict[str, Any]:
        self.finalize()
        if self.record_mode == "full":
            audit_results = self.results
        else:
            audit_results = self.sample_results + self.error_results
        ordered_results = sorted(
            audit_results, key=lambda result: (result.arrival_order, result.suborder, result.record_id)
        )
        records = [result.to_dict() for result in ordered_results]
        unparsable = [record for record in records if record["status"] != "parsed"]
        statistics = self.statistics.to_dict()

        templates: Dict[str, Any] = {}
        for key, history in self.template_history.items():
            key_text = "{}|{}|{}".format(key[0], key[1], key[2])
            active = self.active_templates.get(key)
            templates[key_text] = {
                "active": active.to_dict() if active is not None else None,
                "history": [template.to_dict() for template in history],
            }

        stream_states = {
            "{}|{}".format(state.exporter, state.source_id): state.to_dict()
            for state in self.streams.values()
        }
        return {
            "schema": "netflow-v9-template-lifecycle-report/1.0",
            "summary": {
                "events_processed": self.event_count,
                "records_total": self.statistics.record_total,
                "records_parsed": self.statistics.records_parsed,
                "records_unparsable": self.statistics.records_unparsable,
                "records_attributed": self.statistics.records_parsed,
                "records_unattributed": self.statistics.records_unparsable,
                "attribution_rate": statistics["attribution"]["attribution_rate"],
                "wrong_template_findings": self.wrong_template_event_count,
                "wrong_template_diagnostic_groups": len(self.wrong_templates),
                "recovery_steps": len(self.recovery_order),
                "recovery_occurrences": self.recovery_sequence,
                "sequence_events": len(self.sequence_events),
                "event_errors": len(self.event_errors),
                "restarts": sum(state.restart_count for state in self.streams.values()),
            },
            "records": records,
            "unparsable_records": unparsable,
            "unattributed_records": unparsable,
            "record_retention": {
                "mode": self.record_mode,
                "retained_record_details": len(records),
                "parsed_sample_limit": self.sample_limit,
                "all_unparsable_retained": True,
                "complete_record_details": self.record_mode == "full",
                "diagnostic_sample_limit": self.diagnostic_sample_limit,
            },
            "statistics": statistics,
            "wrong_templates": self.wrong_templates,
            "recovery_order": self.recovery_order,
            "sequence_events": self.sequence_events,
            "templates": templates,
            "stream_states": stream_states,
            "event_errors": self.event_errors,
        }


def process_event_stream(
    events: Any,
    processor: Optional[LifecycleProcessor] = None,
    strict: bool = False,
    record_mode: str = "full",
    sample_limit: int = 0,
    diagnostic_sample_limit: int = 100,
) -> Dict[str, Any]:
    active_processor = processor or LifecycleProcessor(
        record_mode=record_mode,
        sample_limit=sample_limit,
        diagnostic_sample_limit=diagnostic_sample_limit,
    )
    for index, event in enumerate(events):
        try:
            active_processor.process_event(event)
        except (LifecycleError, ValueError, KeyError, TypeError) as exc:
            active_processor.event_errors.append(
                {
                    "index": index,
                    "event_id": event.get("event_id") if isinstance(event, dict) else None,
                    "error": str(exc),
                }
            )
            if strict:
                raise
    active_processor.finalize()
    return active_processor.report()


def process_events(
    events: List[Dict[str, Any]],
    processor: Optional[LifecycleProcessor] = None,
    strict: bool = False,
    record_mode: str = "full",
    sample_limit: int = 0,
    diagnostic_sample_limit: int = 100,
) -> Dict[str, Any]:
    """Process an event list and return the final JSON-serializable report."""
    return process_event_stream(
        events,
        processor=processor,
        strict=strict,
        record_mode=record_mode,
        sample_limit=sample_limit,
        diagnostic_sample_limit=diagnostic_sample_limit,
    )
