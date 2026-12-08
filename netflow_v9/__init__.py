"""Offline NetFlow v9 template lifecycle and record parsing state machine.

The package only uses the Python 3.8 standard library.  All packets and
events handled by the tests and sample replay are local/offline data.
"""

from .event_io import load_events
from .fields import FIELD_NAMES, FieldSpec, coerce_bytes, decode_record
from .state_machine import (
    LifecycleError,
    LifecycleProcessor,
    TemplateDefinition,
    process_events,
    process_event_stream,
)
from .wire import (
    build_data_flowset,
    build_datagram,
    build_template_flowset,
    parse_datagram,
)

__version__ = "1.0.0"

__all__ = [
    "FIELD_NAMES",
    "FieldSpec",
    "LifecycleError",
    "LifecycleProcessor",
    "TemplateDefinition",
    "build_data_flowset",
    "build_datagram",
    "build_template_flowset",
    "coerce_bytes",
    "decode_record",
    "load_events",
    "parse_datagram",
    "process_events",
    "process_event_stream",
]
