"""OpenVAS MCP server — tool definitions."""

from __future__ import annotations

import asyncio
import datetime
import logging
import math
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any, NamedTuple, TypeVar

from gvm.errors import GvmError, GvmResponseError, GvmServerError
from mcp.server.mcpserver import Context, MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .auth import ClientIdentity, get_current_client
from .config import cfg
from .gvm_client import gmp_session
from .policy import get_policy

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

# MCPServer takes no host/port: the bind address belongs to the transport, and
# is passed to sse_app()/streamable_http_app() and uvicorn in __main__.py.
mcp = MCPServer("openvas")

KNOWN_TOOLS: frozenset[str] = frozenset(
    {
        "create_target",
        "delete_target",
        "delete_task",
        "start_scan",
        "start_task",
        "stop_scan",
        "resume_scan",
        "get_scan_status",
        "get_system_info",
        "fetch_scan_results",
        "get_report",
        "list_reports",
        "list_scan_configs",
        "list_scanners",
        "list_targets",
        "list_tasks",
    }
)

# Serialises the check-and-start sequence in start_scan, start_task and resume_scan
# to prevent a TOCTOU race where concurrent callers all observe active < max_scans
# and all proceed. Process-local: it does not serialise across replicas, nor
# against scans started outside MCP. delete_task takes it too, so that it does not
# delete a task that is being started.
_scan_start_lock = asyncio.Lock()


@mcp.custom_route("/health", methods=["GET"])
async def health_check(request: Request) -> Response:  # pragma: no cover
    return JSONResponse({"status": "ok"})


_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

_MAX_FILTER_LEN = 1000


# GMP filter keywords, grouped by the value grammar gvmd expects. Every entry was
# verified against a live gvmd: a keyword outside this set is dropped from the filter
# without any error, which *widens* the result set, so unknown keywords are rejected at
# the boundary rather than passed through. Notably rejected because gvmd ignores them
# for tasks: progress, permission, alterable, in_use, observers, config, scanner,
# average_duration, overrides, notes, levels, timezone.
# Reports support a different set (see _REPORT_FILTER_COLUMNS).
class _FilterColumns(NamedTuple):
    """The columns gvmd filters one entity type by, grouped by value grammar."""

    text: frozenset[str]
    numeric: frozenset[str]
    date: frozenset[str]

    @property
    def all(self) -> frozenset[str]:
        return self.text | self.numeric | self.date


_TASK_FILTER_COLUMNS = _FilterColumns(
    text=frozenset(
        {
            "uuid",
            "name",
            "comment",
            "status",
            "trend",
            "schedule",
            "owner",
            "hosts",
            "usage_type",
            "tag",
            "target",
            "threat",
        }
    ),
    numeric=frozenset(
        {
            "total",
            "severity",
            "false_positive",
            "log",
            "low",
            "medium",
            "high",
            "result_hosts",
            "fp_per_host",
        }
    ),
    date=frozenset({"last", "created", "modified", "next_due"}),
)

# Verified the same way. gvmd ignores these for reports although it honours them for
# tasks: comment, trend, schedule, usage_type, target, threat, total, last.
_REPORT_FILTER_COLUMNS = _FilterColumns(
    text=frozenset({"uuid", "name", "status", "owner", "task", "task_id", "tag"}),
    numeric=frozenset(
        {
            "severity",
            "false_positive",
            "log",
            "low",
            "medium",
            "high",
            "critical",
            "hosts",
            "result_hosts",
            "fp_per_host",
        }
    ),
    date=frozenset({"date", "created", "modified", "scan_start", "scan_end"}),
)

# Paging/sorting keywords: not columns, but honoured by gvmd.
_FILTER_INTEGER_CONTROLS = frozenset({"rows", "first", "min_qod"})
_FILTER_SORT_CONTROLS = frozenset({"sort", "sort-reverse"})
_FILTER_CONTROLS = _FILTER_INTEGER_CONTROLS | _FILTER_SORT_CONTROLS | {"apply_overrides"}

# Boolean operators. GMP ORs adjacent terms by default, so "and" is significant.
_FILTER_BOOLEANS = frozenset({"and", "or", "not"})

_FILTER_TERM_RE = re.compile(r"^(?P<keyword>[A-Za-z_][A-Za-z0-9_-]*)(?P<op>!?[=~<>])(?P<value>.*)$")
_FILTER_INTEGER_RE = re.compile(r"^[+-]?\d+$")
_FILTER_NUMBER_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)$")
# Absolute dates: 2026-08-01 or 2026-08-01T14:30[:00]. The shape is matched here and
# the calendar/clock values are range-checked in _filter_date_error, because gvmd
# evaluates an out-of-range date such as 2026-13-01 against a nonsense value instead of
# rejecting it. datetime.fromisoformat is not used for the shape: from Python 3.11 it
# accepts compact forms (20260801, 2026-W31) that gvmd reads differently.
#
# A trailing Z or UTC offset is matched only so it can be rejected with a specific
# message: gvmd parses the term but discards the offset and reads the wall-clock part
# in its own timezone, so 14:30Z and 14:30+05:00 select the same rows as 14:30.
_FILTER_DATE_ABS_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})"
    r"(?:[T ](?P<hour>\d{2}):(?P<minute>\d{2})(?::(?P<second>\d{2}))?"
    r"(?P<offset>Z|[+-]\d{2}:?\d{2})?)?$"
)
# Relative offsets (-30d) — see _RELATIVE_UNITS_HELP.
_FILTER_DATE_REL_RE = re.compile(r"^[+-]?\d+[smhdwMy]$")

_RELATIVE_UNITS_HELP = (
    "relative units are s=seconds, m=minutes, h=hours, d=days, w=weeks, M=months, "
    "y=years — note that m is minutes and M is months"
)

# Task states GVM refuses to start from. A denylist rather than an allowlist of
# startable states, so a status a future gvmd adds falls through to GVM, which
# is authoritative either way.
_ACTIVE_TASK_STATES = frozenset({"Requested", "Queued", "Running", "Stop Requested", "Processing"})

# Task states with no scan to stop. gvmd answers a stop in these states with a plain
# 200, as if a scan had been stopped. Also a denylist, so any other status falls
# through to GVM; "Stop Requested" is left out so a stuck stop can be retried.
_NOT_RUNNING_TASK_STATES = frozenset({"New", "Done", "Stopped", "Interrupted"})

# The only task states gvmd resumes from.
_RESUMABLE_TASK_STATES = frozenset({"Stopped", "Interrupted"})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _elem_text(elem: ET.Element | None, tag: str, default: str = "") -> str:
    if elem is None:
        return default
    child = elem.find(tag)
    return (child.text or default) if child is not None else default


def _elem_attr(elem: ET.Element | None, tag: str, attr: str, default: str = "") -> str:
    if elem is None:
        return default
    child = elem.find(tag)
    return child.get(attr, default) if child is not None else default


def _elem_int(elem: ET.Element | None, tag: str) -> int | None:
    """Return a child element's text as an int, or None if absent or unparseable."""
    try:
        return int(_elem_text(elem, tag).strip())
    except (TypeError, ValueError):
        return None


def _elem_float(elem: ET.Element | None, tag: str) -> float | None:
    """Return a child element's text as a float, or None if absent or not a finite number."""
    try:
        value = float(_elem_text(elem, tag).strip())
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _task_to_dict(task: ET.Element, host_count: int | None = None) -> dict[str, Any]:
    """Flatten a GMP <task> element.

    severity and last_report_date come from the task's last report — gvmd sends no
    task-level severity. host_count is supplied by the caller from the task's target
    (see _fetch_target_host_counts); None anywhere means "unresolved", never zero.
    """
    last_report_elem = task.find("last_report/report")
    target_elem = task.find("target")
    return {
        "id": task.get("id", ""),
        "name": _elem_text(task, "name"),
        "status": _elem_text(task, "status"),
        "progress": _elem_text(task, "progress"),
        "last_report": last_report_elem.get("id", "") if last_report_elem is not None else "",
        "last_report_date": _elem_text(last_report_elem, "timestamp"),
        "severity": _elem_float(last_report_elem, "severity"),
        "report_count": _elem_int(task, "report_count"),
        "finished_report_count": _elem_int(task, "report_count/finished"),
        "trend": _elem_text(task, "trend"),
        "target_id": target_elem.get("id", "") if target_elem is not None else "",
        "target_name": _elem_text(target_elem, "name"),
        "host_count": host_count,
    }


def _target_to_dict(target: ET.Element) -> dict[str, Any]:
    return {
        "id": target.get("id", ""),
        "name": _elem_text(target, "name"),
        "hosts": _elem_text(target, "hosts"),
        "exclude_hosts": _elem_text(target, "exclude_hosts"),
        # gvmd computes max_hosts itself (CIDR ranges expanded); the bridge does not
        # re-implement that arithmetic.
        "host_count": _elem_int(target, "max_hosts"),
        "port_list": target.findtext("port_list/name", ""),
    }


def _scan_config_to_dict(config: ET.Element) -> dict[str, Any]:
    """Flatten a GMP <config> element. None means gvmd did not report the value."""
    predefined = _elem_int(config, "predefined")
    # gvmd reads <predefined> from the wrong column and always sends 0. It makes
    # exactly the predefined configs unwritable, so <writable> gives the real value.
    if _elem_int(config, "writable") == 0:
        predefined = 1
    return {
        "id": config.get("id", ""),
        "name": _elem_text(config, "name"),
        "comment": _elem_text(config, "comment"),
        "predefined": None if predefined is None else predefined != 0,
        "family_count": _elem_int(config, "family_count"),
        "nvt_count": _elem_int(config, "nvt_count"),
    }


# GMP scanner type codes. Type 1 (OSP) was removed from GMP.
_SCANNER_TYPE_NAMES = {2: "openvas", 3: "cve", 5: "greenbone_sensor", 6: "openvasd"}


def _scanner_to_dict(scanner: ET.Element) -> dict[str, Any]:
    """Flatten a GMP <scanner> element.

    The scanner's host, port and credential are left out: they describe GVM's own
    infrastructure (the host may be a socket path) and start_scan does not need them.
    """
    scanner_type = _elem_int(scanner, "type")
    return {
        "id": scanner.get("id", ""),
        "name": _elem_text(scanner, "name"),
        "comment": _elem_text(scanner, "comment"),
        "type": scanner_type,
        "type_name": "" if scanner_type is None else _SCANNER_TYPE_NAMES.get(scanner_type, ""),
    }


def _elem_flag(elem: ET.Element, tag: str) -> bool | None:
    """Return a child element's 0/1 text as a bool, or None if it is anything else."""
    value = _elem_int(elem, tag)
    return bool(value) if value in (0, 1) else None


def _feed_to_dict(feed: ET.Element) -> dict[str, Any]:
    """Flatten a GMP <feed> element. syncing is None when gvmd could not get the status."""
    syncing = feed.find("currently_syncing") is not None
    unknown = not syncing and feed.find("sync_not_available") is not None
    return {
        "type": _elem_text(feed, "type"),
        "name": _elem_text(feed, "name"),
        "version": _elem_text(feed, "version"),
        "syncing": None if unknown else syncing,
        "status_error": _elem_text(feed.find("sync_not_available"), "error"),
    }


_SEVERITY_LEVELS = ("critical", "high", "medium", "low", "log", "false_positive")


def _report_to_dict(report: ET.Element) -> dict[str, Any]:
    """Flatten the metadata of a GMP <report> element. None means gvmd did not report it.

    gvmd nests the scan's own <report> in an outer one. The "filtered" figures are used
    because they leave out low-confidence results, as last_report's severity does.
    """
    scan = report.find("report")
    task = report.find("task")
    counts = scan.find("result_count") if scan is not None else None
    target = scan.find("task/target") if scan is not None else None
    return {
        "id": report.get("id", ""),
        "task_id": task.get("id", "") if task is not None else "",
        "task_name": _elem_text(task, "name"),
        "target_id": target.get("id", "") if target is not None else "",
        "target_name": _elem_text(target, "name"),
        "status": _elem_text(scan, "scan_run_status"),
        "created": _elem_text(report, "creation_time"),
        "scan_start": _elem_text(scan, "scan_start"),
        "scan_end": _elem_text(scan, "scan_end"),
        "host_count": _elem_int(scan, "hosts/count"),
        "severity": _elem_float(scan, "severity/filtered"),
        "result_count": _elem_int(counts, "filtered"),
        "total_result_count": _elem_int(counts, "full"),
        "severity_counts": {
            level: _elem_int(counts, f"{level}/filtered") for level in _SEVERITY_LEVELS
        },
    }


def _results_to_dicts(response: ET.Element, min_severity: float) -> list[dict[str, Any]]:
    """Flatten the results of a get_reports response, most severe first."""
    results: list[dict[str, Any]] = []
    for result in response.findall(".//result"):
        severity = _elem_float(result, "severity") or 0.0
        if severity < min_severity:
            continue
        results.append(
            {
                "id": result.get("id", ""),
                "name": _elem_text(result, "name"),
                "host": result.findtext("host/ip") or result.findtext("host") or "",
                "port": result.findtext("port") or "",
                "severity": severity,
                "threat": _elem_text(result, "threat"),
                "qod": _elem_int(result, "qod/value"),
                "description": _elem_text(result, "description"),
                "cve": [ref.get("id", "") for ref in result.findall(".//ref[@type='cve']")],
            }
        )
    results.sort(key=lambda r: r["severity"], reverse=True)
    return results


def _fetch_targets(gmp: Any, needed: set[str] | None = None) -> dict[str, ET.Element]:
    """Map target UUIDs to <target> elements, paging past gvmd's row cap.

    gvmd clamps rows=-1 to the account's Max Rows Per Page (1000 by default), so
    pages are requested until <target_count><filtered> is reached. The loop never
    waits for an empty page: gvmd answers a first= beyond the end by silently
    restarting at first=1, so it also stops if <targets start> is not the offset
    that was asked for.

    With `needed`, paging stops as soon as every UUID in it has been seen; None
    asks for every target. Either way at most cfg.target_max_pages pages are read
    (0 = no limit), so a large estate costs a bounded number of GMP calls; a
    target past the cap is simply absent, and a warning is logged. A caller that
    must see every target has to set the cap to 0.
    """
    targets: dict[str, ET.Element] = {}
    if needed is not None and not needed:
        return targets
    cap = cfg.target_max_pages
    first = 1
    pages = 0
    while True:
        response = gmp.get_targets(filter_string=f"rows=-1 first={first}")
        pages += 1
        page = response.findall("target")
        targets.update((t.get("id", ""), t) for t in page)
        total = _elem_int(response, "target_count/filtered")
        start = _elem_attr(response, "targets", "start")
        if not page or total is None or start not in ("", str(first)):
            return targets
        first += len(page)
        if first > total:
            return targets
        if needed is not None and needed <= targets.keys():
            return targets
        if cap > 0 and pages >= cap:
            extra: dict[str, Any] = {"cap": cap, "resolved": len(targets), "total": total}
            if needed is not None:
                extra["unresolved"] = len(needed - targets.keys())
            logger.warning("target paging capped", extra=extra)
            return targets


def _fetch_target_host_counts(gmp: Any, needed: set[str] | None = None) -> dict[str, int | None]:
    """Map target UUIDs to host counts, for joining onto tasks. See _fetch_targets."""
    return {tid: _elem_int(t, "max_hosts") for tid, t in _fetch_targets(gmp, needed).items()}


def _err(code: str, message: str) -> dict[str, Any]:
    """Return a structured error dict."""
    return {"error": True, "code": code, "message": message}


def _sanitize_os_error(e: OSError) -> str:
    """Return a generic connection error message, omitting socket paths and fs details."""
    return f"Could not connect to GVM: [{e.errno}] {e.strerror}"


def _validate_uuid(value: str, field_name: str) -> dict[str, Any] | None:
    """Return an error dict if value is not a valid UUID, else None."""
    if not _UUID_RE.fullmatch(value):
        return _err("validation_error", f"{field_name} must be a valid UUID, got: {value!r}")
    return None


def _validate_min_severity(value: float) -> dict[str, Any] | None:
    if not (0.0 <= value <= 10.0):
        return _err("validation_error", f"min_severity must be between 0.0 and 10.0, got {value}")
    return None


def _severity_filter(min_severity: float) -> str:
    """Return the GMP filter term for results of at least min_severity.

    GMP has no ">=". Scores have one decimal, so the minimum is rounded up to one before
    going just below it; otherwise gvmd would count results that the minimum excludes.
    """
    return f"severity>{math.ceil(round(min_severity * 10, 6)) / 10 - 0.001:.3f}"


def _validate_name(value: str, field_name: str = "name") -> dict[str, Any] | None:
    if not value.strip():
        return _err("validation_error", f"{field_name} must not be empty")
    if len(value) > 255:
        return _err("validation_error", f"{field_name} must be 255 characters or fewer")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return _err("validation_error", f"{field_name} must not contain control characters")
    return None


def _split_filter_terms(value: str) -> list[str] | None:
    """Split a filter into whitespace-separated terms, honouring double quotes.

    Returns None if a double quote is left open.
    """
    terms: list[str] = []
    current: list[str] = []
    in_quotes = False
    for char in value:
        if char == '"':
            in_quotes = not in_quotes
        elif char.isspace() and not in_quotes:
            if current:
                terms.append("".join(current))
                current = []
        else:
            current.append(char)
    if in_quotes:
        return None
    if current:
        terms.append("".join(current))
    return terms


def _filter_date_error(value: str) -> str | None:
    """Return why value is not a usable date for gvmd, or None if it is."""
    if _FILTER_DATE_REL_RE.match(value):
        return None
    match = _FILTER_DATE_ABS_RE.match(value)
    invalid = (
        f"needs a valid date, got {value!r}. Use an absolute date (2026-08-01, "
        f"2026-08-01T14:30) or a relative offset (-30d); {_RELATIVE_UNITS_HELP}"
    )
    if match is None:
        return invalid
    try:
        datetime.date(int(match["year"]), int(match["month"]), int(match["day"]))
        if match["hour"] is not None:
            datetime.time(int(match["hour"]), int(match["minute"]), int(match["second"] or 0))
    except ValueError:
        return invalid
    if match["offset"] is not None:
        return (
            f"value {value!r} carries a UTC offset, which GVM ignores — it reads the "
            f"wall-clock part in its own timezone, so the filter would select different "
            f"rows than the offset implies. Drop the offset "
            f"({value[: match.start('offset')]!r}) or use a relative offset (-30d)"
        )
    return None


def _validate_filter_term(
    term: str, field_name: str, columns: _FilterColumns
) -> dict[str, Any] | None:
    """Validate one filter term, or None if it is acceptable."""
    if term.lower() in _FILTER_BOOLEANS:
        return None
    match = _FILTER_TERM_RE.match(term)
    if match is None:
        # A bare word is a free-text search across the entity's text columns.
        return None

    keyword = match["keyword"]
    value = match["value"]
    keywords = columns.all | _FILTER_CONTROLS
    if keyword not in keywords:
        return _err(
            "validation_error",
            f"{field_name}: unsupported keyword {keyword!r} in term {term!r} — GVM would "
            f"silently ignore it and return a wider result set. "
            f"Supported keywords: {', '.join(sorted(keywords))}",
        )
    if keyword in columns.date and (reason := _filter_date_error(value)):
        return _err("validation_error", f"{field_name}: {keyword!r} {reason}")
    if keyword in _FILTER_INTEGER_CONTROLS and not _FILTER_INTEGER_RE.match(value):
        return _err(
            "validation_error", f"{field_name}: {keyword!r} needs a whole number, got {value!r}"
        )
    if keyword == "min_qod" and not 0 <= int(value) <= 100:
        return _err(
            "validation_error", f"{field_name}: 'min_qod' must be between 0 and 100, got {value!r}"
        )
    if keyword in columns.numeric and not _FILTER_NUMBER_RE.match(value):
        return _err("validation_error", f"{field_name}: {keyword!r} needs a number, got {value!r}")
    if keyword == "apply_overrides" and value not in ("0", "1"):
        return _err(
            "validation_error", f"{field_name}: 'apply_overrides' must be 0 or 1, got {value!r}"
        )
    if keyword in _FILTER_SORT_CONTROLS and value not in columns.all:
        return _err(
            "validation_error",
            f"{field_name}: cannot sort by {value!r}. "
            f"Sortable columns: {', '.join(sorted(columns.all))}",
        )
    return None


def _validate_filter(
    value: str,
    field_name: str = "filter_string",
    columns: _FilterColumns = _TASK_FILTER_COLUMNS,
) -> dict[str, Any] | None:
    """Validate a GMP filter term.

    The value is not escaped here: python-gvm sets it as an XML attribute, which
    ElementTree escapes on serialisation.

    Keywords and values are checked because gvmd discards a term it cannot parse
    without reporting an error — the caller would get a silently wider result set and
    no way to tell. Set MCP_FILTER_VALIDATION=warn to log rejections and pass the
    filter through unchanged instead (escape hatch for a gvmd whose filter columns
    differ from the ones this allowlist was verified against).
    """
    if len(value) > _MAX_FILTER_LEN:
        return _err(
            "validation_error", f"{field_name} must be {_MAX_FILTER_LEN} characters or fewer"
        )
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return _err("validation_error", f"{field_name} must not contain control characters")

    terms = _split_filter_terms(value)
    if terms is None:
        return _err("validation_error", f"{field_name} has an unbalanced double quote")
    for term in terms:
        err = _validate_filter_term(term, field_name, columns)
        if err is None:
            continue
        if cfg.mcp_filter_validation == "warn":
            logger.warning(
                "filter term rejected but passed through (MCP_FILTER_VALIDATION=warn)",
                extra={"term": term, "reason": err["message"]},
            )
            continue
        return err
    return None


def _split_hosts(hosts: str) -> list[str]:
    """Split a GVM host list, which may be separated by commas or newlines."""
    return [h.strip() for h in re.split(r"[,\r\n]", hosts) if h.strip()]


def _launch_host_error(
    gmp: Any, identity: ClientIdentity | None, tool: str, target_id: str
) -> dict[str, Any] | None:
    """Return a forbidden error unless policy allows every host of the target.

    A target may predate the policy or come from outside MCP, so the check made by
    create_target is not enough. Fails closed: a target with no readable hosts is
    denied. The denied hosts are logged but not returned, because the caller supplied
    only a UUID and may not know them.
    """
    policy = get_policy()
    if not policy.restricts_hosts(identity):
        return None
    hosts: list[str] = []
    if target_id:
        hosts = _split_hosts(_elem_text(gmp.get_target(target_id).find("target"), "hosts"))
    denied = [h for h in hosts if not policy.is_host_allowed(h, identity)]
    if hosts and not denied:
        return None
    logger.warning(
        "host denied by policy",
        extra={
            "tool": tool,
            "target_id": target_id,
            "denied": denied,
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    return _err("forbidden", "The scan target is not permitted by policy")


def _concurrency_error(
    gmp: Any, identity: ClientIdentity | None, tool: str
) -> dict[str, Any] | None:
    """Return a rate_limited error if the GVM-global active-scan limit is reached.

    Called from inside the worker thread, under _scan_start_lock.
    """
    max_scans = get_policy().max_concurrent_scans(identity)
    if max_scans <= 0:
        return None
    running_resp = gmp.get_tasks(filter_string="status=Running")
    if len(running_resp.findall("task")) < max_scans:
        return None
    logger.warning("concurrent scan limit reached", extra={"tool": tool, "limit": max_scans})
    return _err(
        "rate_limited",
        f"Maximum concurrent scans ({max_scans}) reached "
        f"(this is a GVM-global count, not limited to this MCP session)",
    )


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
async def list_targets() -> list[dict[str, Any]] | dict[str, Any]:
    """Return all scan targets defined in OpenVAS."""
    identity = get_current_client()
    if not get_policy().is_tool_allowed("list_targets", identity):
        logger.warning(
            "operation denied",
            extra={
                "tool": "list_targets",
                "client_id": identity.client_id if identity else "stdio",
            },
        )
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={"tool": "list_targets", "client_id": identity.client_id if identity else "stdio"},
    )

    def _call():
        with gmp_session() as gmp:
            return _fetch_targets(gmp)

    try:
        targets = await asyncio.to_thread(_call)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "list_targets", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "list_targets", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "list_targets", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "list_targets", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))
    result = [_target_to_dict(t) for t in targets.values()]
    logger.info(
        "tool completed",
        extra={
            "tool": "list_targets",
            "status": "ok",
            "count": len(result),
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    return result


async def _under_scan_lock(call: Callable[[], _T]) -> _T:
    """Run a blocking call in a thread, holding _scan_start_lock until the thread ends.

    Cancelling the caller does not stop the thread, so an "async with" would release the
    lock while GVM is still being changed. A caller cancelled before it gets the lock
    runs nothing.
    """
    await _scan_start_lock.acquire()
    worker = asyncio.ensure_future(asyncio.to_thread(call))
    worker.add_done_callback(lambda _: _scan_start_lock.release())
    return await asyncio.shield(worker)


async def _run_gvm(
    tool: str,
    fetch: Callable[[Any], _T],
    params: dict[str, Any] | None = None,
    invalid: dict[str, Any] | None = None,
    hold_scan_lock: bool = False,
) -> _T | dict[str, Any]:
    """Authorize a client and run its GMP calls, mapping failures to error dicts.

    params are the client's arguments, for the log. invalid is the error found when
    validating them; it is returned only once the client is known to be allowed.
    hold_scan_lock keeps scans from being launched meanwhile.
    """
    identity = get_current_client()
    client_id = identity.client_id if identity else "stdio"
    if not get_policy().is_tool_allowed(tool, identity):
        logger.warning("operation denied", extra={"tool": tool, "client_id": client_id})
        return _err("forbidden", "Operation not permitted")
    invoked: dict[str, Any] = {"tool": tool, "client_id": client_id}
    if params is not None:
        invoked["params"] = params
    logger.info("tool invoked", extra=invoked)
    if invalid:
        return invalid

    def _call() -> _T:
        with gmp_session() as gmp:
            return fetch(gmp)

    try:
        if hold_scan_lock:
            result = await _under_scan_lock(_call)
        else:
            result = await asyncio.to_thread(_call)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": tool, "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": tool, "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": tool, "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": tool, "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))
    if isinstance(result, dict) and result.get("error"):
        return result
    extra: dict[str, Any] = {"tool": tool, "status": "ok", "client_id": client_id}
    if isinstance(result, list):
        extra["count"] = len(result)
    logger.info("tool completed", extra=extra)
    return result


async def _list_resources(
    tool: str,
    fetch: Callable[[Any], ET.Element],
    tag: str,
    to_dict: Callable[[ET.Element], dict[str, Any]],
) -> list[dict[str, Any]] | dict[str, Any]:
    """Authorize, fetch and normalize a read-only GMP listing that takes no parameters."""
    return await _run_gvm(tool, lambda gmp: [to_dict(elem) for elem in fetch(gmp).findall(tag)])


@mcp.tool()
async def list_scan_configs() -> list[dict[str, Any]] | dict[str, Any]:
    """Return the scan configurations available on this GVM.

    Pass an id as scan_config_id to start_scan. An empty list usually means GVM has
    not finished syncing its feed; start_scan cannot work until a config exists.
    A null predefined, family_count or nvt_count means GVM did not report it.
    """
    # rows=-1: without it gvmd returns only its short default page.
    return await _list_resources(
        "list_scan_configs",
        lambda gmp: gmp.get_scan_configs(filter_string="rows=-1"),
        "config",
        _scan_config_to_dict,
    )


@mcp.tool()
async def list_scanners() -> list[dict[str, Any]] | dict[str, Any]:
    """Return the scanners available on this GVM.

    Pass an id as scanner_id to start_scan. type is GVM's numeric scanner type and
    type_name its label: openvas, cve, greenbone_sensor or openvasd, or empty if the
    type is not recognised.
    """
    # rows=-1: without it gvmd returns only its short default page.
    return await _list_resources(
        "list_scanners",
        lambda gmp: gmp.get_scanners(filter_string="rows=-1"),
        "scanner",
        _scanner_to_dict,
    )


@mcp.tool()
async def get_system_info() -> dict[str, Any]:
    """Return the GMP protocol version and the status of GVM's feeds.

    Use it to find out why scan configs are missing or a scan cannot start.
    gmp_version is the protocol version, not gvmd's own version, which GMP does not
    report. feed_resources_access is false when this server's GVM account cannot see
    the scan configs that come from the feed. A null flag means GVM did not report it.

    In feeds, type is NVT, SCAP, CERT or GVMD_DATA. NVT is always listed; another type
    is absent when GVM cannot read that feed. syncing is true while a feed update runs,
    and null when GVM could not get the feed's status. status_error then says why, for
    example because the scanner is still starting.
    version is the feed release GVM has; its data may still be loading.
    """

    def _fetch(gmp: Any) -> dict[str, Any]:
        version = gmp.get_version()
        feeds = gmp.get_feeds()
        return {
            "gmp_version": _elem_text(version, "version"),
            "feed_owner_set": _elem_flag(feeds, "feed_owner_set"),
            "feed_resources_access": _elem_flag(feeds, "feed_resources_access"),
            "feeds": [_feed_to_dict(feed) for feed in feeds.findall("feed")],
        }

    return await _run_gvm("get_system_info", _fetch)


@mcp.tool()
async def create_target(name: str, hosts: str, port_list_id: str = "") -> dict[str, Any]:
    """Create a scan target.

    Args:
        name: Human-readable name for the target.
        hosts: Comma-separated hostnames/IPs or CIDR ranges (e.g. "192.168.1.0/24").
        port_list_id: UUID of the port list to use. Defaults to "All TCP and Nmap top 100 UDP".
    """
    identity = get_current_client()
    if not get_policy().is_tool_allowed("create_target", identity):
        logger.warning(
            "operation denied",
            extra={
                "tool": "create_target",
                "client_id": identity.client_id if identity else "stdio",
            },
        )
        return _err("forbidden", "Operation not permitted")
    if err := _validate_name(name):
        return err
    if not hosts.strip():
        return _err("validation_error", "hosts must not be empty")
    if port_list_id and (err := _validate_uuid(port_list_id, "port_list_id")):
        return err

    host_list = _split_hosts(hosts)
    logger.info(
        "tool invoked",
        extra={
            "tool": "create_target",
            "params": {"name": name, "host_count": len(host_list)},
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    policy = get_policy()
    denied_hosts = [h for h in host_list if not policy.is_host_allowed(h, identity)]
    if denied_hosts:
        logger.warning(
            "host denied by policy",
            extra={
                "tool": "create_target",
                "denied": denied_hosts,
                "client_id": identity.client_id if identity else "stdio",
            },
        )
        return _err("forbidden", f"Target hosts not permitted by policy: {', '.join(denied_hosts)}")

    ALL_TCP_NMAP_TOP100_UDP = "730ef368-57e2-11e1-a90f-406186ea4fc5"
    kwargs: dict[str, Any] = {
        "name": name,
        "hosts": host_list,
        "port_list_id": port_list_id or ALL_TCP_NMAP_TOP100_UDP,
    }

    def _call():
        with gmp_session() as gmp:
            return gmp.create_target(**kwargs)

    try:
        response = await asyncio.to_thread(_call)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "create_target", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "create_target", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "create_target", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "create_target", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))
    result = {
        "id": response.get("id", ""),
        "status": response.get("status", ""),
        "status_text": response.get("status_text", ""),
    }
    logger.info(
        "tool completed",
        extra={
            "tool": "create_target",
            "status": "ok",
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    return result


@mcp.tool()
async def list_tasks(filter_string: str = "") -> list[dict[str, Any]] | dict[str, Any]:
    """Return scan tasks (active and historical), with severity, last-report and target info.

    Each row carries: id, name, status, progress, last_report (report UUID),
    last_report_date (ISO 8601), severity (of the last report), report_count,
    finished_report_count, trend, target_id, target_name and host_count. A null
    severity or host_count means "could not be resolved", not zero.

    Args:
        filter_string: Optional GMP filter term, e.g. "name~weekly", "status=Done",
            "tag=reports rows=20". Empty returns GVM's default task list. Four things
            about GMP filter syntax are easy to get wrong:

            - Terms are combined with OR unless you write "and" between them, so
              "severity>5 total<4" returns the union (more rows, not fewer). Write
              "severity>5 and total<4" to intersect.
            - Relative dates use s=seconds, m=minutes, h=hours, d=days, w=weeks,
              M=months, y=years. "last<-1m" means "older than one minute" and matches
              almost everything; "last<-1M" means "older than one month".
            - Absolute dates take no UTC offset, because GVM ignores it. Drop the
              "+02:00" from a last_report_date before reusing it in a filter
              ("last<2026-08-14T02:15:00"); times are minute-resolution.
            - GVM merges your filter with its defaults rather than replacing them, so
              "name~x" still returns only one page (the account's Rows Per Page).
              Pass "rows=-1" for as many as GVM will return — it caps rows at the
              account's Max Rows Per Page, typically 1000.

            Example — tasks with a high-severity last report from over a month ago:
            "severity>5 and last<-1M rows=-1".

            An unsupported keyword or an unparseable value is rejected with
            validation_error rather than passed on, because GVM would drop the term
            silently and return a wider set than asked for.
    """
    identity = get_current_client()
    if not get_policy().is_tool_allowed("list_tasks", identity):
        logger.warning(
            "operation denied",
            extra={"tool": "list_tasks", "client_id": identity.client_id if identity else "stdio"},
        )
        return _err("forbidden", "Operation not permitted")
    filter_string = filter_string.strip()
    logger.info(
        "tool invoked",
        extra={
            "tool": "list_tasks",
            "params": {"filter_string": filter_string},
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    if filter_string and (err := _validate_filter(filter_string)):
        return err

    def _call() -> tuple[ET.Element, dict[str, int | None]]:
        with gmp_session() as gmp:
            response = gmp.get_tasks(filter_string=filter_string)
            # Task XML carries the target's id and name but not its hosts, so the
            # target list is fetched in the same session to resolve host_count —
            # only until the targets these tasks reference have all been seen.
            needed = {_elem_attr(t, "target", "id") for t in response.findall("task")} - {""}
            try:
                return response, _fetch_target_host_counts(gmp, needed)
            except GvmError as target_err:
                # An account that can read tasks but not targets still gets its task
                # list; host_count degrades to null ("unresolved"), as in
                # get_scan_status.
                logger.warning(
                    "could not resolve targets for host_count",
                    extra={"tool": "list_tasks", "error": str(target_err)},
                )
                return response, {}

    try:
        response, host_counts = await asyncio.to_thread(_call)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "list_tasks", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "list_tasks", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "list_tasks", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "list_tasks", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))
    result = [
        _task_to_dict(task, host_counts.get(_elem_attr(task, "target", "id")))
        for task in response.findall("task")
    ]
    logger.info(
        "tool completed",
        extra={
            "tool": "list_tasks",
            "status": "ok",
            "count": len(result),
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    return result


@mcp.tool()
async def start_scan(
    name: str,
    target_id: str,
    scanner_id: str = "",
    scan_config_id: str = "",
) -> dict[str, Any]:
    """Create and immediately start a vulnerability scan.

    Args:
        name: Name for the new scan task.
        target_id: UUID of the target to scan.
        scanner_id: UUID of the scanner to use, from list_scanners. Defaults to OpenVAS
            default scanner.
        scan_config_id: UUID of the scan config, from list_scan_configs. Defaults to
            "Full and fast".
    """
    identity = get_current_client()
    if not get_policy().is_tool_allowed("start_scan", identity):
        logger.warning(
            "operation denied",
            extra={"tool": "start_scan", "client_id": identity.client_id if identity else "stdio"},
        )
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={
            "tool": "start_scan",
            "params": {"name": name, "target_id": target_id},
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    if err := _validate_name(name):
        return err
    if err := _validate_uuid(target_id, "target_id"):
        return err
    if scanner_id and (err := _validate_uuid(scanner_id, "scanner_id")):
        return err
    if scan_config_id and (err := _validate_uuid(scan_config_id, "scan_config_id")):
        return err

    FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
    DEFAULT_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"

    def _check_and_start() -> tuple[str | None, str, dict[str, Any] | None]:
        with gmp_session() as gmp:
            if host_err := _launch_host_error(gmp, identity, "start_scan", target_id):
                return None, "", host_err
            if limit_err := _concurrency_error(gmp, identity, "start_scan"):
                return None, "", limit_err
            task = gmp.create_task(
                name=name,
                config_id=scan_config_id or FULL_AND_FAST,
                target_id=target_id,
                scanner_id=scanner_id or DEFAULT_SCANNER,
            )
            tid = task.get("id", "")
            if not tid:
                return None, "", _err("gvm_error", "GVM returned no task ID after create_task")
            return tid, gmp.start_task(tid).findtext("report_id", ""), None

    try:
        async with _scan_start_lock:
            task_id, report_id, err = await asyncio.to_thread(_check_and_start)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "start_scan", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "start_scan", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "start_scan", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "start_scan", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))

    if err:
        return err

    result = {"task_id": task_id, "report_id": report_id, "status": "started"}
    logger.info(
        "tool completed",
        extra={
            "tool": "start_scan",
            "status": "ok",
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    return result


@mcp.tool()
async def start_task(task_id: str) -> dict[str, Any]:
    """Start (re-run) an existing scan task, adding a new report to its history.

    Unlike start_scan, this creates no new task. Use list_tasks (optionally with a
    filter_string) to find the task UUID.

    Args:
        task_id: UUID of the existing scan task to start.
    """
    identity = get_current_client()
    if not get_policy().is_tool_allowed("start_task", identity):
        logger.warning(
            "operation denied",
            extra={"tool": "start_task", "client_id": identity.client_id if identity else "stdio"},
        )
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={
            "tool": "start_task",
            "params": {"task_id": task_id},
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    if err := _validate_uuid(task_id, "task_id"):
        return err

    def _check_and_start() -> tuple[str | None, dict[str, Any] | None]:
        with gmp_session() as gmp:
            # Existence and status are checked before the concurrency limit, so that
            # re-running the task that is itself running reports conflict (not
            # retriable) rather than rate_limited (retriable).
            task = gmp.get_task(task_id).find("task")
            if task is None:
                return None, _err("not_found", f"Task {task_id} not found")
            task_target_id = _elem_attr(task, "target", "id")
            if host_err := _launch_host_error(gmp, identity, "start_task", task_target_id):
                return None, host_err
            # Advisory only: GVM is authoritative and may still reject the start if
            # the status changes between this read and start_task.
            status = _elem_text(task, "status")
            if status in _ACTIVE_TASK_STATES:
                return None, _err(
                    "conflict", f"Task {task_id} is already active (status: {status})"
                )
            if limit_err := _concurrency_error(gmp, identity, "start_task"):
                return None, limit_err
            return gmp.start_task(task_id).findtext("report_id", ""), None

    try:
        async with _scan_start_lock:
            report_id, err = await asyncio.to_thread(_check_and_start)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "start_task", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "start_task", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "start_task", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "start_task", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))

    if err:
        return err

    result = {"task_id": task_id, "report_id": report_id, "status": "started"}
    logger.info(
        "tool completed",
        extra={
            "tool": "start_task",
            "status": "ok",
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    return result


@mcp.tool()
async def stop_scan(task_id: str) -> dict[str, Any]:
    """Stop a running or queued scan. Results found so far are kept.

    Stops the task whoever started it, including scans started outside MCP. The
    returned status is "stopped", or "stop_requested" if GVM is still stopping it;
    in that case use get_scan_status to see when it has stopped.

    A scan started moments ago returns a not_ready error and keeps running: call
    stop_scan again after a few seconds until it succeeds.

    After a gvm_response_error, do not assume the scan has stopped: GVM may show the
    task as Stopped while the scanner still runs it.

    Args:
        task_id: UUID of the scan task to stop.
    """
    identity = get_current_client()
    client_id = identity.client_id if identity else "stdio"
    if not get_policy().is_tool_allowed("stop_scan", identity):
        logger.warning("operation denied", extra={"tool": "stop_scan", "client_id": client_id})
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={"tool": "stop_scan", "params": {"task_id": task_id}, "client_id": client_id},
    )
    if err := _validate_uuid(task_id, "task_id"):
        return err

    def _check_and_stop() -> tuple[str, dict[str, Any] | None]:
        with gmp_session() as gmp:
            task = gmp.get_task(task_id).find("task")
            if task is None:
                return "", _err("not_found", f"Task {task_id} not found")
            # Advisory only: the scan may still finish between this read and the stop.
            status = _elem_text(task, "status")
            if status in _NOT_RUNNING_TASK_STATES:
                return "", _err("conflict", f"Task {task_id} is not running (status: {status})")
            # gvmd has not handed a Requested scan to the scanner yet. Stopping it now
            # marks the task Stopped, but the scanner still receives and runs the scan,
            # where GVM can no longer see or stop it.
            if status == "Requested":
                return "", _err(
                    "not_ready",
                    f"Task {task_id} is still being handed to the scanner and cannot be "
                    "stopped safely yet; nothing was stopped. Retry in a few seconds",
                )
            # 200 means the scan has stopped, 202 that a stop was requested.
            stopped = gmp.stop_task(task_id).get("status") == "200"
            return "stopped" if stopped else "stop_requested", None

    try:
        # Not under _scan_start_lock: a stop must not wait for scans being launched.
        stop_status, err = await asyncio.to_thread(_check_and_stop)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "stop_scan", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "stop_scan", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "stop_scan", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "stop_scan", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))

    if err:
        return err

    logger.info(
        "tool completed",
        extra={"tool": "stop_scan", "status": "ok", "client_id": client_id},
    )
    return {"task_id": task_id, "status": stop_status}


@mcp.tool()
async def resume_scan(task_id: str) -> dict[str, Any]:
    """Resume a stopped or interrupted scan, continuing its existing report.

    Hosts that were already finished are not scanned again. The others are scanned from
    the start. To run the whole scan again with a new report, use start_task instead.

    Only a task whose status is Stopped or Interrupted can be resumed; any other status
    returns a conflict error. Success means GVM accepted the request: use
    get_scan_status to follow the scan.

    Args:
        task_id: UUID of the scan task to resume.
    """
    identity = get_current_client()
    client_id = identity.client_id if identity else "stdio"
    if not get_policy().is_tool_allowed("resume_scan", identity):
        logger.warning("operation denied", extra={"tool": "resume_scan", "client_id": client_id})
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={"tool": "resume_scan", "params": {"task_id": task_id}, "client_id": client_id},
    )
    if err := _validate_uuid(task_id, "task_id"):
        return err

    def _check_and_resume() -> tuple[str, dict[str, Any] | None]:
        with gmp_session() as gmp:
            task = gmp.get_task(task_id).find("task")
            if task is None:
                return "", _err("not_found", f"Task {task_id} not found")
            task_target_id = _elem_attr(task, "target", "id")
            if host_err := _launch_host_error(gmp, identity, "resume_scan", task_target_id):
                return "", host_err
            # Advisory only, and before the concurrency limit, as in start_task.
            status = _elem_text(task, "status")
            if status not in _RESUMABLE_TASK_STATES:
                return "", _err(
                    "conflict",
                    f"Task {task_id} cannot be resumed (status: {status}); "
                    "only a Stopped or Interrupted scan can",
                )
            if limit_err := _concurrency_error(gmp, identity, "resume_scan"):
                return "", limit_err
            return gmp.resume_task(task_id).findtext("report_id", ""), None

    try:
        async with _scan_start_lock:
            report_id, err = await asyncio.to_thread(_check_and_resume)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "resume_scan", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "resume_scan", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "resume_scan", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "resume_scan", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))

    if err:
        return err

    logger.info(
        "tool completed",
        extra={"tool": "resume_scan", "status": "ok", "client_id": client_id},
    )
    return {"task_id": task_id, "report_id": report_id, "status": "resumed"}


@mcp.tool()
async def get_scan_status(task_id: str, ctx: Context) -> dict[str, Any]:
    """Monitor a scan task, pushing progress notifications until it reaches a terminal state.

    Returns the same row shape as list_tasks, including severity, last_report_date and
    host_count.

    Args:
        task_id: UUID of the scan task.
    """
    identity = get_current_client()
    if not get_policy().is_tool_allowed("get_scan_status", identity):
        logger.warning(
            "operation denied",
            extra={
                "tool": "get_scan_status",
                "client_id": identity.client_id if identity else "stdio",
            },
        )
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={
            "tool": "get_scan_status",
            "params": {"task_id": task_id},
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    if err := _validate_uuid(task_id, "task_id"):
        return err

    TERMINAL_STATES = {"Done", "Stopped", "Interrupted", "Error"}
    POLL_INTERVAL = 10  # seconds

    deadline = asyncio.get_running_loop().time() + cfg.scan_poll_timeout

    # Resolved from the task's target once, then reused, so a long poll does not refetch
    # an unchanging value every interval. A failed resolution is retried on the next
    # poll rather than pinning null for the rest of it.
    host_count: int | None = None

    while True:
        if asyncio.get_running_loop().time() >= deadline:
            logger.warning(
                "scan poll timeout reached",
                extra={
                    "tool": "get_scan_status",
                    "timeout": cfg.scan_poll_timeout,
                    "task_id": task_id,
                    "client_id": identity.client_id if identity else "stdio",
                },
            )
            return _err(
                "timeout",
                f"Scan did not complete within {cfg.scan_poll_timeout}s; "
                "use get_scan_status again to continue monitoring",
            )

        # resolve_host_count is bound as a default so each iteration captures its
        # value at definition time rather than when the thread eventually runs.
        def _fetch(resolve_host_count: bool = host_count is None):
            with gmp_session() as gmp:
                response = gmp.get_task(task_id)
                if not resolve_host_count:
                    return response, None
                target_uuid = _elem_attr(response.find("task"), "target", "id")
                if not target_uuid:
                    return response, None
                try:
                    target = gmp.get_target(target_uuid).find("target")
                except GvmError as target_err:
                    # host_count is secondary; monitoring must not stop because the
                    # target is unreadable. list_tasks degrades the same way.
                    logger.warning(
                        "could not resolve target for host_count",
                        extra={"tool": "get_scan_status", "error": str(target_err)},
                    )
                    return response, None
                return response, _elem_int(target, "max_hosts")

        try:
            response, resolved_host_count = await asyncio.to_thread(_fetch)
        except OSError as e:
            logger.error(
                "error polling scan status", extra={"tool": "get_scan_status", "error": str(e)}
            )
            return _err("connection_error", _sanitize_os_error(e))
        except GvmError as e:
            logger.error(
                "error polling scan status", extra={"tool": "get_scan_status", "error": str(e)}
            )
            return _err("gvm_error", str(e))

        task = response.find("task")
        if task is None:
            return _err("not_found", f"Task {task_id} not found")

        if host_count is None:
            host_count = resolved_host_count

        info = _task_to_dict(task, host_count)
        status = info["status"]

        try:
            progress = int(info["progress"])
        except (ValueError, TypeError):
            progress = 0

        await ctx.report_progress(progress, 100)
        await ctx.info(f"status={status} progress={progress}%")

        if status in TERMINAL_STATES:
            logger.info(
                "tool completed",
                extra={
                    "tool": "get_scan_status",
                    "status": status,
                    "client_id": identity.client_id if identity else "stdio",
                },
            )
            return info

        await asyncio.sleep(POLL_INTERVAL)


@mcp.tool()
async def fetch_scan_results(
    task_id: str, min_severity: float = 0.0
) -> list[dict[str, Any]] | dict[str, Any]:
    """Retrieve vulnerability findings from the most recent report of a scan task.

    Args:
        task_id: UUID of the scan task.
        min_severity: Minimum CVSS severity score to include (0.0–10.0). Default 0.0 returns all.
    """
    identity = get_current_client()
    if not get_policy().is_tool_allowed("fetch_scan_results", identity):
        logger.warning(
            "operation denied",
            extra={
                "tool": "fetch_scan_results",
                "client_id": identity.client_id if identity else "stdio",
            },
        )
        return _err("forbidden", "Operation not permitted")
    logger.info(
        "tool invoked",
        extra={
            "tool": "fetch_scan_results",
            "params": {"task_id": task_id, "min_severity": min_severity},
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    if err := _validate_uuid(task_id, "task_id"):
        return err
    if err := _validate_min_severity(min_severity):
        return err

    def _call():
        with gmp_session() as gmp:
            task_resp = gmp.get_task(task_id)
            task_elem = task_resp.find("task")
            if task_elem is None:
                return None, None
            last_report = task_elem.find("last_report/report")
            report_id = last_report.get("id", "") if last_report is not None else ""
            if not report_id:
                return task_elem, None
            return task_elem, gmp.get_report(
                report_id,
                filter_string=_severity_filter(min_severity),
                ignore_pagination=True,
                details=True,
            )

    try:
        task_elem, report_resp = await asyncio.to_thread(_call)
    except GvmResponseError as e:
        logger.error("GMP response error", extra={"tool": "fetch_scan_results", "error": str(e)})
        return _err("gvm_response_error", str(e))
    except GvmServerError as e:
        logger.error("GMP server error", extra={"tool": "fetch_scan_results", "error": str(e)})
        return _err("gvm_server_error", str(e))
    except GvmError as e:
        logger.error("GMP error", extra={"tool": "fetch_scan_results", "error": str(e)})
        return _err("gvm_error", str(e))
    except OSError as e:
        logger.error("connection error", extra={"tool": "fetch_scan_results", "error": str(e)})
        return _err("connection_error", _sanitize_os_error(e))

    if task_elem is None:
        return _err("not_found", f"Task {task_id} not found")
    if report_resp is None:
        return _err("not_found", "No completed report found for this task")

    results = _results_to_dicts(report_resp, min_severity)

    cap = cfg.report_max_results  # 0 means unlimited; only applied when > 0
    truncated = cap > 0 and len(results) > cap
    if truncated:
        results = results[:cap]
        logger.warning(
            "report results truncated",
            extra={
                "tool": "fetch_scan_results",
                "cap": cap,
                "client_id": identity.client_id if identity else "stdio",
            },
        )

    logger.info(
        "tool completed",
        extra={
            "tool": "fetch_scan_results",
            "status": "ok",
            "count": len(results),
            "truncated": truncated,
            "client_id": identity.client_id if identity else "stdio",
        },
    )
    if truncated:
        return {"results": results, "truncated": True, "cap": cap}
    return results


@mcp.tool()
async def list_reports(filter_string: str = "") -> list[dict[str, Any]] | dict[str, Any]:
    """Return scan reports without their results. Pass an id to get_report for those.

    severity, result_count and severity_counts leave out results below 70% quality of
    detection (QoD), unless the filter sets min_qod; total_result_count includes them.
    A null value means GVM did not report it. Reports of a task in the trashcan are not
    listed.

    Args:
        filter_string: Optional GMP filter term, e.g. "task_id=<uuid> rows=-1" for the
            reports of one task, or "severity>7 and scan_end>-7d". The syntax is that of
            list_tasks: terms are combined with OR unless you write "and", dates take no
            UTC offset, and only one short page is returned by default. Pass "rows=-1" for
            as many as GVM will return, which it caps at the account's Max Rows Per Page,
            typically 1000. The columns differ from list_tasks; an unsupported one is rejected with
            validation_error, which lists the supported ones.
    """
    filter_string = filter_string.strip()
    return await _run_gvm(
        "list_reports",
        lambda gmp: [
            _report_to_dict(report)
            for report in gmp.get_reports(filter_string=filter_string, details=False).findall(
                "report"
            )
        ],
        params={"filter_string": filter_string},
        invalid=_validate_filter(filter_string, columns=_REPORT_FILTER_COLUMNS),
    )


@mcp.tool()
async def get_report(
    report_id: str, min_severity: float = 0.0, min_qod: int = 70
) -> dict[str, Any]:
    """Return one report: the metadata of list_reports plus its results.

    Unlike fetch_scan_results, this reads any report, not only a task's latest one.
    results is sorted by severity, highest first. truncated is true when the server's
    limit cut the list; raise min_severity to see less. severity, result_count and
    severity_counts cover the results that pass min_severity and min_qod, while
    total_result_count covers the whole report.

    Args:
        report_id: UUID of the report, from list_reports, list_tasks or start_scan.
        min_severity: Minimum CVSS severity score to include (0.0-10.0). Default 0.0
            returns all.
        min_qod: Minimum quality of detection to include, in percent (0-100). Default 70,
            GVM's own default. Pass 0 to include unreliable detections.
    """
    invalid = _validate_uuid(report_id, "report_id") or _validate_min_severity(min_severity)
    if not invalid and not 0 <= min_qod <= 100:
        invalid = _err("validation_error", f"min_qod must be between 0 and 100, got {min_qod}")

    def _fetch(gmp: Any) -> dict[str, Any]:
        response = gmp.get_report(
            report_id,
            filter_string=f"min_qod={min_qod} {_severity_filter(min_severity)}",
            ignore_pagination=True,
            details=True,
        )
        report = response.find("report")
        if report is None:
            return _err("not_found", f"Report {report_id} not found")
        results = _results_to_dicts(response, min_severity)
        cap = cfg.report_max_results  # 0 means unlimited
        truncated = 0 < cap < len(results)
        if truncated:
            results = results[:cap]
            logger.warning("report results truncated", extra={"tool": "get_report", "cap": cap})
        return {**_report_to_dict(report), "results": results, "truncated": truncated}

    return await _run_gvm(
        "get_report",
        _fetch,
        params={"report_id": report_id, "min_severity": min_severity, "min_qod": min_qod},
        invalid=invalid,
    )


@mcp.tool()
async def delete_target(target_id: str) -> dict[str, Any]:
    """Move a scan target to GVM's trashcan, from where it can be restored in GVM.

    GVM refuses with gvm_response_error while a task uses the target: delete those
    tasks first. Success is also returned for a target that is already in the trashcan.

    Args:
        target_id: UUID of the target to delete.
    """

    def _delete(gmp: Any) -> dict[str, Any]:
        gmp.delete_target(target_id, ultimate=False)
        return {"target_id": target_id, "status": "moved_to_trashcan"}

    return await _run_gvm(
        "delete_target",
        _delete,
        params={"target_id": target_id},
        invalid=_validate_uuid(target_id, "target_id"),
    )


@mcp.tool()
async def delete_task(task_id: str) -> dict[str, Any]:
    """Move a scan task and its reports to GVM's trashcan, from where it can be restored in GVM.

    The reports cannot be read while the task is in the trashcan. An active task returns
    a conflict error: use stop_scan first. The returned status is "moved_to_trashcan", or
    "delete_requested" if GVM has only accepted the request, which it may not carry out.
    In that case call list_tasks with "uuid=<task_id>": an empty list means it is gone.

    Args:
        task_id: UUID of the scan task to delete.
    """

    def _check_and_delete(gmp: Any) -> dict[str, Any]:
        task = gmp.get_task(task_id).find("task")
        if task is None:
            return _err("not_found", f"Task {task_id} not found")
        # gvmd would stop an active scan itself, but that is not safe in every state (see
        # stop_scan), and a delete should not end a scan without saying so. An unknown
        # status is refused too, because it may be an active one.
        status = _elem_text(task, "status")
        if status not in _NOT_RUNNING_TASK_STATES:
            return _err(
                "conflict",
                f"Task {task_id} may be active (status: {status or 'not reported'}) and was not "
                "deleted; if a scan is running, stop it first",
            )
        # 202 means gvmd accepted the request but has not deleted the task.
        deleted = gmp.delete_task(task_id, ultimate=False).get("status") == "200"
        return {
            "task_id": task_id,
            "status": "moved_to_trashcan" if deleted else "delete_requested",
        }

    return await _run_gvm(
        "delete_task",
        _check_and_delete,
        params={"task_id": task_id},
        invalid=_validate_uuid(task_id, "task_id"),
        hold_scan_lock=True,
    )
