"""Integration tests — exercise MCP tools against a live GVM instance.

Run against the bundled Greenbone stack (docker/openvas/compose.yaml), which
exposes gvmd via the gvmd-socket-proxy service on port 9393 — the CI default:

    GVM_INTEGRATION=1 GVM_HOST=127.0.0.1 GVM_PORT=9393 GVM_PASSWORD=admin \
        pytest tests/integration/ -v

Or against a gvmd running on the same host, over its Unix socket:

    GVM_INTEGRATION=1 GVM_SOCKET_PATH=/run/gvmd/gvmd.sock \
        GVM_USERNAME=... GVM_PASSWORD=... pytest tests/integration/ -v
"""

from __future__ import annotations

import asyncio
import logging
import uuid

import pytest

from openvas_mcp.server import (
    create_target,
    delete_target,
    delete_task,
    fetch_scan_results,
    get_report,
    get_system_info,
    list_reports,
    list_scan_configs,
    list_scanners,
    list_targets,
    list_tasks,
    resume_scan,
    start_task,
    stop_scan,
)

_PREFIX = "mcp-integration-"
_log = logging.getLogger(__name__)


def _name() -> str:
    return f"{_PREFIX}{uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------------------
# list_targets
# ---------------------------------------------------------------------------


class TestListTargets:
    async def test_returns_list(self):
        result = await list_targets()
        assert isinstance(result, list)

    async def test_each_target_has_expected_keys(self):
        result = await list_targets()
        for target in result:
            assert "id" in target
            assert "name" in target
            assert "hosts" in target
            assert "exclude_hosts" in target
            assert "host_count" in target
            assert target["host_count"] is None or isinstance(target["host_count"], int)

    async def test_returns_every_target_past_the_default_page(self, gvm, monkeypatch):
        """gvmd's default page holds 10 rows on a stock account, so 11 targets overflow it."""
        from openvas_mcp import server

        monkeypatch.setattr(server.cfg, "target_max_pages", 0)
        created = []
        try:
            for _ in range(11):
                target = await create_target(name=_name(), hosts="10.254.254.1")
                assert not target.get("error"), f"create_target returned error: {target}"
                created.append(target["id"])
            result = await list_targets()
            assert isinstance(result, list), f"list_targets returned error: {result}"
            assert set(created) <= {t["id"] for t in result}
        finally:
            for target_id in created:
                try:
                    gvm.delete_target(target_id=target_id)
                except Exception as exc:
                    _log.warning("cleanup failed: could not delete target %r: %s", target_id, exc)


# ---------------------------------------------------------------------------
# list_scan_configs / list_scanners
# ---------------------------------------------------------------------------


class TestListScanConfigs:
    async def test_returns_every_config_gvmd_counts(self, gvm):
        result = await list_scan_configs()
        assert isinstance(result, list), f"list_scan_configs returned error: {result}"
        response = gvm.get_scan_configs(filter_string="rows=1")
        assert len(result) == int(response.findtext("config_count/filtered"))

    async def test_config_fields_are_populated(self):
        result = await list_scan_configs()
        assert isinstance(result, list), f"list_scan_configs returned error: {result}"
        if not result:
            pytest.skip("no scan configs on this GVM (feed not synced)")
        for config in result:
            assert config["id"]
            assert config["name"]
            assert isinstance(config["predefined"], bool)
            assert isinstance(config["family_count"], int)
            assert isinstance(config["nvt_count"], int)


class TestListScanners:
    async def test_lists_the_scanner_start_scan_defaults_to(self):
        result = await list_scanners()
        assert isinstance(result, list), f"list_scanners returned error: {result}"
        by_id = {scanner["id"]: scanner for scanner in result}
        default = by_id["08b69003-5fc2-4037-a479-93b440211c73"]
        assert default["name"]
        assert default["type_name"] == "openvas"


# ---------------------------------------------------------------------------
# get_system_info
# ---------------------------------------------------------------------------


class TestGetSystemInfo:
    async def test_reports_version_and_feeds(self):
        result = await get_system_info()
        assert not result.get("error"), f"get_system_info returned error: {result}"
        assert result["gmp_version"].startswith("22.")
        assert isinstance(result["feed_owner_set"], bool)
        assert isinstance(result["feed_resources_access"], bool)
        # gvmd always lists the NVT feed, even when it cannot reach the scanner. It
        # leaves out the other feeds when their files are missing.
        feeds = {feed["type"]: feed for feed in result["feeds"]}
        assert "NVT" in feeds
        for feed in feeds.values():
            assert feed["version"] or feed["status_error"]


# ---------------------------------------------------------------------------
# create_target
# ---------------------------------------------------------------------------


class TestCreateTarget:
    async def test_create_then_appears_in_list(self, gvm):
        name = _name()
        result = await create_target(name=name, hosts="10.254.254.1")

        assert not result.get("error"), f"create_target returned error: {result}"
        target_id = result["id"]

        try:
            targets = await list_targets()
            assert isinstance(targets, list)
            ids = [t["id"] for t in targets]
            assert target_id in ids, f"Created target {target_id!r} not found in list_targets"
        finally:
            try:
                gvm.delete_target(target_id=target_id)
            except Exception as exc:
                _log.warning("cleanup failed: could not delete target %r: %s", target_id, exc)

    async def test_empty_name_validation_error(self):
        result = await create_target(name="", hosts="10.254.254.1")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_invalid_port_list_uuid_validation_error(self):
        result = await create_target(name=_name(), hosts="10.254.254.1", port_list_id="not-a-uuid")
        assert result.get("error") is True
        assert result["code"] == "validation_error"


# ---------------------------------------------------------------------------
# list_tasks
# ---------------------------------------------------------------------------


class TestListTasks:
    async def test_returns_list(self):
        result = await list_tasks()
        assert isinstance(result, list)

    async def test_each_task_has_expected_keys(self):
        result = await list_tasks()
        for task in result:
            assert "id" in task
            assert "name" in task
            assert "status" in task
            for key in (
                "last_report_date",
                "severity",
                "report_count",
                "finished_report_count",
                "trend",
                "target_id",
                "target_name",
                "host_count",
            ):
                assert key in task
            assert task["severity"] is None or isinstance(task["severity"], float)
            assert task["host_count"] is None or isinstance(task["host_count"], int)

    async def test_last_report_date_is_populated_for_completed_tasks(self):
        """A task that has a last report must expose when that report was made."""
        result = await list_tasks(filter_string="status=Done rows=20")
        with_reports = [t for t in result if t["last_report"]]
        if not with_reports:
            pytest.skip("no completed tasks with a report on this GVM")
        for task in with_reports:
            assert task["last_report_date"]

    async def test_host_count_resolves_for_tasks_with_a_target(self):
        result = await list_tasks(filter_string="rows=20")
        with_targets = [t for t in result if t["target_id"]]
        if not with_targets:
            pytest.skip("no tasks with a target on this GVM")
        assert any(t["host_count"] is not None for t in with_targets)

    async def test_rows_filter_limits_page_size(self):
        result = await list_tasks(filter_string="rows=1")
        assert isinstance(result, list)
        assert len(result) <= 1

    async def test_invalid_filter_returns_validation_error(self):
        result = await list_tasks(filter_string="a" * 1001)
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_unsupported_filter_keyword_returns_validation_error(self):
        """GVM would drop this term silently and return every task."""
        result = await list_tasks(filter_string="zzzbogus<4")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_unparseable_date_value_returns_validation_error(self):
        result = await list_tasks(filter_string="last<yesterday")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_invalid_calendar_date_returns_validation_error(self):
        """gvmd evaluates last<2026-13-01 as true for every task instead of rejecting it."""
        result = await list_tasks(filter_string="last<2026-13-01")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_emitted_last_report_date_needs_its_offset_dropped(self):
        """gvmd discards a UTC offset in a filter value, so the bridge rejects one; the
        wall-clock part the error suggests must then be accepted."""
        result = await list_tasks(filter_string="status=Done rows=20")
        dated = [t for t in result if t["last_report_date"]]
        if not dated:
            pytest.skip("no completed tasks with a report on this GVM")
        emitted = dated[0]["last_report_date"]
        rejected = await list_tasks(filter_string=f"last<{emitted}")
        assert rejected.get("error") is True
        assert "UTC offset" in rejected["message"]
        wall_clock = emitted[:19]
        assert isinstance(await list_tasks(filter_string=f"last<{wall_clock} rows=1"), list)

    async def test_every_target_resolved_for_the_host_count_join(self, gvm, monkeypatch):
        """The join pages past gvmd's row cap, so it sees every target gvmd counts."""
        from openvas_mcp import server
        from openvas_mcp.server import _fetch_target_host_counts

        # Lift GVM_TARGET_MAX_PAGES: it applies with needed=None too, and would
        # otherwise fail this test on an estate larger than cap x Max Rows Per Page.
        monkeypatch.setattr(server.cfg, "target_max_pages", 0)
        filtered = int(gvm.get_targets(filter_string="rows=1").findtext("target_count/filtered"))
        assert len(_fetch_target_host_counts(gvm)) == filtered

    async def test_compound_filter_narrows_the_result_set(self):
        """The acceptance query: an explicit `and` must intersect, not widen."""
        by_severity = await list_tasks(filter_string="severity>5 rows=-1")
        compound = await list_tasks(filter_string="severity>5 and last<-1M rows=-1")
        assert isinstance(by_severity, list)
        assert isinstance(compound, list)
        assert len(compound) <= len(by_severity)
        for task in compound:
            assert task["severity"] is None or task["severity"] > 5


# ---------------------------------------------------------------------------
# launch-time host policy
# ---------------------------------------------------------------------------


class TestLaunchHostPolicy:
    """Calls the check directly: launching an allowed target would start a real scan."""

    @pytest.mark.parametrize(
        ("hosts", "allowed"),
        [
            ("10.254.254.1", True),
            ("10.254.254.1,10.254.254.8/30", True),
            ("10.254.254.1-10.254.254.5", True),
            ("10.254.254.1-5", True),
            ("10.254.254.1,192.0.2.1", False),
            ("192.0.2.1-5", False),
        ],
    )
    async def test_policy_understands_the_hosts_gvmd_returns(self, gvm, hosts, allowed):
        from openvas_mcp.policy import ClientPolicy, Policy, get_policy, set_policy
        from openvas_mcp.server import _launch_host_error

        target = await create_target(name=_name(), hosts=hosts)
        assert not target.get("error"), f"create_target returned error: {target}"
        original = get_policy()
        set_policy(
            Policy(default_policy=ClientPolicy(allowed_tools=["*"], allowed_cidrs=["10.0.0.0/8"]))
        )
        try:
            error = _launch_host_error(gvm, None, "start_scan", target["id"])
        finally:
            set_policy(original)
            gvm.delete_target(target_id=target["id"])
        assert (error is None) is allowed


# ---------------------------------------------------------------------------
# start_task
# ---------------------------------------------------------------------------


class TestStartTask:
    """No test here starts a real scan — only the rejection paths are exercised."""

    async def test_invalid_uuid_returns_validation_error(self):
        result = await start_task(task_id="not-a-uuid")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_nonexistent_task_returns_not_found(self):
        result = await start_task(task_id="00000000-0000-0000-0000-000000000000")
        assert result.get("error") is True
        assert result["code"] in ("not_found", "gvm_response_error", "gvm_error")


# ---------------------------------------------------------------------------
# stop_scan
# ---------------------------------------------------------------------------


class TestStopScan:
    """No test here stops a real scan — only the rejection paths are exercised."""

    async def test_invalid_uuid_returns_validation_error(self):
        result = await stop_scan(task_id="not-a-uuid")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_nonexistent_task_returns_not_found(self):
        result = await stop_scan(task_id="00000000-0000-0000-0000-000000000000")
        assert result.get("error") is True
        assert result["code"] in ("not_found", "gvm_response_error", "gvm_error")


# ---------------------------------------------------------------------------
# resume_scan
# ---------------------------------------------------------------------------


class TestResumeScan:
    """No test here resumes a real scan — only the rejection paths are exercised."""

    async def test_invalid_uuid_returns_validation_error(self):
        result = await resume_scan(task_id="not-a-uuid")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_nonexistent_task_returns_not_found(self):
        result = await resume_scan(task_id="00000000-0000-0000-0000-000000000000")
        assert result.get("error") is True
        assert result["code"] in ("not_found", "gvm_response_error", "gvm_error")


# ---------------------------------------------------------------------------
# list_reports / get_report
# ---------------------------------------------------------------------------


def _report_result(severity: float, qod: int) -> str:
    return (
        "<result><host>10.254.254.1</host><port>80/tcp</port>"
        f'<nvt oid="1.3.6.1.4.1.25623.1.0.1"/><severity>{severity}</severity>'
        f"<threat>High</threat><description>test</description><qod><value>{qod}</value></qod>"
        "</result>"
    )


async def _wait_until_done(gvm, task_id: str) -> None:
    """Importing is asynchronous, and gvmd does not delete a task that is still importing."""
    for _ in range(60):
        if gvm.get_task(task_id).findtext("task/status") == "Done":
            return
        await asyncio.sleep(0.5)
    pytest.fail("GVM did not finish importing the report")


@pytest.fixture
async def imported_report(gvm):
    """Yield (task_id, report_id) of a report imported without running a scan."""
    task_id = gvm.create_container_task(name=_name()).get("id")
    try:
        report_id = gvm.import_report(
            '<report id="" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5"><report>'
            "<scan_start>2026-12-21T10:00:00Z</scan_start><results>"
            f"{_report_result(5.0, 80)}{_report_result(9.8, 80)}{_report_result(7.5, 30)}"
            "</results><scan_end>2026-12-21T10:06:00Z</scan_end></report></report>",
            task_id=task_id,
        ).get("id")
        await _wait_until_done(gvm, task_id)
        yield task_id, report_id
    finally:
        try:
            gvm.delete_task(task_id, ultimate=True)
        except Exception as exc:
            _log.warning("cleanup failed: could not delete task %r: %s", task_id, exc)


class TestReports:
    async def test_list_reports_finds_the_report_of_a_task(self, imported_report):
        task_id, report_id = imported_report
        result = await list_reports(filter_string=f"task_id={task_id} rows=-1")
        assert isinstance(result, list), f"list_reports returned error: {result}"
        [row] = result
        assert row["id"] == report_id
        assert row["task_id"] == task_id
        assert row["status"] == "Done"
        assert row["scan_start"] == "2026-12-21T10:00:00Z"
        assert row["severity"] == 9.8
        assert (row["result_count"], row["total_result_count"]) == (2, 3)
        assert row["severity_counts"]["critical"] == 1

    @pytest.mark.parametrize(
        ("kwargs", "severities"),
        [
            ({}, [9.8, 5.0]),
            ({"min_qod": 0}, [9.8, 7.5, 5.0]),
            ({"min_severity": 7.0}, [9.8]),
        ],
    )
    async def test_get_report_applies_thresholds(self, imported_report, kwargs, severities):
        _, report_id = imported_report
        report = await get_report(report_id=report_id, **kwargs)
        assert not report.get("error"), f"get_report returned error: {report}"
        assert [r["severity"] for r in report["results"]] == severities
        assert report["result_count"] == len(severities)
        assert report["total_result_count"] == 3

    async def test_nonexistent_report_returns_error(self):
        result = await get_report(report_id="00000000-0000-0000-0000-000000000000")
        assert result.get("error") is True
        assert result["code"] in ("not_found", "gvm_response_error")

    async def test_every_report_filter_column_is_honoured_by_gvmd(self, imported_report):
        """gvmd ignores an unknown column, so an impossible value would still match."""
        _, report_id = imported_report
        from openvas_mcp.server import _REPORT_FILTER_COLUMNS as columns

        terms = [f"{c}=no-such-value" for c in columns.text]
        terms += [f"{c}>99999" for c in columns.numeric]
        terms += [f"{c}<2001-01-01" for c in columns.date]

        async def matches(term: str) -> bool:
            result = await list_reports(filter_string=f"uuid={report_id} and {term}")
            assert isinstance(result, list), f"list_reports returned error: {result}"
            return bool(result)

        assert await matches("status=Done")
        assert [term for term in terms if await matches(term)] == []


# ---------------------------------------------------------------------------
# delete_target / delete_task
# ---------------------------------------------------------------------------


class TestDelete:
    async def test_deleted_target_goes_to_the_trashcan(self, gvm):
        target = await create_target(name=_name(), hosts="10.254.254.1")
        try:
            result = await delete_target(target_id=target["id"])
            assert result == {"target_id": target["id"], "status": "moved_to_trashcan"}
            assert target["id"] not in {t["id"] for t in await list_targets()}
            assert (await delete_target(target_id=target["id"])) == result
            # Restoring fails unless the target is in the trashcan.
            gvm.restore_from_trashcan(target["id"])
        finally:
            gvm.delete_target(target["id"], ultimate=True)

    async def test_deleted_task_goes_to_the_trashcan_with_its_report(self, gvm, imported_report):
        task_id, report_id = imported_report
        result = await delete_task(task_id=task_id)
        assert result == {"task_id": task_id, "status": "moved_to_trashcan"}
        assert (await get_report(report_id=report_id)).get("error") is True
        gvm.restore_from_trashcan(task_id)
        assert (await get_report(report_id=report_id))["id"] == report_id

    async def test_nonexistent_ids_return_errors(self):
        missing = "00000000-0000-0000-0000-000000000000"
        for result in (await delete_target(target_id=missing), await delete_task(task_id=missing)):
            assert result.get("error") is True
            assert result["code"] in ("not_found", "gvm_response_error")

    async def test_target_used_by_a_task_is_refused(self, gvm):
        configs = await list_scan_configs()
        if not configs:
            pytest.skip("no scan configs on this GVM (feed not synced)")
        target = await create_target(name=_name(), hosts="10.254.254.1")
        task_id = None
        try:
            task_id = gvm.create_task(
                name=_name(),
                config_id=configs[0]["id"],
                target_id=target["id"],
                scanner_id="08b69003-5fc2-4037-a479-93b440211c73",
            ).get("id")
            result = await delete_target(target_id=target["id"])
            assert result.get("error") is True
            assert result["code"] == "gvm_response_error"
            assert "in use" in result["message"]
        finally:
            if task_id:
                gvm.delete_task(task_id, ultimate=True)
            gvm.delete_target(target["id"], ultimate=True)


# ---------------------------------------------------------------------------
# fetch_scan_results
# ---------------------------------------------------------------------------


class TestFetchScanResults:
    async def test_invalid_uuid_returns_validation_error(self):
        result = await fetch_scan_results(task_id="not-a-uuid")
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_severity_out_of_range_returns_validation_error(self):
        result = await fetch_scan_results(
            task_id="12345678-1234-1234-1234-123456789abc", min_severity=11.0
        )
        assert result.get("error") is True
        assert result["code"] == "validation_error"

    async def test_nonexistent_task_returns_not_found(self):
        result = await fetch_scan_results(task_id="00000000-0000-0000-0000-000000000000")
        assert result.get("error") is True
        assert result["code"] in ("not_found", "gvm_response_error", "gvm_error")
