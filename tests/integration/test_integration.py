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

import logging
import uuid

import pytest

from openvas_mcp.server import (
    create_target,
    fetch_scan_results,
    get_system_info,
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
