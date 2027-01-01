"""Tests for openvas_mcp.server tool functions."""

from __future__ import annotations

import asyncio
import threading
import xml.etree.ElementTree as ET
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from openvas_mcp.policy import ClientPolicy, Policy, get_policy, set_policy
from openvas_mcp.server import (
    KNOWN_TOOLS,
    create_target,
    delete_target,
    delete_task,
    fetch_scan_results,
    get_report,
    get_scan_status,
    get_system_info,
    list_reports,
    list_scan_configs,
    list_scanners,
    list_targets,
    list_tasks,
    mcp,
    resume_scan,
    start_scan,
    start_task,
    stop_scan,
)

# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

_VALID_UUID = "12345678-1234-1234-1234-123456789abc"
_VALID_UUID2 = "abcdef12-abcd-abcd-abcd-abcdef123456"
_VALID_UUID3 = "0f0f0f0f-0f0f-0f0f-0f0f-0f0f0f0f0f0f"


# ---------------------------------------------------------------------------
# Helper unit tests
# ---------------------------------------------------------------------------


class TestElemText:
    def test_none_element_returns_default(self):
        from openvas_mcp.server import _elem_text

        assert _elem_text(None, "name") == ""
        assert _elem_text(None, "name", "fallback") == "fallback"


@pytest.fixture
def scan_lock(monkeypatch):
    """A fresh lock: once contended, an asyncio.Lock is tied to that test's event loop."""
    lock = asyncio.Lock()
    monkeypatch.setattr("openvas_mcp.server._scan_start_lock", lock)
    return lock


class TestValidateUuid:
    def test_trailing_newline_is_rejected(self):
        from openvas_mcp.server import _validate_uuid

        assert _validate_uuid(_VALID_UUID, "task_id") is None
        assert _validate_uuid(f"{_VALID_UUID}\n", "task_id")["code"] == "validation_error"


def _target_xml(
    tid: str = _VALID_UUID,
    name: str = "test-target",
    hosts: str = "10.0.0.1",
    max_hosts: str = "1",
    exclude_hosts: str = "",
) -> ET.Element:
    root = ET.fromstring(f"""
    <get_targets_response>
        <target id="{tid}">
            <name>{name}</name>
            <hosts>{hosts}</hosts>
            <exclude_hosts>{exclude_hosts}</exclude_hosts>
            <max_hosts>{max_hosts}</max_hosts>
            <port_list><name>All TCP</name></port_list>
        </target>
    </get_targets_response>
    """)
    return root


def _targets_page_xml(targets: list[tuple[str, str]], start: int, filtered: int) -> ET.Element:
    """One page of get_targets, with the paging elements gvmd sends."""
    rows = "".join(
        f'<target id="{tid}"><name>t</name><max_hosts>{max_hosts}</max_hosts></target>'
        for tid, max_hosts in targets
    )
    return ET.fromstring(
        f"<get_targets_response>{rows}"
        f'<targets start="{start}" max="1000"/>'
        f"<target_count>{filtered}<filtered>{filtered}</filtered>"
        f"<page>{len(targets)}</page></target_count>"
        f"</get_targets_response>"
    )


def _task_xml(
    tid: str = _VALID_UUID,
    name: str = "test-task",
    status: str = "Done",
    severity: str = "7.5",
    timestamp: str = "2026-01-30T17:25:28+01:00",
    report_count: str = "3",
    finished_report_count: str = "2",
    trend: str = "same",
    target_id: str = _VALID_UUID,
    target_name: str = "test-target",
    with_last_report: bool = True,
) -> ET.Element:
    last_report = (
        f"""<last_report>
                <report id="{_VALID_UUID2}">
                    <timestamp>{timestamp}</timestamp>
                    <severity>{severity}</severity>
                </report>
            </last_report>"""
        if with_last_report
        else ""
    )
    return ET.fromstring(f"""
    <get_tasks_response>
        <task id="{tid}">
            <name>{name}</name>
            <status>{status}</status>
            <progress>100</progress>
            <report_count>{report_count}<finished>{finished_report_count}</finished></report_count>
            <trend>{trend}</trend>
            <target id="{target_id}"><name>{target_name}</name></target>
            {last_report}
        </task>
    </get_tasks_response>
    """)


def _start_task_xml(report_id: str = _VALID_UUID2) -> ET.Element:
    return ET.fromstring(
        f'<start_task_response status="202"><report_id>{report_id}</report_id></start_task_response>'
    )


# ---------------------------------------------------------------------------
# list_targets
# ---------------------------------------------------------------------------


class TestListTargets:
    async def test_returns_list(self, gmp_session_mock):
        gmp_session_mock.get_targets.return_value = _target_xml()
        result = await list_targets()
        assert isinstance(result, list)
        assert result[0]["id"] == _VALID_UUID
        assert result[0]["name"] == "test-target"
        assert result[0]["hosts"] == "10.0.0.1"

    async def test_gmp_response_error(self, gmp_session_mock):
        from gvm.errors import GvmResponseError

        gmp_session_mock.get_targets.side_effect = GvmResponseError("400", "bad request")
        result = await list_targets()
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"

    async def test_gmp_server_error(self, gmp_session_mock):
        from gvm.errors import GvmServerError

        gmp_session_mock.get_targets.side_effect = GvmServerError("500", "internal error")
        result = await list_targets()
        assert result["error"] is True
        assert result["code"] == "gvm_server_error"

    async def test_gmp_error_returns_error_dict(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.get_targets.side_effect = GvmError("boom")
        result = await list_targets()
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_connection_error_returns_error_dict(self, gmp_session_mock):
        gmp_session_mock.get_targets.side_effect = OSError("refused")
        result = await list_targets()
        assert result["error"] is True
        assert result["code"] == "connection_error"

    async def test_host_count_from_max_hosts(self, gmp_session_mock):
        gmp_session_mock.get_targets.return_value = _target_xml(
            hosts="10.0.0.0/24", max_hosts="254", exclude_hosts="10.0.0.1"
        )
        row = (await list_targets())[0]
        assert row["host_count"] == 254
        assert row["exclude_hosts"] == "10.0.0.1"

    async def test_missing_max_hosts_gives_null_host_count(self, gmp_session_mock):
        gmp_session_mock.get_targets.return_value = _target_xml(max_hosts="unknown")
        assert (await list_targets())[0]["host_count"] is None

    async def test_returns_targets_from_every_page(self, gmp_session_mock):
        """gvmd answers an unfiltered request with one short page and drops the rest."""
        pages = {
            "rows=-1 first=1": _targets_page_xml([(_VALID_UUID, "1"), (_VALID_UUID2, "2")], 1, 3),
            "rows=-1 first=3": _targets_page_xml([(_VALID_UUID3, "3")], 3, 3),
        }
        gmp_session_mock.get_targets.side_effect = lambda filter_string="": pages.get(
            filter_string, _targets_page_xml([(_VALID_UUID, "1")], 1, 3)
        )
        assert [t["id"] for t in await list_targets()] == [_VALID_UUID, _VALID_UUID2, _VALID_UUID3]

    async def test_paging_stops_at_the_page_cap(self, gmp_session_mock, monkeypatch):
        monkeypatch.setattr("openvas_mcp.server.cfg.target_max_pages", 1)
        gmp_session_mock.get_targets.side_effect = lambda filter_string="": _targets_page_xml(
            [(_VALID_UUID, "1")], 1, 3
        )
        assert [t["id"] for t in await list_targets()] == [_VALID_UUID]
        gmp_session_mock.get_targets.assert_called_once_with(filter_string="rows=-1 first=1")


# ---------------------------------------------------------------------------
# list_scan_configs / list_scanners
# ---------------------------------------------------------------------------

_SCAN_CONFIGS_XML = f"""
<get_configs_response status="200" status_text="OK">
    <config id="{_VALID_UUID}">
        <name>Full and fast</name>
        <comment>Most NVTs</comment>
        <writable>0</writable>
        <predefined>0</predefined>
        <family_count>63<growing>1</growing></family_count>
        <nvt_count>98000<growing>1</growing></nvt_count>
        <usage_type>scan</usage_type>
    </config>
    <config id="{_VALID_UUID2}">
        <name>Custom web</name>
        <comment/>
        <writable>1</writable>
        <predefined>0</predefined>
        <family_count>2<growing>0</growing></family_count>
        <nvt_count>150<growing>0</growing></nvt_count>
        <usage_type>scan</usage_type>
    </config>
</get_configs_response>
"""

_SCANNERS_XML = f"""
<get_scanners_response status="200" status_text="OK">
    <scanner id="{_VALID_UUID}">
        <name>OpenVAS Default</name>
        <comment/>
        <host>/run/ospd/ospd-openvas.sock</host>
        <port>0</port>
        <type>2</type>
        <ca_pub/>
        <credential id=""><name/></credential>
    </scanner>
    <scanner id="{_VALID_UUID2}">
        <name>CVE</name>
        <comment>Matches known hosts</comment>
        <host/>
        <port>0</port>
        <type>3</type>
        <ca_pub/>
        <credential id=""><name/></credential>
    </scanner>
</get_scanners_response>
"""


def _gvm_failures() -> list:
    from gvm.errors import GvmError, GvmResponseError, GvmServerError

    return [
        pytest.param(GvmResponseError("400", "bad request"), "gvm_response_error", id="response"),
        pytest.param(GvmServerError("500", "internal error"), "gvm_server_error", id="server"),
        pytest.param(GvmError("boom"), "gvm_error", id="gvm"),
        pytest.param(OSError("refused"), "connection_error", id="connection"),
    ]


class TestListScanConfigs:
    async def test_returns_normalized_configs(self, gmp_session_mock):
        gmp_session_mock.get_scan_configs.return_value = ET.fromstring(_SCAN_CONFIGS_XML)
        assert await list_scan_configs() == [
            {
                "id": _VALID_UUID,
                "name": "Full and fast",
                "comment": "Most NVTs",
                "predefined": True,
                "family_count": 63,
                "nvt_count": 98000,
            },
            {
                "id": _VALID_UUID2,
                "name": "Custom web",
                "comment": "",
                "predefined": False,
                "family_count": 2,
                "nvt_count": 150,
            },
        ]

    async def test_missing_values_are_null_not_zero_or_false(self, gmp_session_mock):
        gmp_session_mock.get_scan_configs.return_value = ET.fromstring(
            f'<get_configs_response><config id="{_VALID_UUID}"><name>c</name></config>'
            "</get_configs_response>"
        )
        row = (await list_scan_configs())[0]
        assert row["predefined"] is None
        assert row["family_count"] is None
        assert row["nvt_count"] is None

    async def test_predefined_element_is_used_when_gvmd_sets_it(self, gmp_session_mock):
        gmp_session_mock.get_scan_configs.return_value = ET.fromstring(
            f'<get_configs_response><config id="{_VALID_UUID}"><predefined>1</predefined></config>'
            "</get_configs_response>"
        )
        assert (await list_scan_configs())[0]["predefined"] is True

    async def test_requests_more_than_the_default_page(self, gmp_session_mock):
        """Without rows=-1 gvmd returns one short default page and drops the rest."""
        gmp_session_mock.get_scan_configs.return_value = ET.fromstring("<get_configs_response/>")
        assert await list_scan_configs() == []
        gmp_session_mock.get_scan_configs.assert_called_once_with(filter_string="rows=-1")

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.get_scan_configs.side_effect = failure
        result = await list_scan_configs()
        assert result["error"] is True
        assert result["code"] == code


class TestListScanners:
    async def test_returns_normalized_scanners_without_connection_details(self, gmp_session_mock):
        """Exact match: the scanner's host (here a socket path) must not be exposed."""
        gmp_session_mock.get_scanners.return_value = ET.fromstring(_SCANNERS_XML)
        assert await list_scanners() == [
            {
                "id": _VALID_UUID,
                "name": "OpenVAS Default",
                "comment": "",
                "type": 2,
                "type_name": "openvas",
            },
            {
                "id": _VALID_UUID2,
                "name": "CVE",
                "comment": "Matches known hosts",
                "type": 3,
                "type_name": "cve",
            },
        ]

    @pytest.mark.parametrize(
        ("raw_type", "expected_type"), [("99", 99), ("", None)], ids=["unknown", "missing"]
    )
    async def test_unrecognised_type_has_empty_name(
        self, gmp_session_mock, raw_type, expected_type
    ):
        gmp_session_mock.get_scanners.return_value = ET.fromstring(
            f'<get_scanners_response><scanner id="{_VALID_UUID}"><name>s</name>'
            f"<type>{raw_type}</type></scanner></get_scanners_response>"
        )
        row = (await list_scanners())[0]
        assert row["type"] == expected_type
        assert row["type_name"] == ""

    async def test_requests_more_than_the_default_page(self, gmp_session_mock):
        """Without rows=-1 gvmd returns one short default page and drops the rest."""
        gmp_session_mock.get_scanners.return_value = ET.fromstring("<get_scanners_response/>")
        assert await list_scanners() == []
        gmp_session_mock.get_scanners.assert_called_once_with(filter_string="rows=-1")

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.get_scanners.side_effect = failure
        result = await list_scanners()
        assert result["error"] is True
        assert result["code"] == code


_FEEDS_XML = """
<get_feeds_response status="200" status_text="OK">
  <feed_owner_set>1</feed_owner_set>
  <feed_roles_set>1</feed_roles_set>
  <feed_resources_access>0</feed_resources_access>
  <feed>
    <type>NVT</type><name></name><version></version><description></description>
    <sync_not_available><error>Scanner is still starting</error></sync_not_available>
  </feed>
  <feed>
    <type>SCAP</type><name>Greenbone SCAP Feed</name><version>202612250506</version>
    <description>long text</description>
    <currently_syncing><timestamp>Fri Dec 25 05:06:00 2026</timestamp></currently_syncing>
  </feed>
  <feed>
    <type>GVMD_DATA</type><name>Greenbone Data Objects Feed</name>
    <version>202612250506</version><description>long text</description>
  </feed>
</get_feeds_response>
"""


class TestGetSystemInfo:
    @pytest.fixture(autouse=True)
    def _responses(self, gmp_session_mock):
        gmp_session_mock.get_version.return_value = ET.fromstring(
            "<get_version_response><version>22.7</version></get_version_response>"
        )
        gmp_session_mock.get_feeds.return_value = ET.fromstring(_FEEDS_XML)

    async def test_returns_version_and_feed_status(self):
        assert await get_system_info() == {
            "gmp_version": "22.7",
            "feed_owner_set": True,
            "feed_resources_access": False,
            "feeds": [
                {
                    "type": "NVT",
                    "name": "",
                    "version": "",
                    "syncing": None,
                    "status_error": "Scanner is still starting",
                },
                {
                    "type": "SCAP",
                    "name": "Greenbone SCAP Feed",
                    "version": "202612250506",
                    "syncing": True,
                    "status_error": "",
                },
                {
                    "type": "GVMD_DATA",
                    "name": "Greenbone Data Objects Feed",
                    "version": "202612250506",
                    "syncing": False,
                    "status_error": "",
                },
            ],
        }

    async def test_unreported_flags_are_null(self, gmp_session_mock):
        gmp_session_mock.get_feeds.return_value = ET.fromstring("<get_feeds_response/>")
        result = await get_system_info()
        assert result["feed_owner_set"] is None
        assert result["feed_resources_access"] is None
        assert result["feeds"] == []

    @pytest.mark.parametrize("value", ["2", "-1", "yes"])
    async def test_unexpected_flag_values_are_null(self, gmp_session_mock, value):
        gmp_session_mock.get_feeds.return_value = ET.fromstring(
            f"<r><feed_resources_access>{value}</feed_resources_access></r>"
        )
        assert (await get_system_info())["feed_resources_access"] is None

    @pytest.mark.parametrize("request_name", ["get_version", "get_feeds"])
    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, request_name, failure, code):
        getattr(gmp_session_mock, request_name).side_effect = failure
        result = await get_system_info()
        assert result["error"] is True
        assert result["code"] == code


class TestToolRegistration:
    async def test_new_tools_are_exposed_to_clients(self):
        names = {tool.name for tool in await mcp.list_tools()}
        assert {"list_scan_configs", "list_scanners"} <= names

    async def test_policy_recognises_every_exposed_tool(self):
        """A tool missing from KNOWN_TOOLS makes a valid policy entry log as unknown."""
        assert {tool.name for tool in await mcp.list_tools()} == KNOWN_TOOLS


# ---------------------------------------------------------------------------
# create_target
# ---------------------------------------------------------------------------


class TestCreateTarget:
    async def test_success(self, gmp_session_mock):
        resp = ET.fromstring(
            f'<create_target_response id="{_VALID_UUID}" status="201" status_text="OK"/>'
        )
        gmp_session_mock.create_target.return_value = resp
        result = await create_target(name="my-target", hosts="10.0.0.1")
        assert result["id"] == _VALID_UUID
        assert result["status"] == "201"

    async def test_empty_name_validation_error(self, gmp_session_mock):
        result = await create_target(name="   ", hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.create_target.assert_not_called()

    async def test_empty_hosts_validation_error(self, gmp_session_mock):
        result = await create_target(name="target", hosts="")
        assert result["error"] is True
        assert result["code"] == "validation_error"

    async def test_invalid_port_list_uuid_validation_error(self, gmp_session_mock):
        result = await create_target(name="target", hosts="10.0.0.1", port_list_id="not-a-uuid")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.create_target.assert_not_called()

    async def test_default_port_list_uuid_used_when_empty(self, gmp_session_mock):
        resp = ET.fromstring(
            f'<create_target_response id="{_VALID_UUID}" status="201" status_text="OK"/>'
        )
        gmp_session_mock.create_target.return_value = resp
        await create_target(name="t", hosts="10.0.0.1", port_list_id="")
        _, kwargs = gmp_session_mock.create_target.call_args
        assert kwargs["port_list_id"] == "730ef368-57e2-11e1-a90f-406186ea4fc5"

    async def test_gmp_response_error(self, gmp_session_mock):
        from gvm.errors import GvmResponseError

        gmp_session_mock.create_target.side_effect = GvmResponseError("400", "bad request")
        result = await create_target(name="t", hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"

    async def test_gmp_server_error(self, gmp_session_mock):
        from gvm.errors import GvmServerError

        gmp_session_mock.create_target.side_effect = GvmServerError("500", "internal error")
        result = await create_target(name="t", hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "gvm_server_error"

    async def test_gmp_error_returns_error_dict(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.create_target.side_effect = GvmError("fail")
        result = await create_target(name="t", hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_connection_error(self, gmp_session_mock):
        gmp_session_mock.create_target.side_effect = OSError("refused")
        result = await create_target(name="t", hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "connection_error"

    async def test_name_too_long_validation_error(self, gmp_session_mock):
        result = await create_target(name="a" * 256, hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.create_target.assert_not_called()


# ---------------------------------------------------------------------------
# list_tasks
# ---------------------------------------------------------------------------


class TestListTasks:
    async def test_returns_list(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        result = await list_tasks()
        assert isinstance(result, list)
        assert result[0]["id"] == _VALID_UUID
        assert result[0]["status"] == "Done"

    async def test_gmp_response_error(self, gmp_session_mock):
        from gvm.errors import GvmResponseError

        gmp_session_mock.get_tasks.side_effect = GvmResponseError("400", "bad request")
        result = await list_tasks()
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"

    async def test_gmp_server_error(self, gmp_session_mock):
        from gvm.errors import GvmServerError

        gmp_session_mock.get_tasks.side_effect = GvmServerError("500", "internal error")
        result = await list_tasks()
        assert result["error"] is True
        assert result["code"] == "gvm_server_error"

    async def test_gmp_error_returns_error_dict(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.get_tasks.side_effect = GvmError("fail")
        result = await list_tasks()
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_connection_error(self, gmp_session_mock):
        gmp_session_mock.get_tasks.side_effect = OSError("refused")
        result = await list_tasks()
        assert result["error"] is True
        assert result["code"] == "connection_error"

    async def test_filter_string_passed_through(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        await list_tasks(filter_string="name~weekly")
        gmp_session_mock.get_tasks.assert_called_once_with(filter_string="name~weekly")

    async def test_no_filter_passes_empty_string(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        await list_tasks()
        gmp_session_mock.get_tasks.assert_called_once_with(filter_string="")

    async def test_whitespace_only_filter_treated_as_empty(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        await list_tasks(filter_string="   ")
        gmp_session_mock.get_tasks.assert_called_once_with(filter_string="")

    async def test_filter_too_long_validation_error(self, gmp_session_mock):
        result = await list_tasks(filter_string="a" * 1001)
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_tasks.assert_not_called()

    async def test_filter_control_char_validation_error(self, gmp_session_mock):
        result = await list_tasks(filter_string="name~x\x00")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_tasks.assert_not_called()

    # ---------------------------------------------------------------------------

    async def test_row_carries_report_and_target_fields(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        row = (await list_tasks())[0]
        assert row["severity"] == 7.5
        assert row["last_report_date"] == "2026-01-30T17:25:28+01:00"
        assert row["last_report"] == _VALID_UUID2
        assert row["report_count"] == 3
        assert row["finished_report_count"] == 2
        assert row["trend"] == "same"
        assert row["target_id"] == _VALID_UUID
        assert row["target_name"] == "test-target"
        assert row["host_count"] == 1

    async def test_never_run_task_has_null_severity(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml(status="New", with_last_report=False)
        gmp_session_mock.get_targets.return_value = _target_xml()
        row = (await list_tasks())[0]
        assert row["severity"] is None
        assert row["last_report_date"] == ""
        assert row["last_report"] == ""

    async def test_unresolved_target_gives_null_host_count(self, gmp_session_mock):
        """A target that is deleted, in the trashcan, or beyond GVM's row cap."""
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id=_VALID_UUID2)
        gmp_session_mock.get_targets.return_value = _target_xml(tid=_VALID_UUID)
        row = (await list_tasks())[0]
        assert row["target_id"] == _VALID_UUID2
        assert row["host_count"] is None

    async def test_unparseable_max_hosts_gives_null_host_count(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml(max_hosts="")
        assert (await list_tasks())[0]["host_count"] is None

    async def test_targets_fetched_unpaged(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        await list_tasks()
        gmp_session_mock.get_targets.assert_called_once_with(filter_string="rows=-1 first=1")

    async def test_host_count_resolved_past_the_row_cap(self, gmp_session_mock):
        """gvmd clamps rows=-1 (1000 by default); later pages must still resolve."""
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id=_VALID_UUID2)
        gmp_session_mock.get_targets.side_effect = [
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=2),
            _targets_page_xml([(_VALID_UUID2, "254")], start=2, filtered=2),
        ]
        row = (await list_tasks())[0]
        assert row["host_count"] == 254
        assert [c.kwargs for c in gmp_session_mock.get_targets.call_args_list] == [
            {"filter_string": "rows=-1 first=1"},
            {"filter_string": "rows=-1 first=2"},
        ]

    async def test_target_paging_stops_when_gvmd_restarts_at_first_page(self, gmp_session_mock):
        """gvmd answers a first= past the end with page one again, never an empty page."""
        # The task's target is never found, so only the restart check ends the loop.
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id=_VALID_UUID3)
        gmp_session_mock.get_targets.side_effect = [
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=3),
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=3),
        ]
        row = (await list_tasks())[0]
        assert row["host_count"] is None
        assert gmp_session_mock.get_targets.call_count == 2

    async def test_target_paging_stops_once_referenced_targets_are_seen(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id=_VALID_UUID)
        gmp_session_mock.get_targets.side_effect = [
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=2),
            _targets_page_xml([(_VALID_UUID2, "254")], start=2, filtered=2),
        ]
        row = (await list_tasks())[0]
        assert row["host_count"] == 1
        assert gmp_session_mock.get_targets.call_count == 1

    async def test_target_paging_capped_degrades_to_null(
        self, gmp_session_mock, monkeypatch, caplog
    ):
        """Past GVM_TARGET_MAX_PAGES the remaining tasks get host_count null."""
        from openvas_mcp import server

        monkeypatch.setattr(server.cfg, "target_max_pages", 2)
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id=_VALID_UUID3)
        gmp_session_mock.get_targets.side_effect = [
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=3),
            _targets_page_xml([(_VALID_UUID2, "2")], start=2, filtered=3),
            _targets_page_xml([(_VALID_UUID3, "3")], start=3, filtered=3),
        ]
        with caplog.at_level("WARNING", logger="openvas_mcp.server"):
            rows = await list_tasks()
        assert isinstance(rows, list)
        assert rows[0]["host_count"] is None
        assert gmp_session_mock.get_targets.call_count == 2
        capped = [r for r in caplog.records if r.getMessage() == "target paging capped"]
        assert len(capped) == 1
        assert capped[0].unresolved == 1
        assert capped[0].resolved == 2

    def test_target_paging_cap_applies_without_needed(self, monkeypatch, caplog):
        """needed=None still honours the cap; there is no referenced set to count."""
        from unittest.mock import MagicMock

        from openvas_mcp import server

        monkeypatch.setattr(server.cfg, "target_max_pages", 1)
        gmp = MagicMock()
        gmp.get_targets.side_effect = [
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=2),
            _targets_page_xml([(_VALID_UUID2, "2")], start=2, filtered=2),
        ]
        with caplog.at_level("WARNING", logger="openvas_mcp.server"):
            counts = server._fetch_target_host_counts(gmp)
        assert counts == {_VALID_UUID: 1}
        assert gmp.get_targets.call_count == 1
        capped = [r for r in caplog.records if r.getMessage() == "target paging capped"]
        assert len(capped) == 1
        assert not hasattr(capped[0], "unresolved")

    async def test_zero_target_page_cap_is_unlimited(self, gmp_session_mock, monkeypatch):
        from openvas_mcp import server

        monkeypatch.setattr(server.cfg, "target_max_pages", 0)
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id=_VALID_UUID3)
        gmp_session_mock.get_targets.side_effect = [
            _targets_page_xml([(_VALID_UUID, "1")], start=1, filtered=3),
            _targets_page_xml([(_VALID_UUID2, "2")], start=2, filtered=3),
            _targets_page_xml([(_VALID_UUID3, "3")], start=3, filtered=3),
        ]
        row = (await list_tasks())[0]
        assert row["host_count"] == 3
        assert gmp_session_mock.get_targets.call_count == 3

    async def test_no_tasks_fetches_no_targets(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = ET.fromstring("<get_tasks_response/>")
        assert await list_tasks() == []
        gmp_session_mock.get_targets.assert_not_called()

    async def test_task_without_target_fetches_no_targets(self, gmp_session_mock):
        """A container task names no target, so there is nothing to resolve."""
        gmp_session_mock.get_tasks.return_value = _task_xml(target_id="")
        row = (await list_tasks())[0]
        assert row["host_count"] is None
        gmp_session_mock.get_targets.assert_not_called()

    async def test_unreadable_targets_degrade_to_null_host_count(self, gmp_session_mock):
        """An account that can read tasks but not targets keeps list_tasks."""
        from gvm.errors import GvmResponseError

        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.side_effect = GvmResponseError("403", "permission denied")
        rows = await list_tasks()
        assert isinstance(rows, list)
        assert rows[0]["id"] == _VALID_UUID
        assert rows[0]["severity"] == 7.5
        assert rows[0]["host_count"] is None

    async def test_unsupported_filter_keyword_rejected(self, gmp_session_mock):
        result = await list_tasks(filter_string="zzzbogus<4")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        assert "zzzbogus" in result["message"]
        gmp_session_mock.get_tasks.assert_not_called()

    async def test_relative_month_filter_accepted(self, gmp_session_mock):
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        await list_tasks(filter_string="severity>5 and last<-1M rows=-1")
        gmp_session_mock.get_tasks.assert_called_once_with(
            filter_string="severity>5 and last<-1M rows=-1"
        )


# start_scan
# ---------------------------------------------------------------------------


class TestStartScan:
    async def test_success(self, gmp_session_mock):
        gmp_session_mock.create_task.return_value = ET.fromstring(
            f'<create_task_response id="{_VALID_UUID}"/>'
        )
        gmp_session_mock.start_task.return_value = _start_task_xml()
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["task_id"] == _VALID_UUID
        assert result["report_id"] == _VALID_UUID2
        assert result["status"] == "started"

    async def test_missing_report_id_returns_empty_string(self, gmp_session_mock):
        gmp_session_mock.create_task.return_value = ET.fromstring(
            f'<create_task_response id="{_VALID_UUID}"/>'
        )
        gmp_session_mock.start_task.return_value = ET.fromstring("<start_task_response/>")
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["report_id"] == ""
        assert result["status"] == "started"

    async def test_empty_name_validation_error(self, gmp_session_mock):
        result = await start_scan(name="", target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.create_task.assert_not_called()

    async def test_invalid_target_uuid_validation_error(self, gmp_session_mock):
        result = await start_scan(name="scan", target_id="not-a-uuid")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.create_task.assert_not_called()

    async def test_invalid_scanner_uuid_validation_error(self, gmp_session_mock):
        result = await start_scan(name="scan", target_id=_VALID_UUID, scanner_id="bad")
        assert result["error"] is True
        assert result["code"] == "validation_error"

    async def test_invalid_scan_config_uuid_validation_error(self, gmp_session_mock):
        result = await start_scan(name="scan", target_id=_VALID_UUID, scan_config_id="bad")
        assert result["error"] is True
        assert result["code"] == "validation_error"

    async def test_gmp_response_error(self, gmp_session_mock):
        from gvm.errors import GvmResponseError

        gmp_session_mock.create_task.side_effect = GvmResponseError("400", "bad request")
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"

    async def test_gmp_server_error(self, gmp_session_mock):
        from gvm.errors import GvmServerError

        gmp_session_mock.create_task.side_effect = GvmServerError("500", "internal error")
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_server_error"

    async def test_gmp_error(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.create_task.side_effect = GvmError("fail")
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_connection_error(self, gmp_session_mock):
        gmp_session_mock.create_task.side_effect = OSError("refused")
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "connection_error"


# ---------------------------------------------------------------------------
# start_task
# ---------------------------------------------------------------------------


class TestStartTask:
    async def test_success(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = _task_xml(status="Done")
        gmp_session_mock.start_task.return_value = _start_task_xml()
        result = await start_task(task_id=_VALID_UUID)
        assert result["task_id"] == _VALID_UUID
        assert result["report_id"] == _VALID_UUID2
        assert result["status"] == "started"
        gmp_session_mock.start_task.assert_called_once_with(_VALID_UUID)

    async def test_startable_from_stopped(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = _task_xml(status="Stopped")
        gmp_session_mock.start_task.return_value = _start_task_xml()
        result = await start_task(task_id=_VALID_UUID)
        assert result["status"] == "started"

    async def test_invalid_uuid_validation_error(self, gmp_session_mock):
        result = await start_task(task_id="not-a-uuid")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_task.assert_not_called()
        gmp_session_mock.start_task.assert_not_called()

    async def test_task_not_found(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring("<get_tasks_response/>")
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"
        gmp_session_mock.start_task.assert_not_called()

    @pytest.mark.parametrize(
        "status", ["Requested", "Queued", "Running", "Stop Requested", "Processing"]
    )
    async def test_conflict_when_active(self, gmp_session_mock, status):
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "conflict"
        assert status in result["message"]
        gmp_session_mock.start_task.assert_not_called()

    async def test_missing_report_id_returns_empty_string(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = _task_xml(status="Done")
        gmp_session_mock.start_task.return_value = ET.fromstring(
            '<start_task_response status="202"/>'
        )
        result = await start_task(task_id=_VALID_UUID)
        assert result["report_id"] == ""
        assert result["status"] == "started"

    async def test_gmp_response_error(self, gmp_session_mock):
        from gvm.errors import GvmResponseError

        gmp_session_mock.get_task.side_effect = GvmResponseError("400", "bad request")
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"

    async def test_gmp_server_error(self, gmp_session_mock):
        from gvm.errors import GvmServerError

        gmp_session_mock.get_task.side_effect = GvmServerError("500", "internal error")
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_server_error"

    async def test_gmp_error(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.get_task.side_effect = GvmError("fail")
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_connection_error(self, gmp_session_mock):
        gmp_session_mock.get_task.side_effect = OSError("refused")
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "connection_error"

    async def test_start_rejected_after_status_read(self, gmp_session_mock):
        """GVM stays authoritative: the status pre-check is advisory (TOCTOU)."""
        from gvm.errors import GvmResponseError

        gmp_session_mock.get_task.return_value = _task_xml(status="Done")
        gmp_session_mock.start_task.side_effect = GvmResponseError("400", "Task is active already")
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"


# ---------------------------------------------------------------------------
# stop_scan
# ---------------------------------------------------------------------------


def _stop_task_xml(status: str = "200") -> ET.Element:
    return ET.fromstring(f'<stop_task_response status="{status}"/>')


class TestStopScan:
    @pytest.mark.parametrize(
        ("gmp_status", "expected"), [("200", "stopped"), ("202", "stop_requested")]
    )
    async def test_reports_whether_the_stop_has_completed(
        self, gmp_session_mock, gmp_status, expected
    ):
        gmp_session_mock.get_task.return_value = _task_xml(status="Running")
        gmp_session_mock.stop_task.return_value = _stop_task_xml(gmp_status)
        result = await stop_scan(task_id=_VALID_UUID)
        assert result == {"task_id": _VALID_UUID, "status": expected}
        gmp_session_mock.stop_task.assert_called_once_with(_VALID_UUID)

    @pytest.mark.parametrize("status", ["Queued", "Stop Requested", "Some New State"])
    async def test_other_states_are_left_to_gvm(self, gmp_session_mock, status):
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        gmp_session_mock.stop_task.return_value = _stop_task_xml()
        result = await stop_scan(task_id=_VALID_UUID)
        assert result["status"] == "stopped"

    @pytest.mark.parametrize("status", ["New", "Done", "Stopped", "Interrupted"])
    async def test_conflict_when_not_running(self, gmp_session_mock, status):
        """gvmd answers 200 here, which would read as a scan having been stopped."""
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        result = await stop_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "conflict"
        assert status in result["message"]
        gmp_session_mock.stop_task.assert_not_called()

    async def test_requested_scan_is_not_stopped_yet(self, gmp_session_mock):
        """gvmd marks it Stopped, but still hands it to the scanner, which runs it."""
        gmp_session_mock.get_task.return_value = _task_xml(status="Requested")
        result = await stop_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_ready"
        gmp_session_mock.stop_task.assert_not_called()

    async def test_invalid_uuid_validation_error(self, gmp_session_mock):
        result = await stop_scan(task_id="not-a-uuid")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_task.assert_not_called()

    async def test_task_not_found(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring("<get_tasks_response/>")
        result = await stop_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"
        gmp_session_mock.stop_task.assert_not_called()

    async def test_gmp_and_connection_errors_are_mapped(self, gmp_session_mock):
        from gvm.errors import GvmError, GvmResponseError, GvmServerError

        gmp_session_mock.get_task.return_value = _task_xml(status="Running")
        for exc, code in [
            (GvmResponseError("400", "Permission denied"), "gvm_response_error"),
            (GvmServerError("500", "internal error"), "gvm_server_error"),
            (GvmError("fail"), "gvm_error"),
            (OSError("refused"), "connection_error"),
        ]:
            gmp_session_mock.stop_task.side_effect = exc
            result = await stop_scan(task_id=_VALID_UUID)
            assert result["error"] is True
            assert result["code"] == code

    async def test_client_may_stop_a_scan_outside_its_allowed_cidrs(
        self, gmp_session_mock, cidr_restricted_policy
    ):
        gmp_session_mock.get_task.return_value = _task_xml(status="Running")
        gmp_session_mock.get_target.return_value = _target_xml(hosts="192.168.1.1")
        gmp_session_mock.stop_task.return_value = _stop_task_xml()
        result = await stop_scan(task_id=_VALID_UUID)
        assert result["status"] == "stopped"

    async def test_does_not_wait_for_a_scan_launch(self, gmp_session_mock):
        from openvas_mcp.server import _scan_start_lock

        gmp_session_mock.get_task.return_value = _task_xml(status="Running")
        gmp_session_mock.stop_task.return_value = _stop_task_xml()
        async with _scan_start_lock:
            result = await asyncio.wait_for(stop_scan(task_id=_VALID_UUID), timeout=5)
        assert result["status"] == "stopped"

    async def test_registered_and_known_to_the_policy(self):
        assert "stop_scan" in {tool.name for tool in await mcp.list_tools()}
        assert "stop_scan" in KNOWN_TOOLS


# ---------------------------------------------------------------------------
# resume_scan
# ---------------------------------------------------------------------------


def _resume_task_xml(report_id: str = _VALID_UUID2) -> ET.Element:
    return ET.fromstring(
        f'<resume_task_response status="202"><report_id>{report_id}</report_id>'
        "</resume_task_response>"
    )


class TestResumeScan:
    @pytest.mark.parametrize("status", ["Stopped", "Interrupted"])
    async def test_resumes_an_unfinished_scan(self, gmp_session_mock, status):
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        gmp_session_mock.resume_task.return_value = _resume_task_xml()
        result = await resume_scan(task_id=_VALID_UUID)
        assert result == {
            "task_id": _VALID_UUID,
            "report_id": _VALID_UUID2,
            "status": "resumed",
        }
        gmp_session_mock.resume_task.assert_called_once_with(_VALID_UUID)
        gmp_session_mock.start_task.assert_not_called()

    @pytest.mark.parametrize("status", ["New", "Done", "Requested", "Running", "Stop Requested"])
    async def test_conflict_when_there_is_nothing_to_resume(self, gmp_session_mock, status):
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        result = await resume_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "conflict"
        assert status in result["message"]
        gmp_session_mock.resume_task.assert_not_called()

    async def test_invalid_uuid_validation_error(self, gmp_session_mock):
        result = await resume_scan(task_id="not-a-uuid")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_task.assert_not_called()

    async def test_task_not_found(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring("<get_tasks_response/>")
        result = await resume_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"
        gmp_session_mock.resume_task.assert_not_called()

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.get_task.return_value = _task_xml(status="Stopped")
        gmp_session_mock.resume_task.side_effect = failure
        result = await resume_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == code

    async def test_rate_limited_when_limit_reached(self, gmp_session_mock):
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"], allowed_cidrs=["*"], max_concurrent_scans=1
                )
            )
        )
        gmp_session_mock.get_task.return_value = _task_xml(status="Stopped")
        gmp_session_mock.get_tasks.return_value = _task_xml(tid=_VALID_UUID2, status="Running")
        try:
            result = await resume_scan(task_id=_VALID_UUID)
        finally:
            set_policy(original)
        assert result["error"] is True
        assert result["code"] == "rate_limited"
        gmp_session_mock.resume_task.assert_not_called()

    async def test_registered_and_known_to_the_policy(self):
        assert "resume_scan" in {tool.name for tool in await mcp.list_tools()}
        assert "resume_scan" in KNOWN_TOOLS


# ---------------------------------------------------------------------------
# fetch_scan_results
# ---------------------------------------------------------------------------


class TestFetchScanResults:
    def _make_report_resp(self, severity: float = 5.0) -> ET.Element:
        return ET.fromstring(f"""
        <get_reports_response>
            <report id="{_VALID_UUID2}">
                <results>
                    <result id="{_VALID_UUID}">
                        <name>Test Vuln</name>
                        <host>10.0.0.1</host>
                        <port>80/tcp</port>
                        <severity>{severity}</severity>
                        <threat>Medium</threat>
                        <description>A test finding</description>
                        <nvt><refs><ref type="cve" id="CVE-2024-1234"/></refs></nvt>
                    </result>
                </results>
            </report>
        </get_reports_response>
        """)

    async def test_task_not_found_returns_error_dict(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring("<get_task_response/>")
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"

    async def test_no_report_returns_error_dict(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring(f"""
        <get_task_response>
            <task id="{_VALID_UUID}">
                <name>t</name><status>New</status><progress>0</progress>
            </task>
        </get_task_response>
        """)
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"

    def _task_with_report(self):
        return ET.fromstring(f"""
        <get_task_response>
            <task id="{_VALID_UUID}">
                <name>t</name><status>Done</status><progress>100</progress>
                <last_report><report id="{_VALID_UUID2}"/></last_report>
            </task>
        </get_task_response>
        """)

    async def test_results_returned_above_min_severity(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = self._task_with_report()
        gmp_session_mock.get_report.return_value = self._make_report_resp(severity=9.0)
        result = await fetch_scan_results(task_id=_VALID_UUID, min_severity=7.0)
        assert isinstance(result, list)
        assert len(result) == 1
        assert result[0]["severity"] == 9.0

    async def test_severity_filter(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = self._task_with_report()
        gmp_session_mock.get_report.return_value = self._make_report_resp(severity=5.0)
        result = await fetch_scan_results(task_id=_VALID_UUID, min_severity=7.0)
        assert isinstance(result, list)
        assert result == []

    async def test_invalid_severity_text_defaults_to_zero(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = self._task_with_report()
        gmp_session_mock.get_report.return_value = ET.fromstring(f"""
        <get_reports_response>
            <report id="{_VALID_UUID2}">
                <results>
                    <result id="{_VALID_UUID}">
                        <name>Bad Severity</name>
                        <host>10.0.0.1</host><port>80/tcp</port>
                        <severity>not-a-number</severity>
                        <threat>Low</threat><description/>
                    </result>
                </results>
            </report>
        </get_reports_response>
        """)
        result = await fetch_scan_results(task_id=_VALID_UUID, min_severity=0.0)
        assert isinstance(result, list)
        assert result[0]["severity"] == 0.0

    async def test_min_severity_out_of_range(self, gmp_session_mock):
        result = await fetch_scan_results(task_id=_VALID_UUID, min_severity=11.0)
        assert result["error"] is True
        assert result["code"] == "validation_error"

    async def test_invalid_task_uuid(self, gmp_session_mock):
        result = await fetch_scan_results(task_id="not-a-uuid")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_task.assert_not_called()

    async def test_gmp_response_error(self, gmp_session_mock):
        from gvm.errors import GvmResponseError

        gmp_session_mock.get_task.side_effect = GvmResponseError("400", "bad request")
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_response_error"

    async def test_gmp_server_error(self, gmp_session_mock):
        from gvm.errors import GvmServerError

        gmp_session_mock.get_task.side_effect = GvmServerError("500", "internal error")
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_server_error"

    async def test_gmp_error(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.get_task.side_effect = GvmError("fail")
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_connection_error(self, gmp_session_mock):
        gmp_session_mock.get_task.side_effect = OSError("refused")
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "connection_error"


# ---------------------------------------------------------------------------
# list_reports / get_report
# ---------------------------------------------------------------------------


def _report_xml(results: str = "", total: int = 3, filtered: int = 2) -> ET.Element:
    """A get_reports response, including the deprecated counts gvmd still sends."""
    return ET.fromstring(f"""
    <get_reports_response status="200" status_text="OK">
        <report id="{_VALID_UUID}">
            <name>2026-12-21T10:00:00Z</name>
            <creation_time>2026-12-21T09:59:00Z</creation_time>
            <task id="{_VALID_UUID2}"><name>weekly</name></task>
            <report id="{_VALID_UUID}">
                <scan_run_status>Done</scan_run_status>
                <hosts><count>4</count></hosts>
                <task id="{_VALID_UUID2}"><name>weekly</name><target id="{_VALID_UUID3}">
                    <name>lab</name></target></task>
                <scan_start>2026-12-21T10:00:00Z</scan_start>
                <results>{results}</results>
                <result_count>{total}<full>{total}</full><filtered>{filtered}</filtered>
                    <critical><full>1</full><filtered>1</filtered></critical>
                    <hole deprecated="1"><full>1</full><filtered>0</filtered></hole>
                    <high><full>1</full><filtered>0</filtered></high>
                    <medium><full>1</full><filtered>1</filtered></medium>
                    <low><full>0</full><filtered>0</filtered></low>
                    <log><full>0</full><filtered>0</filtered></log>
                    <false_positive><full>0</full><filtered>0</filtered></false_positive>
                </result_count>
                <severity><full>9.9</full><filtered>9.8</filtered></severity>
                <scan_end>2026-12-21T10:06:00Z</scan_end>
            </report>
        </report>
    </get_reports_response>
    """)


_REPORT_ROW = {
    "id": _VALID_UUID,
    "task_id": _VALID_UUID2,
    "task_name": "weekly",
    "target_id": _VALID_UUID3,
    "target_name": "lab",
    "status": "Done",
    "created": "2026-12-21T09:59:00Z",
    "scan_start": "2026-12-21T10:00:00Z",
    "scan_end": "2026-12-21T10:06:00Z",
    "host_count": 4,
    "severity": 9.8,
    "result_count": 2,
    "total_result_count": 3,
    "severity_counts": {
        "critical": 1,
        "high": 0,
        "medium": 1,
        "low": 0,
        "log": 0,
        "false_positive": 0,
    },
}


def _result_xml(rid: str, severity: str, qod: str = "80") -> str:
    return f"""<result id="{rid}"><name>Vuln {rid}</name><host>10.0.0.1<hostname/></host>
        <port>443/tcp</port><nvt oid="1"><refs><ref type="cve" id="CVE-2026-1"/></refs></nvt>
        <threat>High</threat><severity>{severity}</severity>
        <qod><value>{qod}</value></qod><description>d</description></result>"""


class TestListReports:
    async def test_returns_report_metadata(self, gmp_session_mock):
        gmp_session_mock.get_reports.return_value = _report_xml()
        assert await list_reports() == [_REPORT_ROW]

    async def test_asks_gvm_for_the_filtered_list_without_results(self, gmp_session_mock):
        gmp_session_mock.get_reports.return_value = ET.fromstring("<get_reports_response/>")
        assert await list_reports(filter_string=f" task_id={_VALID_UUID} rows=-1 ") == []
        gmp_session_mock.get_reports.assert_called_once_with(
            filter_string=f"task_id={_VALID_UUID} rows=-1", details=False
        )

    async def test_unreported_values_are_null(self, gmp_session_mock):
        gmp_session_mock.get_reports.return_value = ET.fromstring(
            f'<get_reports_response><report id="{_VALID_UUID}"/></get_reports_response>'
        )
        [row] = await list_reports()
        assert row["id"] == _VALID_UUID
        assert row["task_id"] == ""
        for key in ("severity", "host_count", "result_count", "total_result_count"):
            assert row[key] is None
        assert set(row["severity_counts"].values()) == {None}

    @pytest.mark.parametrize(
        "term",
        ["task~weekly", "scan_start>-7d", "critical>0", "sort-reverse=scan_start", "status=Done"],
    )
    async def test_accepts_report_columns(self, gmp_session_mock, term):
        gmp_session_mock.get_reports.return_value = _report_xml()
        assert isinstance(await list_reports(filter_string=term), list)

    @pytest.mark.parametrize(
        "term",
        ["rows=2.5", "first=1.5", "min_qod=101", "min_qod=-1", "min_qod=70.5"],
    )
    async def test_rejects_invalid_control_values(self, gmp_session_mock, term):
        result = await list_reports(filter_string=term)
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_reports.assert_not_called()

    @pytest.mark.parametrize(
        "term",
        ["target=lab", "last>-7d", "total>1", "comment=x", "sort=trend", "hosts=lab", "date>soon"],
    )
    async def test_rejects_terms_gvm_ignores_for_reports(self, gmp_session_mock, term):
        """Some of these work in list_tasks, but gvmd drops them silently for reports."""
        result = await list_reports(filter_string=term)
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_reports.assert_not_called()

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.get_reports.side_effect = failure
        result = await list_reports()
        assert result["error"] is True
        assert result["code"] == code


class TestGetReport:
    async def test_returns_metadata_and_results_by_severity(self, gmp_session_mock):
        gmp_session_mock.get_report.return_value = _report_xml(
            _result_xml("a", "5.0") + _result_xml("b", "9.8", qod="97")
        )
        report = await get_report(report_id=_VALID_UUID)
        results = report.pop("results")
        assert report == {**_REPORT_ROW, "truncated": False}
        assert [r["id"] for r in results] == ["b", "a"]
        assert results[0] == {
            "id": "b",
            "name": "Vuln b",
            "host": "10.0.0.1",
            "port": "443/tcp",
            "severity": 9.8,
            "threat": "High",
            "qod": 97,
            "description": "d",
            "cve": ["CVE-2026-1"],
        }

    @pytest.mark.parametrize(
        ("kwargs", "expected"),
        [
            ({}, "min_qod=70 severity>-0.001"),
            ({"min_severity": 7.0, "min_qod": 0}, "min_qod=0 severity>6.999"),
            # Scores have one decimal, so this is 9.9 and up. gvmd must not count 9.8.
            ({"min_severity": 9.8001}, "min_qod=70 severity>9.899"),
            ({"min_severity": 10.0}, "min_qod=70 severity>9.999"),
        ],
    )
    async def test_passes_thresholds_to_gvm(self, gmp_session_mock, kwargs, expected):
        gmp_session_mock.get_report.return_value = _report_xml()
        await get_report(report_id=_VALID_UUID, **kwargs)
        gmp_session_mock.get_report.assert_called_once_with(
            _VALID_UUID, filter_string=expected, ignore_pagination=True, details=True
        )

    @pytest.mark.parametrize("value", ["NaN", "Infinity"])
    async def test_non_finite_severity_is_not_returned(self, gmp_session_mock, value):
        """JSON has no NaN or Infinity."""
        response = _report_xml(_result_xml("a", value))
        response.find("report/report/severity/filtered").text = value
        gmp_session_mock.get_report.return_value = response
        report = await get_report(report_id=_VALID_UUID)
        assert report["severity"] is None
        assert report["results"][0]["severity"] == 0.0

    async def test_results_are_capped(self, gmp_session_mock, monkeypatch):
        monkeypatch.setattr("openvas_mcp.server.cfg.report_max_results", 1)
        gmp_session_mock.get_report.return_value = _report_xml(
            _result_xml("a", "5.0") + _result_xml("b", "9.8")
        )
        report = await get_report(report_id=_VALID_UUID)
        assert [r["id"] for r in report["results"]] == ["b"]
        assert report["truncated"] is True
        assert report["result_count"] == 2

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"report_id": "nope"},
            {"report_id": _VALID_UUID, "min_severity": 10.1},
            {"report_id": _VALID_UUID, "min_severity": float("nan")},
            {"report_id": _VALID_UUID, "min_qod": 101},
            {"report_id": _VALID_UUID, "min_qod": -1},
        ],
    )
    async def test_invalid_arguments(self, gmp_session_mock, kwargs):
        result = await get_report(**kwargs)
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_report.assert_not_called()

    async def test_report_not_found(self, gmp_session_mock):
        gmp_session_mock.get_report.return_value = ET.fromstring("<get_reports_response/>")
        result = await get_report(report_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.get_report.side_effect = failure
        result = await get_report(report_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == code


# ---------------------------------------------------------------------------
# delete_target / delete_task
# ---------------------------------------------------------------------------


class TestDeleteTarget:
    async def test_moves_the_target_to_the_trashcan(self, gmp_session_mock):
        gmp_session_mock.delete_target.return_value = ET.fromstring(
            '<delete_target_response status="200"/>'
        )
        result = await delete_target(target_id=_VALID_UUID)
        assert result == {"target_id": _VALID_UUID, "status": "moved_to_trashcan"}
        gmp_session_mock.delete_target.assert_called_once_with(_VALID_UUID, ultimate=False)

    async def test_invalid_uuid(self, gmp_session_mock):
        result = await delete_target(target_id="nope")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.delete_target.assert_not_called()

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.delete_target.side_effect = failure
        result = await delete_target(target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == code


class TestDeleteTask:
    @pytest.fixture(autouse=True)
    def _responses(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = _task_xml(status="Done")
        gmp_session_mock.delete_task.return_value = ET.fromstring(
            '<delete_task_response status="200"/>'
        )

    async def test_moves_the_task_to_the_trashcan(self, gmp_session_mock):
        result = await delete_task(task_id=_VALID_UUID)
        assert result == {"task_id": _VALID_UUID, "status": "moved_to_trashcan"}
        gmp_session_mock.delete_task.assert_called_once_with(_VALID_UUID, ultimate=False)

    async def test_accepted_request_is_not_reported_as_deleted(self, gmp_session_mock):
        """gvmd answers 202 when it has not deleted the task, and may never do so."""
        gmp_session_mock.delete_task.return_value = ET.fromstring(
            '<delete_task_response status="202"/>'
        )
        result = await delete_task(task_id=_VALID_UUID)
        assert result["status"] == "delete_requested"

    @pytest.mark.parametrize(
        "status", ["Requested", "Queued", "Running", "Stop Requested", "Processing"]
    )
    async def test_active_task_is_not_deleted(self, gmp_session_mock, status):
        """gvmd would stop the scan, which is stop_scan's job and unsafe when Requested."""
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        result = await delete_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "conflict"
        assert status in result["message"]
        gmp_session_mock.delete_task.assert_not_called()

    @pytest.mark.parametrize("status", ["", "Some New State"])
    async def test_task_with_unknown_status_is_not_deleted(self, gmp_session_mock, status):
        """It might be active, and deleting an active task stops its scan."""
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        result = await delete_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "conflict"
        gmp_session_mock.delete_task.assert_not_called()

    async def test_task_not_found(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring("<get_tasks_response/>")
        result = await delete_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "not_found"
        gmp_session_mock.delete_task.assert_not_called()

    async def test_invalid_uuid(self, gmp_session_mock):
        result = await delete_task(task_id="nope")
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_task.assert_not_called()

    async def test_waits_for_a_scan_launch(self, gmp_session_mock, scan_lock):
        """Otherwise a task being started could be deleted after its status was read."""
        async with scan_lock:
            pending = asyncio.create_task(delete_task(task_id=_VALID_UUID))
            await asyncio.sleep(0.05)
            gmp_session_mock.get_task.assert_not_called()
        assert (await pending)["status"] == "moved_to_trashcan"

    async def test_cancelled_while_waiting_deletes_nothing(self, gmp_session_mock, scan_lock):
        async with scan_lock:
            pending = asyncio.create_task(delete_task(task_id=_VALID_UUID))
            await asyncio.sleep(0.05)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
        await asyncio.sleep(0.05)
        gmp_session_mock.get_task.assert_not_called()

    async def test_cancelled_delete_keeps_scan_launches_waiting(self, gmp_session_mock, scan_lock):
        """Cancelling cannot stop the worker thread, which may still delete the task."""
        reading, resume = threading.Event(), threading.Event()

        def _slow_read(_task_id):
            reading.set()
            resume.wait(5)
            return _task_xml(status="Done")

        gmp_session_mock.get_task.side_effect = _slow_read
        pending = asyncio.create_task(delete_task(task_id=_VALID_UUID))
        try:
            assert await asyncio.to_thread(reading.wait, 5)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            assert scan_lock.locked()
        finally:
            resume.set()
        await asyncio.wait_for(scan_lock.acquire(), timeout=5)
        scan_lock.release()
        gmp_session_mock.delete_task.assert_called_once()

    async def test_refusals_do_not_wait_for_a_scan_launch(self, deny_all_policy, scan_lock):
        async with scan_lock:
            result = await asyncio.wait_for(delete_task(task_id=_VALID_UUID), timeout=1)
        assert result["code"] == "forbidden"

    @pytest.mark.parametrize(("failure", "code"), _gvm_failures())
    async def test_failure_returns_error_dict(self, gmp_session_mock, failure, code):
        gmp_session_mock.delete_task.side_effect = failure
        result = await delete_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == code


# ---------------------------------------------------------------------------
# get_scan_status
# ---------------------------------------------------------------------------


def _make_ctx() -> MagicMock:
    ctx = MagicMock()
    ctx.report_progress = AsyncMock()
    ctx.info = AsyncMock()
    return ctx


class TestGetScanStatus:
    async def test_invalid_uuid_returns_error(self, gmp_session_mock):
        result = await get_scan_status("not-a-uuid", _make_ctx())
        assert result["error"] is True
        assert result["code"] == "validation_error"
        gmp_session_mock.get_task.assert_not_called()

    async def test_task_not_found(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring("<get_tasks_response/>")
        result = await get_scan_status(_VALID_UUID, _make_ctx())
        assert result["error"] is True
        assert result["code"] == "not_found"

    async def test_done_returns_immediately(self, gmp_session_mock):
        ctx = _make_ctx()
        gmp_session_mock.get_task.return_value = ET.fromstring(f"""
        <get_tasks_response>
            <task id="{_VALID_UUID}">
                <name>test</name>
                <status>Done</status>
                <progress>100</progress>
            </task>
        </get_tasks_response>
        """)
        result = await get_scan_status(_VALID_UUID, ctx)
        assert result["status"] == "Done"
        ctx.report_progress.assert_called_once_with(100, 100)

    @pytest.mark.parametrize("status", ["Done", "Stopped", "Error", "Interrupted"])
    async def test_finished_scan_is_not_polled_again(self, gmp_session_mock, status):
        gmp_session_mock.get_task.return_value = _task_xml(status=status)
        with patch("asyncio.sleep", side_effect=AssertionError("polled again")):
            result = await get_scan_status(_VALID_UUID, _make_ctx())
        assert result["status"] == status

    async def test_polls_until_terminal(self, gmp_session_mock):
        ctx = _make_ctx()
        running = ET.fromstring(f"""
        <get_tasks_response>
            <task id="{_VALID_UUID}">
                <name>test</name><status>Running</status><progress>50</progress>
            </task>
        </get_tasks_response>
        """)
        done = ET.fromstring(f"""
        <get_tasks_response>
            <task id="{_VALID_UUID}">
                <name>test</name><status>Done</status><progress>100</progress>
            </task>
        </get_tasks_response>
        """)
        gmp_session_mock.get_task.side_effect = [running, done]

        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await get_scan_status(_VALID_UUID, ctx)

        assert result["status"] == "Done"
        assert gmp_session_mock.get_task.call_count == 2

    async def test_gvm_error_returns_error(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.get_task.side_effect = GvmError("fail")
        result = await get_scan_status(_VALID_UUID, _make_ctx())
        assert result["error"] is True
        assert result["code"] == "gvm_error"

    async def test_returns_same_row_shape_as_list_tasks(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        gmp_session_mock.get_target.return_value = _target_xml()
        result = await get_scan_status(_VALID_UUID, _make_ctx())

        gmp_session_mock.get_tasks.return_value = _task_xml()
        expected = (await list_tasks())[0]
        assert result == expected
        assert result["severity"] == 7.5
        assert result["host_count"] == 1

    async def test_target_resolved_once_across_polls(self, gmp_session_mock):
        running = _task_xml(status="Running")
        gmp_session_mock.get_task.side_effect = [running, running, _task_xml(status="Done")]
        gmp_session_mock.get_target.return_value = _target_xml()

        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await get_scan_status(_VALID_UUID, _make_ctx())

        assert result["status"] == "Done"
        assert gmp_session_mock.get_task.call_count == 3
        gmp_session_mock.get_target.assert_called_once_with(_VALID_UUID)
        assert result["host_count"] == 1

    async def test_unreadable_target_does_not_break_monitoring(self, gmp_session_mock):
        from gvm.errors import GvmError

        gmp_session_mock.get_task.return_value = _task_xml()
        gmp_session_mock.get_target.side_effect = GvmError("permission denied")
        result = await get_scan_status(_VALID_UUID, _make_ctx())
        assert result["status"] == "Done"
        assert result["host_count"] is None

    async def test_failed_target_resolution_retried_on_next_poll(self, gmp_session_mock):
        """A transient failure must not pin host_count to null for the whole poll."""
        from gvm.errors import GvmError

        running = _task_xml(status="Running")
        gmp_session_mock.get_task.side_effect = [running, running, _task_xml(status="Done")]
        gmp_session_mock.get_target.side_effect = [GvmError("transient"), _target_xml()]

        with patch("asyncio.sleep", new_callable=AsyncMock):
            result = await get_scan_status(_VALID_UUID, _make_ctx())

        assert result["host_count"] == 1
        assert gmp_session_mock.get_target.call_count == 2

    async def test_task_without_target_skips_target_lookup(self, gmp_session_mock):
        gmp_session_mock.get_task.return_value = ET.fromstring(f"""
        <get_tasks_response>
            <task id="{_VALID_UUID}">
                <name>test</name><status>Done</status><progress>100</progress>
            </task>
        </get_tasks_response>
        """)
        result = await get_scan_status(_VALID_UUID, _make_ctx())
        assert result["host_count"] is None
        gmp_session_mock.get_target.assert_not_called()


# ---------------------------------------------------------------------------
# Filter validation
# ---------------------------------------------------------------------------


class TestValidateFilter:
    """gvmd drops a term it cannot parse without reporting it, silently widening the
    result set, so the boundary rejects anything gvmd would not honour."""

    @pytest.mark.parametrize(
        "filter_string",
        [
            "",
            "name~weekly",
            "status=Done",
            "severity>5 and last<-1M rows=-1",
            "severity>5 or total<4",
            "not status=Done",
            "AND",
            "last<2026-08-01",
            "last<2026-08-01T14:30",
            "last<2026-08-01T14:30:00",
            'last<"2026-08-01 14:30"',
            "created<2024-02-29",  # leap day
            "created>-30d",
            "modified<-1m",  # minutes: odd, but valid GMP
            "rows=-1",
            "first=1",
            "min_qod=70",
            "apply_overrides=1",
            "sort=severity",
            "sort-reverse=name",
            "severity>5.5",
            'name="my weekly task"',
            "weekly",  # bare word: free-text search
            "name!=weekly",
            "name!~weekly",
            "tag=reports rows=20",
        ],
    )
    def test_accepts(self, filter_string):
        from openvas_mcp.server import _validate_filter

        assert _validate_filter(filter_string) is None

    @pytest.mark.parametrize(
        ("filter_string", "expected_in_message"),
        [
            ("zzzbogus<4", "zzzbogus"),
            ("progress>50", "progress"),  # a real task element, but not a filter column
            ("levels=hml", "levels"),
            ("severity>5 and config~full", "config"),
            ("last<-1x", "date"),
            ("last<yesterday", "date"),
            ("created>lastweek", "date"),
            # Well-shaped but not real: gvmd compares these against a nonsense value,
            # so "<" matches every task.
            ("last<2026-13-01", "date"),
            ("last<2026-00-10", "date"),
            ("last<2026-02-30", "date"),
            ("created<2025-02-29", "date"),  # not a leap year
            ("last<2026-08-14T25:00", "date"),
            ("last<2026-08-14T23:60", "date"),
            ("last<2026-08-14T23:59:60", "date"),
            # gvmd parses these but discards the offset, reading the wall-clock part in
            # its own timezone — Z and +05:00 select the same rows as no offset at all.
            ("last<2026-08-14T02:15:00+02:00", "UTC offset"),
            ("last<2026-08-14T02:15:00+0200", "UTC offset"),
            ("last<2026-08-14T02:15:00Z", "UTC offset"),
            ("last<2026-08-14T02:15Z", "UTC offset"),
            ("last<2026-08-14T02:15:00-05:30", "UTC offset"),
            ("last<2026-08-14T02:15:00.123Z", "date"),
            # Accepted by datetime.fromisoformat from 3.11, but not an ISO date to gvmd.
            ("last<20260814", "date"),
            ("last<2026-W33", "date"),
            ("last<2026-08-14T02:15:00+02", "date"),
            ("severity>high", "number"),
            ("rows=all", "number"),
            ("min_qod=high", "number"),
            ("apply_overrides=yes", "apply_overrides"),
            ("sort=zzzbogus", "sort"),
            ('name="unbalanced', "double quote"),
        ],
    )
    def test_rejects(self, filter_string, expected_in_message):
        from openvas_mcp.server import _validate_filter

        err = _validate_filter(filter_string)
        assert err is not None
        assert err["code"] == "validation_error"
        assert expected_in_message in err["message"]

    async def test_emitted_last_report_date_is_rejected_with_the_value_to_use(
        self, gmp_session_mock
    ):
        from openvas_mcp.server import _validate_filter

        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        emitted = (await list_tasks())[0]["last_report_date"]
        assert emitted == "2026-01-30T17:25:28+01:00"
        err = _validate_filter(f"last<{emitted}")
        assert err is not None
        assert "UTC offset" in err["message"]
        # The error names the exact value to send instead, and that value is accepted.
        assert "'2026-01-30T17:25:28'" in err["message"]
        assert _validate_filter("last<2026-01-30T17:25:28") is None

    def test_date_error_explains_month_versus_minute_units(self):
        from openvas_mcp.server import _validate_filter

        err = _validate_filter("last<-1x")
        assert err is not None
        assert "M is months" in err["message"]

    def test_unknown_keyword_error_lists_supported_keywords(self):
        from openvas_mcp.server import _validate_filter

        err = _validate_filter("zzzbogus<4")
        assert err is not None
        assert "severity" in err["message"]
        assert "sort-reverse" in err["message"]

    def test_warn_mode_passes_rejected_term_through(self, monkeypatch):
        from openvas_mcp import server

        monkeypatch.setattr(server.cfg, "mcp_filter_validation", "warn")
        assert server._validate_filter("zzzbogus<4") is None

    async def test_warn_mode_reaches_gvm(self, gmp_session_mock, monkeypatch):
        from openvas_mcp import server

        monkeypatch.setattr(server.cfg, "mcp_filter_validation", "warn")
        gmp_session_mock.get_tasks.return_value = _task_xml()
        gmp_session_mock.get_targets.return_value = _target_xml()
        result = await list_tasks(filter_string="zzzbogus<4")
        assert isinstance(result, list)
        gmp_session_mock.get_tasks.assert_called_once_with(filter_string="zzzbogus<4")


class TestSplitFilterTerms:
    def test_quoted_value_kept_as_one_term(self):
        from openvas_mcp.server import _split_filter_terms

        assert _split_filter_terms('name="my task" rows=5') == ["name=my task", "rows=5"]

    def test_unbalanced_quote_returns_none(self):
        from openvas_mcp.server import _split_filter_terms

        assert _split_filter_terms('name="my task') is None

    def test_collapses_repeated_whitespace(self):
        from openvas_mcp.server import _split_filter_terms

        assert _split_filter_terms("  a   b  ") == ["a", "b"]


# ---------------------------------------------------------------------------
# Policy enforcement in tools
# ---------------------------------------------------------------------------


@pytest.fixture
def deny_all_policy():
    """Temporarily set a policy that denies all tools."""
    original = get_policy()
    set_policy(Policy(default_policy=ClientPolicy(allowed_tools=[], allowed_cidrs=[])))
    yield
    set_policy(original)


@pytest.fixture
def cidr_restricted_policy():
    """Temporarily set a policy that only allows 10.0.0.0/8."""
    original = get_policy()
    set_policy(
        Policy(default_policy=ClientPolicy(allowed_tools=["*"], allowed_cidrs=["10.0.0.0/8"]))
    )
    yield
    set_policy(original)


class TestToolAuthzEnforcement:
    async def test_list_targets_denied(self, gmp_session_mock, deny_all_policy):
        result = await list_targets()
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.get_targets.assert_not_called()

    async def test_list_scan_configs_denied(self, gmp_session_mock, deny_all_policy):
        result = await list_scan_configs()
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.get_scan_configs.assert_not_called()

    async def test_list_scanners_denied(self, gmp_session_mock, deny_all_policy):
        result = await list_scanners()
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.get_scanners.assert_not_called()

    async def test_get_system_info_denied(self, gmp_session_mock, deny_all_policy):
        result = await get_system_info()
        assert result["code"] == "forbidden"
        gmp_session_mock.get_version.assert_not_called()
        gmp_session_mock.get_feeds.assert_not_called()

    async def test_list_reports_denied(self, gmp_session_mock, deny_all_policy):
        assert (await list_reports())["code"] == "forbidden"
        gmp_session_mock.get_reports.assert_not_called()

    async def test_get_report_denied(self, gmp_session_mock, deny_all_policy):
        assert (await get_report(report_id=_VALID_UUID))["code"] == "forbidden"
        gmp_session_mock.get_report.assert_not_called()

    async def test_delete_target_denied(self, gmp_session_mock, deny_all_policy):
        assert (await delete_target(target_id=_VALID_UUID))["code"] == "forbidden"
        gmp_session_mock.delete_target.assert_not_called()

    async def test_delete_task_denied(self, gmp_session_mock, deny_all_policy):
        assert (await delete_task(task_id=_VALID_UUID))["code"] == "forbidden"
        gmp_session_mock.get_task.assert_not_called()
        gmp_session_mock.delete_task.assert_not_called()

    async def test_list_tasks_denied(self, gmp_session_mock, deny_all_policy):
        result = await list_tasks()
        assert result["error"] is True
        assert result["code"] == "forbidden"

    async def test_create_target_denied(self, gmp_session_mock, deny_all_policy):
        result = await create_target(name="t", hosts="10.0.0.1")
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.create_target.assert_not_called()

    async def test_start_scan_denied(self, gmp_session_mock, deny_all_policy):
        result = await start_scan(name="scan", target_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.create_task.assert_not_called()

    async def test_start_task_denied(self, gmp_session_mock, deny_all_policy):
        result = await start_task(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.get_task.assert_not_called()
        gmp_session_mock.start_task.assert_not_called()

    async def test_resume_scan_denied(self, gmp_session_mock, deny_all_policy):
        result = await resume_scan(task_id=_VALID_UUID)
        assert result["code"] == "forbidden"
        gmp_session_mock.get_task.assert_not_called()

    async def test_stop_scan_denied(self, gmp_session_mock, deny_all_policy):
        result = await stop_scan(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.get_task.assert_not_called()
        gmp_session_mock.stop_task.assert_not_called()

    async def test_fetch_scan_results_denied(self, gmp_session_mock, deny_all_policy):
        result = await fetch_scan_results(task_id=_VALID_UUID)
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.get_task.assert_not_called()


class TestCreateTargetCIDRPolicy:
    async def test_host_outside_allowed_cidr_denied(self, gmp_session_mock, cidr_restricted_policy):
        result = await create_target(name="t", hosts="192.168.1.1")
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.create_target.assert_not_called()

    async def test_host_within_allowed_cidr_permitted(
        self, gmp_session_mock, cidr_restricted_policy
    ):
        resp = ET.fromstring(
            f'<create_target_response id="{_VALID_UUID}" status="201" status_text="OK"/>'
        )
        gmp_session_mock.create_target.return_value = resp
        result = await create_target(name="t", hosts="10.0.0.1")
        assert result["id"] == _VALID_UUID

    async def test_mixed_hosts_denied_if_any_outside_cidr(
        self, gmp_session_mock, cidr_restricted_policy
    ):
        result = await create_target(name="t", hosts="10.0.0.1,192.168.1.1")
        assert result["error"] is True
        assert result["code"] == "forbidden"
        gmp_session_mock.create_target.assert_not_called()

    async def test_newline_separated_hosts_are_checked_individually(self, gmp_session_mock):
        """GVM splits hosts on newlines too, so one entry must not smuggle in another."""
        original = get_policy()
        set_policy(
            Policy(default_policy=ClientPolicy(allowed_tools=["*"], allowed_cidrs=["*.internal"]))
        )
        try:
            result = await create_target(name="t", hosts="192.168.1.1\nx.internal")
        finally:
            set_policy(original)
        assert result["code"] == "forbidden"
        gmp_session_mock.create_target.assert_not_called()


def _launchable(gmp: MagicMock, hosts: str, task_target_id: str = _VALID_UUID2) -> None:
    """Set up a GVM holding one stopped task whose target covers `hosts`."""
    gmp.get_target.return_value = _target_xml(tid=_VALID_UUID2, hosts=hosts)
    gmp.get_task.return_value = _task_xml(status="Stopped", target_id=task_target_id)
    gmp.create_task.return_value = ET.fromstring(f'<create_task_response id="{_VALID_UUID}"/>')
    gmp.start_task.return_value = _start_task_xml()
    gmp.resume_task.return_value = _resume_task_xml()


def _assert_nothing_launched(gmp: MagicMock) -> None:
    gmp.create_task.assert_not_called()
    gmp.start_task.assert_not_called()
    gmp.resume_task.assert_not_called()


async def _launch(tool: str) -> dict:
    if tool == "start_scan":
        return await start_scan(name="scan", target_id=_VALID_UUID2)
    if tool == "resume_scan":
        return await resume_scan(task_id=_VALID_UUID)
    return await start_task(task_id=_VALID_UUID)


@pytest.mark.parametrize("tool", ["start_scan", "start_task", "resume_scan"])
class TestLaunchHostPolicy:
    """allowed_cidrs is enforced when a scan is launched, not only at create_target."""

    @pytest.mark.parametrize(
        "hosts",
        ["192.168.1.1", "10.0.0.1, 192.168.1.1", "10.0.0.1\n192.168.1.1", ""],
        ids=["outside", "mixed", "newline-separated", "no-hosts"],
    )
    async def test_disallowed_target_is_not_scanned(
        self, gmp_session_mock, cidr_restricted_policy, tool, hosts
    ):
        _launchable(gmp_session_mock, hosts)
        result = await _launch(tool)
        assert result["code"] == "forbidden"
        _assert_nothing_launched(gmp_session_mock)

    async def test_allowed_target_is_scanned(self, gmp_session_mock, cidr_restricted_policy, tool):
        _launchable(gmp_session_mock, "10.0.0.1, 10.1.0.0/16, 10.2.0.1-50")
        result = await _launch(tool)
        assert result.get("error") is None
        gmp_session_mock.get_target.assert_called_once_with(_VALID_UUID2)

    async def test_error_does_not_reveal_the_hosts(
        self, gmp_session_mock, cidr_restricted_policy, caplog, tool
    ):
        """The caller supplied only a UUID; the denied hosts go to the log instead."""
        _launchable(gmp_session_mock, "192.168.1.1")
        with caplog.at_level("WARNING", logger="openvas_mcp.server"):
            result = await _launch(tool)
        assert result["code"] == "forbidden"
        assert "192.168.1.1" not in result["message"]
        denied = [r for r in caplog.records if r.getMessage() == "host denied by policy"]
        assert [r.denied for r in denied] == [["192.168.1.1"]]

    async def test_unreadable_target_is_not_scanned(
        self, gmp_session_mock, cidr_restricted_policy, tool
    ):
        from gvm.errors import GvmResponseError

        _launchable(gmp_session_mock, "10.0.0.1")
        gmp_session_mock.get_target.side_effect = GvmResponseError("404", "not found")
        result = await _launch(tool)
        assert result["error"] is True
        _assert_nothing_launched(gmp_session_mock)

    async def test_unrestricted_client_needs_no_target_lookup(self, gmp_session_mock, tool):
        _launchable(gmp_session_mock, "192.168.1.1")
        result = await _launch(tool)
        assert result.get("error") is None
        gmp_session_mock.get_target.assert_not_called()

    async def test_forbidden_is_reported_before_the_scan_limit(self, gmp_session_mock, tool):
        """rate_limited invites a retry that could never succeed."""
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"], allowed_cidrs=["10.0.0.0/8"], max_concurrent_scans=1
                )
            )
        )
        _launchable(gmp_session_mock, "192.168.1.1")
        gmp_session_mock.get_tasks.return_value = _task_xml(status="Running")
        try:
            result = await _launch(tool)
        finally:
            set_policy(original)
        assert result["code"] == "forbidden"


@pytest.mark.parametrize("tool", ["start_task", "resume_scan"])
class TestLaunchTaskWithoutTarget:
    async def test_restricted_client_cannot_launch_a_task_with_no_target(
        self, gmp_session_mock, cidr_restricted_policy, tool
    ):
        """Container tasks carry an empty target id, so their hosts cannot be checked."""
        _launchable(gmp_session_mock, "10.0.0.1", task_target_id="")
        result = await _launch(tool)
        assert result["code"] == "forbidden"
        _assert_nothing_launched(gmp_session_mock)


class TestStartScanConcurrentLimit:
    async def test_rate_limited_when_limit_reached(self, gmp_session_mock):
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=1,
                )
            )
        )
        try:
            gmp_session_mock.get_tasks.return_value = ET.fromstring(f"""
            <get_tasks_response>
                <task id="{_VALID_UUID}">
                    <name>running</name><status>Running</status><progress>50</progress>
                </task>
            </get_tasks_response>
            """)
            result = await start_scan(name="scan", target_id=_VALID_UUID)
            assert result["error"] is True
            assert result["code"] == "rate_limited"
            gmp_session_mock.create_task.assert_not_called()
        finally:
            set_policy(original)

    async def test_allowed_when_below_limit(self, gmp_session_mock):
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=2,
                )
            )
        )
        try:
            gmp_session_mock.get_tasks.return_value = ET.fromstring(f"""
            <get_tasks_response>
                <task id="{_VALID_UUID}">
                    <name>running</name><status>Running</status><progress>50</progress>
                </task>
            </get_tasks_response>
            """)
            gmp_session_mock.create_task.return_value = ET.fromstring(
                f'<create_task_response id="{_VALID_UUID}"/>'
            )
            gmp_session_mock.start_task.return_value = ET.fromstring("<start_task_response/>")
            result = await start_scan(name="scan", target_id=_VALID_UUID)
            assert result["task_id"] == _VALID_UUID
            assert result["status"] == "started"
        finally:
            set_policy(original)


class TestScanStartLockSerialisation:
    """_scan_start_lock must serialise the concurrency probe and the start.

    gvmd only reports the first scan as Running once its start completes, so
    without the lock a second launch would probe in that window, see a free slot
    and start too.
    """

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            ("start_scan", "start_scan"),
            ("start_task", "start_task"),
            ("start_scan", "start_task"),
            ("start_task", "resume_scan"),
            ("resume_scan", "start_task"),
        ],
    )
    async def test_second_launch_waits_and_sees_first(
        self, gmp_session_mock, monkeypatch, first, second
    ):
        from openvas_mcp import server

        # An asyncio.Lock binds to the first event loop it waits on, and each test
        # runs in its own loop; the tools read the module global at call time.
        monkeypatch.setattr(server, "_scan_start_lock", asyncio.Lock())
        entered = threading.Event()
        release = threading.Event()
        start_calls: list[str] = []
        running: list[str] = []

        def _get_tasks(filter_string: str = "") -> ET.Element:
            rows = "".join(f'<task id="{t}"><status>Running</status></task>' for t in running)
            return ET.fromstring(f"<get_tasks_response>{rows}</get_tasks_response>")

        def _start(task_id: str) -> ET.Element:
            start_calls.append(task_id)
            if len(start_calls) == 1:
                entered.set()
                release.wait(timeout=5)
            running.append(task_id)
            return _start_task_xml()

        gmp_session_mock.get_tasks.side_effect = _get_tasks
        gmp_session_mock.get_task.return_value = _task_xml(status="Stopped")
        gmp_session_mock.create_task.return_value = ET.fromstring(
            f'<create_task_response id="{_VALID_UUID}"/>'
        )
        gmp_session_mock.start_task.side_effect = _start
        gmp_session_mock.resume_task.side_effect = _start
        launch = {
            "start_scan": lambda: start_scan(name="scan", target_id=_VALID_UUID),
            "start_task": lambda: start_task(task_id=_VALID_UUID),
            "resume_scan": lambda: resume_scan(task_id=_VALID_UUID),
        }

        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=1,
                )
            )
        )
        try:
            a = asyncio.create_task(launch[first]())
            assert await asyncio.to_thread(entered.wait, 5)
            b = asyncio.create_task(launch[second]())
            # Give the second launch ample time to probe, were it not blocked.
            await asyncio.sleep(0.2)
            assert gmp_session_mock.get_tasks.call_count == 1
            release.set()
            result_a, result_b = await asyncio.gather(a, b)
        finally:
            release.set()
            set_policy(original)

        assert result_a.get("error") is None
        assert result_b["error"] is True
        assert result_b["code"] == "rate_limited"
        assert len(start_calls) == 1


class TestCancelledLaunch:
    @pytest.mark.parametrize(
        ("launch", "first_request", "start_request"),
        [
            (lambda: start_scan(name="s", target_id=_VALID_UUID), "create_task", "start_task"),
            (lambda: start_task(task_id=_VALID_UUID), "get_task", "start_task"),
            (lambda: resume_scan(task_id=_VALID_UUID), "get_task", "resume_task"),
        ],
        ids=["start_scan", "start_task", "resume_scan"],
    )
    async def test_next_launch_waits_for_the_cancelled_one(
        self, gmp_session_mock, scan_lock, launch, first_request, start_request
    ):
        """Cancelling cannot stop the worker thread, which still starts its scan."""
        reading, resume = threading.Event(), threading.Event()

        def _slow(*_args, **_kwargs):
            reading.set()
            resume.wait(5)
            return (
                ET.fromstring(f'<create_task_response id="{_VALID_UUID}"/>')
                if first_request == "create_task"
                else _task_xml(status="Stopped")
            )

        getattr(gmp_session_mock, first_request).side_effect = _slow
        pending = asyncio.create_task(launch())
        try:
            assert await asyncio.to_thread(reading.wait, 5)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            assert scan_lock.locked()
        finally:
            resume.set()
        await asyncio.wait_for(scan_lock.acquire(), timeout=5)
        getattr(gmp_session_mock, start_request).assert_called_once()


class TestStartTaskConcurrentLimit:
    async def test_rate_limited_when_limit_reached(self, gmp_session_mock):
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=1,
                )
            )
        )
        try:
            gmp_session_mock.get_tasks.return_value = ET.fromstring(f"""
            <get_tasks_response>
                <task id="{_VALID_UUID}">
                    <name>running</name><status>Running</status><progress>50</progress>
                </task>
            </get_tasks_response>
            """)
            gmp_session_mock.get_task.return_value = _task_xml(status="Done")
            result = await start_task(task_id=_VALID_UUID2)
            assert result["error"] is True
            assert result["code"] == "rate_limited"
            gmp_session_mock.start_task.assert_not_called()
        finally:
            set_policy(original)

    async def test_conflict_not_rate_limited_when_task_itself_is_running(self, gmp_session_mock):
        """With the limit filled by this very task, the caller needs conflict, not a retry."""
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=1,
                )
            )
        )
        try:
            gmp_session_mock.get_tasks.return_value = ET.fromstring(f"""
            <get_tasks_response>
                <task id="{_VALID_UUID}">
                    <name>running</name><status>Running</status><progress>50</progress>
                </task>
            </get_tasks_response>
            """)
            gmp_session_mock.get_task.return_value = _task_xml(status="Running")
            result = await start_task(task_id=_VALID_UUID)
            assert result["error"] is True
            assert result["code"] == "conflict"
            gmp_session_mock.get_tasks.assert_not_called()
            gmp_session_mock.start_task.assert_not_called()
        finally:
            set_policy(original)

    async def test_not_found_not_rate_limited(self, gmp_session_mock):
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=1,
                )
            )
        )
        try:
            gmp_session_mock.get_task.return_value = ET.fromstring("<get_tasks_response/>")
            result = await start_task(task_id=_VALID_UUID)
            assert result["code"] == "not_found"
            gmp_session_mock.get_tasks.assert_not_called()
        finally:
            set_policy(original)

    async def test_allowed_when_below_limit(self, gmp_session_mock):
        original = get_policy()
        set_policy(
            Policy(
                default_policy=ClientPolicy(
                    allowed_tools=["*"],
                    allowed_cidrs=["*"],
                    max_concurrent_scans=2,
                )
            )
        )
        try:
            gmp_session_mock.get_tasks.return_value = ET.fromstring(f"""
            <get_tasks_response>
                <task id="{_VALID_UUID}">
                    <name>running</name><status>Running</status><progress>50</progress>
                </task>
            </get_tasks_response>
            """)
            gmp_session_mock.get_task.return_value = _task_xml(status="Done")
            gmp_session_mock.start_task.return_value = _start_task_xml()
            result = await start_task(task_id=_VALID_UUID)
            assert result["task_id"] == _VALID_UUID
            assert result["status"] == "started"
        finally:
            set_policy(original)
