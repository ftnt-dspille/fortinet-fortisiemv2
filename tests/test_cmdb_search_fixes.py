"""Offline regression tests for the 6.1.10 fixes.

Each operation runs against a real pyfortisiem client on an httpx.MockTransport,
so the XML/JSON parsing in the library is exercised too. Documentation address
ranges only (RFC 5737); no appliance, no network.

1. get_devices_details_in_address: no matching device -> empty list, not KeyError.
2. get_incident_details: no time range -> the library still sends one.
3. search_events: a scalar attribute filters the query like a list does.
4. get_device_info: unknown IP -> a clear not-found result, not an error payload.
"""

import json
import re

import httpx
import pytest

from fortisiemv2 import connections
from fortisiemv2 import operations as ops
from pyfortisiem import AsyncFortiSIEMClient, FortiSIEMClient

import connectors.core.connector as cc

DEVICE_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="no"?>'
    '<device><organization id="1" name="Super"/><accessIp>192.0.2.10</accessIp>'
    '<name>ExampleFW-01</name><naturalId>ExampleFW-01</naturalId><approved>true</approved>'
    '<unmanaged>false</unmanaged><deviceType><vendor>Fortinet</vendor>'
    '<model>FortiGate</model><version>7.4</version></deviceType></device>'
)
NO_DEVICE_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<response requestId="0" timestamp="1"><error code="20"><description>'
    "No such device found by '198.51.100.250'</description></error></response>"
)
DEVICES_ONE_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="no"?><devices>'
    '<device><organization id="1" name="Super"/><accessIp>192.0.2.10</accessIp>'
    '<name>ExampleFW-01</name><naturalId>ExampleFW-01</naturalId><approved>true</approved>'
    '<unmanaged>false</unmanaged><deviceType><vendor>Fortinet</vendor>'
    "<model>FortiGate</model><version>7.4</version></deviceType></device></devices>"
)
EMPTY_DEVICES_XML = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><devices/>'
QUERY_HANDLE_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<response requestId="405537646551502848" timestamp="1">'
    '<result><error code="0"/><expireTime>1796705709353</expireTime></result></response>'
)
PROGRESS_100_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<response requestId="0" timestamp="1"><result><error code="0"/>'
    "<expireTime>1796705709353</expireTime><progress>100</progress></result></response>"
)
RESULTS_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<response requestId="405537646551502848" timestamp="1"><result><error code="0"/>'
    '<queryResult queryId="1" start="0" totalCount="1"><events><event>'
    '<dataStr/><attributes><attribute name="reptDevIpAddr">192.0.2.10</attribute>'
    "</attributes><eventType>Example</eventType><id>0</id></event></events>"
    "</queryResult></result></response>"
)


@pytest.fixture
def cfg(basic_config):
    return dict(basic_config, server="fortisiem.example.com:443", verify_ssl=False)


def _use_transport(monkeypatch, handler):
    """Point the connector's sync client factory at a pyfortisiem client on a mock."""

    def factory(config):
        return FortiSIEMClient(
            "fortisiem.example.com:443", "admin", "pw", domain="Super",
            transport=httpx.MockTransport(handler),
        )

    monkeypatch.setattr(connections, "get_sync_client", factory)


def _text(body, status=200):
    return httpx.Response(status, text=body, headers={"content-type": "text/plain"})


# 1. devices by address ------------------------------------------------------

def test_devices_in_address_with_no_match_is_an_empty_list(monkeypatch, cfg):
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return _text(EMPTY_DEVICES_XML)

    _use_transport(monkeypatch, handler)
    out = ops.get_devices_details(cfg, {"includeIps": "198.51.100.0-198.51.100.255"})
    assert out == {"devices": {"device": []}}
    assert seen["params"]["includeIps"] == "198.51.100.0-198.51.100.255"


def test_devices_in_address_returns_device_dicts(monkeypatch, cfg):
    _use_transport(monkeypatch, lambda r: _text(DEVICES_ONE_XML))
    out = ops.get_devices_details(cfg, {"includeIps": "192.0.2.0-192.0.2.255"})
    devices = out["devices"]["device"]
    assert len(devices) == 1
    assert devices[0]["accessIp"] == "192.0.2.10"
    assert devices[0]["deviceType"]["model"] == "FortiGate"


# 4. device by IP ------------------------------------------------------------

def test_device_info_found_returns_device_dict(monkeypatch, cfg):
    _use_transport(monkeypatch, lambda r: _text(DEVICE_XML))
    out = ops.get_device_info(cfg, {"ip": "192.0.2.10", "org": ""})
    assert out["device"]["name"] == "ExampleFW-01"
    assert out["device"]["accessIp"] == "192.0.2.10"


def test_device_info_unknown_ip_is_a_not_found_result(monkeypatch, cfg):
    _use_transport(monkeypatch, lambda r: _text(NO_DEVICE_XML))
    out = ops.get_device_info(cfg, {"ip": "198.51.100.250", "org": ""})
    assert out["found"] is False
    assert out["device"] == {}
    assert "198.51.100.250" in out["message"]


# 3. search_events attribute forms --------------------------------------------

def _search_handler(seen):
    def handler(request):
        path = request.url.path
        if request.method == "POST" and path.endswith("/rest/query/eventQuery"):
            seen["query"] = request.content.decode()
            return _text(QUERY_HANDLE_XML)
        if "/rest/query/progress/" in path:
            return _text(PROGRESS_100_XML)
        if "/rest/query/events/" in path:
            return _text(RESULTS_XML)
        return _text("unhandled", 404)

    return handler


@pytest.mark.parametrize("attribute", ["Reporting IP", ["Reporting IP"]])
def test_search_events_filters_for_scalar_and_list_attribute(monkeypatch, cfg, attribute):
    seen = {}
    _use_transport(monkeypatch, _search_handler(seen))
    out = ops.search_events(cfg, {
        "attribute": attribute,
        "reporting_ip_value": "192.0.2.10",
        "select_clause": "phRecvTime,reptDevIpAddr",
        "time_selection": "Relative Time",
        "start": 0, "perPage": 50,
    })
    assert "reptDevIpAddr IN (192.0.2.10)" in seen["query"]
    assert out["events"][0]["attributes"]["reptDevIpAddr"] == "192.0.2.10"


def test_search_events_unsupported_attribute_is_a_clear_error(monkeypatch, cfg):
    _use_transport(monkeypatch, _search_handler({}))
    with pytest.raises(cc.ConnectorError, match="Unsupported search attribute"):
        ops.search_events(cfg, {"attribute": "Not A Real Attribute", "select_clause": "phRecvTime"})


# 2. incident details without a time range -------------------------------------

def test_incident_details_without_time_range_sends_one(monkeypatch, cfg):
    sent = []

    def handler(request):
        if request.url.path.endswith("/pub/incident") and request.method == "POST":
            body = json.loads(request.content)
            sent.append(body)
            # Mirror FortiSIEM: an incident query without both ends of a window is rejected.
            if "timeFrom" not in body or "timeTo" not in body:
                return httpx.Response(400, json={"result": {"code": 255,
                                         "description": "Incident query time range is required"}})
            return httpx.Response(200, json={"data": [{
                "incidentId": 7, "incidentTitle": "Example", "incidentStatus": 0,
                "eventSeverity": 5, "phIncidentCategory": "Security",
                "incidentFirstSeen": 1700000000000, "incidentLastSeen": 1700000600000,
            }]})
        return httpx.Response(404, text="unhandled")

    def factory(config):
        return AsyncFortiSIEMClient.with_basic_auth(
            "fortisiem.example.com:443", "admin", "pw", domain="Super",
            transport=httpx.MockTransport(handler), backoff_factor=0.0,
        )

    monkeypatch.setattr(connections, "get_async_client", factory)
    out = ops.get_incident_details(cfg, {"incidentId": "7"})
    assert sent and sent[0]["timeFrom"] == 0
    assert isinstance(sent[0]["timeTo"], int)
    assert re.search(r"Example", json.dumps(out))
