"""Get Incidents with events, its paging inputs, and one OAuth token shared by the async and the MCP clients."""

import json
import time

import httpx
import pytest

from conftest import require_connector_module

INCIDENTS = "/rest/pub/incident"


class StrictFortiSIEM:
    """Like the appliance: one token for each secret, and a 401 for a token it no longer accepts."""

    def __init__(self, fake):
        self.fake, self.mints, self.secret_used, self.valid, self.bodies = fake, 0, False, set(), []

    def handler(self, request):
        path = request.url.path
        if path.endswith("/pub/security/oauth/token"):
            if self.secret_used:
                return httpx.Response(400, text="Invalid input parameters")
            self.mints, self.secret_used = self.mints + 1, True
            self.valid = {"token-%d" % self.mints}
            return httpx.Response(200, json={"access_token": "token-%d" % self.mints})
        authz = request.headers.get("authorization", "")
        if authz.startswith("Bearer ") and authz[7:] not in self.valid:
            return httpx.Response(401, text="invalid token")
        if path.endswith("/phoenix/mcp"):
            return httpx.Response(200, headers={"mcp-session-id": "s"}, json={"jsonrpc": "2.0", "id": 1, "result": {}})
        if path.endswith(INCIDENTS):
            self.bodies.append(json.loads(request.content))
        return self.fake.handler(request)


@pytest.fixture
def siem(fake, monkeypatch, tmp_path):
    conn = require_connector_module("connections")
    strict = StrictFortiSIEM(fake)
    monkeypatch.setattr(conn, "_TOKEN_DIR", str(tmp_path / "tokens"))
    monkeypatch.setattr(conn, "_TOKEN_CACHE", {})
    transport = httpx.MockTransport(strict.handler)
    for name in ("Client", "AsyncClient"):
        real = getattr(httpx, name)
        monkeypatch.setattr(httpx, name, lambda *a, _real=real, **k: _real(*a, **{**k, "transport": transport}))
    return strict


@pytest.fixture
def ops():
    return require_connector_module("operations")


WINDOW = {"from": "2026-01-01T00:00:00Z", "to": "2026-01-02T00:00:00Z"}


def test_incidents_with_events(ops, siem, basic_config):
    out = ops.async_get_incidents_rest(basic_config, {**WINDOW, "include_events": True, "event_count": 2, "severity": ["HIGH"]})
    assert [len(i["events"]) for i in out] == [2, 2]
    assert siem.bodies[0]["filters"]["eventSeverityCat"] == ["HIGH"]


def test_an_incident_without_events_does_not_cost_the_list(ops, siem, basic_config, monkeypatch):
    real, gone = siem.fake.handler, "The incident detail was not found for incident 789012"

    def handler(request):
        if request.url.path.endswith("/triggeringEvents") and "789012" in str(request.url):
            return httpx.Response(400, json={"result": {"code": 255, "description": gone}})
        return real(request)
    monkeypatch.setattr(siem.fake, "handler", handler)
    out = ops.async_get_incidents_rest(basic_config, {**WINDOW, "include_events": True, "event_count": 2})
    assert [len(i["events"]) for i in out] == [2, 0]
    assert "events_error" not in out[0] and gone in out[1]["events_error"]


HOUR, DAY = 3600 * 1000, 24 * 3600 * 1000


@pytest.fixture
def quiet_for_a_week(siem, monkeypatch):
    """Two incidents that were active for ten hours, a week ago, on an appliance with FortiSIEM's 24-hour rule."""
    now = int(time.time()) * 1000
    first, last, real, asked = now - 7 * DAY - 10 * HOUR, now - 7 * DAY, siem.fake.handler, []

    def handler(request):
        path, q = request.url.path, request.url.params
        if path.endswith(("/triggeringEvents", "/triggeringEvents/start")):
            end = int(q.get("timeTo", now))
            start = max(int(q.get("timeFrom", 0)), end - DAY)
            asked.append((int(q.get("timeFrom", 0)), end))
            if start > last or end < first:
                return httpx.Response(400, json={"result": {"code": 255, "description": "The incident detail was not found"}})
        return real(request)
    monkeypatch.setattr(siem.fake, "handler", handler)
    monkeypatch.setattr(siem.fake, "_incident", lambda iid: {
        **type(siem.fake)._incident(iid), "incidentId": iid, "incidentFirstSeen": first, "incidentLastSeen": last})
    return first, last, asked


def test_events_of_a_quiet_incident(ops, quiet_for_a_week, basic_config):
    first, last, asked = quiet_for_a_week
    month = {"from": (first - 20 * DAY) // 1000, "to": (last + 7 * DAY) // 1000}  # a number is in seconds
    out = ops.async_get_incidents_rest(basic_config, {**month, "include_events": True, "event_count": 2})
    assert [len(i["events"]) for i in out] == [2, 2]
    assert len(ops.get_associated_events(basic_config, {"incident_id": 123456, "per_page": 2})) == 2
    assert len(ops.get_associated_events(basic_config, {"incident_id": 123456, "timeFrom": month["from"], "timeTo": month["to"]})) == 2
    for lifecycle in (False, True):
        got = ops.get_incident_with_events(basic_config, {"incident_id": 123456, "event_count": 2, "use_query_lifecycle": lifecycle})
        assert got["events"]
    alerts = ops.ingest_incidents(basic_config, {**month, "include_events": True, "event_count": 2})
    assert len(alerts) == 2 and set(asked) == {(first, last)}


def test_a_range_that_ends_during_the_incident_is_kept(ops, quiet_for_a_week, basic_config):
    first, _, asked = quiet_for_a_week
    ops.get_associated_events(basic_config, {"incident_id": 123456, "timeFrom": (first + HOUR) // 1000, "timeTo": (first + 2 * HOUR) // 1000})
    assert set(asked) == {(first + HOUR, first + 2 * HOUR)}


def test_the_events_of_an_unknown_incident(ops, siem, basic_config):
    from connectors.core.connector import ConnectorError
    with pytest.raises(ConnectorError, match="Could not find incident 999999"):
        ops.get_associated_events(basic_config, {"incident_id": 999999})


@pytest.mark.parametrize("include_events", [False, True])
def test_the_paging_inputs_of_the_form_are_used(ops, siem, basic_config, include_events):
    ops.async_get_incidents_rest(basic_config, {**WINDOW, "perPage": 7, "start": 14, "include_events": include_events})
    assert (siem.bodies[0]["size"], siem.bodies[0]["start"]) == (7, 14)


def test_api_key_mode_works_more_than_once(ops, siem, apikey_config):
    for _ in range(3):
        assert len(ops.async_get_incidents_rest(apikey_config, dict(WINDOW))) == 2
    assert siem.mints == 1


def test_the_mcp_and_the_async_client_share_the_token(ops, siem, apikey_config):
    conn = require_connector_module("connections")
    conn.get_mcp_session(apikey_config)
    conn._TOKEN_CACHE.clear()  # another worker process
    assert ops.async_get_incidents_rest(apikey_config, dict(WINDOW))
    conn.get_mcp_session(apikey_config)
    assert siem.mints == 1


def test_a_refused_token_is_replaced(ops, siem, apikey_config):
    ops.async_get_incidents_rest(apikey_config, dict(WINDOW))
    siem.valid, siem.secret_used = set(), False  # the secret was reset: the old token is dead, one new one is available
    assert ops.async_get_incidents_rest(apikey_config, dict(WINDOW))
    assert ops.async_get_incidents_rest(apikey_config, dict(WINDOW))
    assert siem.mints == 2


def test_a_used_up_secret_says_what_to_do(ops, siem, apikey_config):
    from connectors.core.connector import ConnectorError
    siem.secret_used = True
    with pytest.raises(ConnectorError, match="[Rr]eset the secret"):
        ops.async_get_incidents_rest(apikey_config, dict(WINDOW))
