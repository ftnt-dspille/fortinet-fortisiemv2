"""The FortiSIEM ingestion never reads more than max_window_minutes past its watermark.

A FortiSIEM 400 on one hourly run left the watermark frozen at 12:00 for more than a day, and the next
window ([watermark, now]) grew until it could not finish. The watermark only moves to the window end, so
a capped window drains a backlog in steps. These tests read playbooks/playbooks.yaml and render the
window_end expression the way the playbook engine does (Jinja, with arrow's shift/utcnow/format).
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS = yaml.safe_load((ROOT / "playbooks" / "playbooks.yaml").read_text())["playbooks"]


def _playbook(title: str) -> dict:
    return next(p for p in PLAYBOOKS if p.get("name") == title)


def _step(pb: dict, name: str) -> dict:
    return next(s for s in pb["steps"] if s.get("name") == name)


class _Arrow:
    """The two arrow calls the expression uses, on naive UTC datetimes."""

    @staticmethod
    def utcnow():
        return _Moment(dt.datetime.now(dt.timezone.utc).replace(tzinfo=None))

    @staticmethod
    def get(text: str):
        return _Moment(dt.datetime.strptime(text.rstrip("Z")[:19], "%Y-%m-%dT%H:%M:%S"))


class _Moment:
    def __init__(self, t: dt.datetime):
        self.t = t

    def shift(self, **kw):
        return _Moment(self.t + dt.timedelta(**kw))

    def format(self, fmt: str) -> str:
        return self.t.strftime("%Y-%m-%dT%H:%M:%S")

    def __lt__(self, other):
        return self.t < other.t


def _render(expr: str, **ctx) -> str:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    return env.from_string(expr).render(arrow=_Arrow, **ctx).strip()


FETCH = _playbook("> FortiSIEM v2 > Fetch")
CAP = _step(FETCH, "Cap Catch-Up Window")
WINDOW_EXPR = CAP["vars"]["window_end"]


def test_the_fetch_reads_up_to_the_capped_window_end_and_saves_it_as_the_watermark():
    fetch = _step(FETCH, "Fetch Incidents")
    assert fetch["params"]["to"] == "{{vars.window_end}}"
    save = _step(FETCH, "Save Result")
    assert save["vars"]["current_time"] == "{{vars.window_end}}"
    order = [s["name"] for s in FETCH["steps"]]
    assert order.index("Set Time Configuration") < order.index("Cap Catch-Up Window") < order.index("Fetch Incidents")


def test_a_backlog_is_drained_in_capped_steps_not_read_to_now():
    last = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=27)).replace(tzinfo=None)
    now_fmt = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"
    got = _render(WINDOW_EXPR, vars={"last_pull_time": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                     "curr_timestamp": now_fmt, "max_window_minutes": "120"})
    assert got == (last + dt.timedelta(minutes=120)).strftime("%Y-%m-%dT%H:%M:%SZ"), got


def test_a_plain_hourly_run_still_ends_at_now():
    last = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=60)).replace(tzinfo=None)
    now_fmt = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"
    got = _render(WINDOW_EXPR, vars={"last_pull_time": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                     "curr_timestamp": now_fmt, "max_window_minutes": "120"})
    assert got == now_fmt, got


@pytest.mark.parametrize("cap", ["60", "240"])
def test_the_cap_is_the_window_length(cap):
    last = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=30)).replace(tzinfo=None)
    got = _render(WINDOW_EXPR, vars={"last_pull_time": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                     "curr_timestamp": "x", "max_window_minutes": cap})
    assert got == (last + dt.timedelta(minutes=int(cap))).strftime("%Y-%m-%dT%H:%M:%SZ")
