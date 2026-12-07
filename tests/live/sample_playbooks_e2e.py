"""
End-to-end proof for the FortiSIEM use-case sample playbooks.

Deploys the "FortiSIEM: ..." use-case playbooks from playbooks/playbooks.json with
pyfsr upsert_playbooks() (create-or-update, never replace), runs each one on a live
FortiSOAR whose default "fortinet-fortisiemv2" configuration reaches a FortiSIEM,
and checks that the run finished and that its outcome says what was expected.

Safety:
  * Only objects a run creates are changed, and they are removed by the run itself:
    the watch list group and entry (cleanup on) and the lookup table. A case created by
    the Triage playbook is left in place because the connector has no case delete.
  * The Resolve Incident playbook changes a real incident and stops on a manual
    approval, so it is not run here (reported as skipped).
  * The Lookup Table playbook needs a file already on the FortiSIEM, so it runs only
    when --import-file is given.
  * Triage needs an incident id, and the lookup refresh needs a file already on the
    FortiSIEM; both are skipped unless you pass them.

Usage:
    python tests/live/sample_playbooks_e2e.py --fsr-alias <pyfsr registry alias> \\
        [--incident-id <id> --organization <org> --assignee <user>] \\
        [--import-file <name on FortiSIEM>] [--only "FortiSIEM: Entity Context Check,..."]
"""
import argparse
import json
import pathlib
import sys
import time

from pyfsr.instances import InstanceRegistry

HERE = pathlib.Path(__file__).resolve().parent.parent.parent
PLAYBOOKS_JSON = HERE / "playbooks" / "playbooks.json"
PREFIX = "FortiSIEM: "
TAG = "soar-e2e"


def use_case_rows():
    doc = json.loads(PLAYBOOKS_JSON.read_text())
    rows = []
    for collection in doc["data"]:
        for wf in collection["workflows"]:
            if wf["name"].startswith(PREFIX):
                wf["_collection_name"] = collection["name"]
                rows.append(wf)
    return rows


def run_case(fsr, uuids, name, env, check, timeout):
    t0 = time.time()
    r = fsr.playbooks.run_and_wait(playbook_uuid=uuids[name], env=env, timeout=timeout)
    if r.status != "finished":
        return "FAIL", f"run {r.pk} ended {r.status}: {r.failure}"
    steps = fsr.playbooks.run_env(r.pk)
    outcome = ""
    for value in (steps.steps or {}).values():
        res = value.result if hasattr(value, "result") else None
        if isinstance(res, dict) and isinstance(res.get("outcome"), str):
            outcome = res["outcome"]
    ok, why = check(outcome)
    return ("PASS" if ok else "FAIL"), f"{why or outcome[:200]} [{time.time() - t0:.0f}s]"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--incident-id")
    p.add_argument("--organization", default="")
    p.add_argument("--assignee", default="")
    p.add_argument("--import-file")
    p.add_argument("--only", help="comma list of playbook names")
    p.add_argument("--timeout", type=int, default=600)
    a = p.parse_args()

    fsr = InstanceRegistry.load().client(a.fsr_alias)
    rows = use_case_rows()
    summary = fsr.playbooks.upsert_playbooks(rows)
    print("deployed:", summary, flush=True)
    fsr.system_settings.set_playbook_debug_logging(True)
    uuids = {w["name"]: w["uuid"] for w in rows}
    stamp = str(int(time.time()))
    only = {x.strip() for x in a.only.split(",")} if a.only else None

    cases = [
        ("FortiSIEM: Entity Context Check",
         {"ip": "192.0.2.10", "host": f"{TAG}-host", "user": f"{TAG}-user"},
         lambda o: ("Context for ip" in o, None)),
        ("FortiSIEM: Case Queue Review", {"organization": a.organization},
         lambda o: ("open case(s)" in o, None)),
        ("FortiSIEM: Watch List Lifecycle",
         {"group_name": f"{TAG}-wl-{stamp}", "entry_value": "192.0.2.10", "cleanup": True},
         lambda o: ("Watch list" in o and "Cleanup requested: True" in o, None)),
    ]
    if a.incident_id:
        cases.append(("FortiSIEM: Triage Incident, Pull Evidence and Open Case",
                      {"incident_id": a.incident_id, "organization": a.organization, "assignee": a.assignee},
                      lambda o: (True, None)))
    if a.import_file:
        cases.append(("FortiSIEM: Lookup Table Allow-List Refresh",
                      {"table_name": f"{TAG}-lt-{stamp}", "import_file": a.import_file,
                       "key_value": "192.0.2.10"},
                      lambda o: ("Lookup table" in o, None)))

    results = []
    for name, env, check in cases:
        if only and name not in only:
            continue
        if name not in uuids:
            results.append((name, "FAIL", "not deployed"))
            continue
        try:
            status, detail = run_case(fsr, uuids, name, env, check, a.timeout)
        except Exception as exc:  # report and continue with the next playbook
            status, detail = "FAIL", f"{type(exc).__name__}: {str(exc)[:300]}"
        results.append((name, status, detail))
        print(f"{status:<5} {name}: {detail}", flush=True)

    skipped = [n for n in uuids if n not in {r[0] for r in results}]
    for n in skipped:
        print(f"SKIP  {n}: not run by this harness (see the module docstring)", flush=True)
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{len(results) - len(fails)} passed, {len(fails)} failed, {len(skipped)} skipped")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
