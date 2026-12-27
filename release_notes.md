#### 6.1.11

- Ingestion no longer stalls behind one failed run. The FortiSIEM ingestion
  read `[watermark, now]` and advanced the watermark to now only after a full
  success, so one failed hour left a window that grew until it could not
  finish: the watermark froze and no alerts were created for later incidents.
  Each run now reads at most 120 minutes past the watermark (the
  `Cap Catch-Up Window` step, `max_window_minutes`) and advances the watermark
  to the end of that window, so a backlog drains in steps on the hourly
  schedule. The packaged playbooks contain this step. Not proven: the rebuilt
  package has not run against a live FortiSIEM yet.
- Get Incidents (async REST) with Include Events returns the incidents and
  their events again. It failed on every run with a TypeError on
  'extra_filters'. An incident whose events cannot be read comes back with an
  empty list and the reason in events_error.
- Events are found for incidents that have been quiet for more than a day.
  FortiSIEM only looks at the 24 hours before the end of the time range, so
  Get Associated Events and Get Incident with Events answered "The incident
  detail was not found", and Ingest Incidents created alerts without evidence.
  These operations now ask for the time the incident was active.
- Get Incidents (async REST) uses its Per Page and Start inputs. They were
  ignored, so every run read the first 500 incidents.
- API Key (OAuth2) mode keeps working after the first operation. A FortiSIEM
  client secret issues one token only, and the async operations asked for a new
  one each time. All operations and workers now share one token, and a used-up
  secret gives an error that says to reset it.

#### 6.1.10

- get_devices_details_in_address (and get_devices_details) returns an empty
  device list when no device is at the address or range, instead of raising a
  KeyError on 'device'. The CMDB read now goes through pyfortisiem.
- get_device_info returns a clear not-found result for an unknown IP (device
  empty, found false, message), instead of FortiSIEM's error payload as a
  successful result. A playbook lookup that finds nothing no longer ends the
  run in error.
- search_events filters on a single attribute. A scalar attribute used to be
  skipped, so the search returned unfiltered events. An unsupported attribute
  now fails with a clear error. The event query runs through pyfortisiem.
- get_incident_details works without a time range. FortiSIEM rejects an
  incident query with no window, so the lookup now covers the full history
  unless From/To are given (new optional inputs).
- Requires pyfortisiem 0.2.1 (incident lookup default window, CMDB and event
  query methods).

#### 6.1.9

- Sample playbooks: six use-case playbooks chain operations the collection did
  not exercise before: Triage Incident, Pull Evidence and Open Case (incident,
  associated events, related incidents, case, triage task, comment); Resolve
  Incident With Analyst Sign-Off (approval gate, resolution write, note,
  read-back); Watch List Lifecycle (creates a watch list, reads the entry back,
  counts entries, deletes only the list it created); Lookup Table Allow-List
  Refresh (create, import, check task, read, update, delete on its own table);
  Entity Context Check (device, address, host, user and IP context, with the
  lookups that may find nothing marked to continue); and Case Queue Review
  (read-only queue report).
- Connector defects found while proving the playbooks live (not changed in this
  release): get_devices_details_in_address raises a KeyError on 'device' when no
  device is at the address; get_incident_details fails with "Incident query time
  range is required" because the operation has no time-range input.
- The version here is 6.1.9: 6.1.8 is reserved by an in-progress catch-up fix.
- The ingestion chain and the existing playbooks are unchanged.

#### 6.1.7

- The alert description is restyled. Severity, status, category and event
  count render as coloured chips under the headline, MITRE ATT&CK techniques
  as tags, and the overview and incident-detail tables get section headings,
  row dividers and monospace values for IPs, rule ids and timestamps. Styling
  is inline CSS only (the description is sanitised rich text) with
  translucent colours that read on both the dark and light themes, and the
  output contains no Jinja braces.

#### 6.1.6

- Declared the ingestion target module in `info.json`. The Data Ingestion
  Wizard filters the modules it offers for a connector by
  `ingestion_preferences.modules`; without it the wizard falls back to an
  arbitrary create-permission module instead of the one the ingestion
  playbooks actually write to. Added
  `ingestion_preferences.modules: ["alerts"]` to match the `Create Record`
  step's `/api/3/upsert/alerts` collection so the wizard's Data Mapping page
  targets the correct module.

#### 6.1.5

- The Data Ingestion Wizard now shows its Data Mapping page for this connector.
  The wizard only renders that page when the create playbook contains a step
  named exactly `Create Record` (checked case-insensitively), and it reads that
  step's `arguments.collection` to detect the target module. The `Ingest`
  playbook's record-creation step was renamed from `Create Alerts` to
  `Create Record` so the wizard's page gate passes and the module is detected
  from `/api/3/upsert/alerts`. Previously the step name caused the wizard to
  silently skip the Data Mapping page.

#### 6.1.4

- The Data Ingestion Wizard's Data Mapping section now renders. The `Ingest`
  playbook gained an env_setup branch: when the wizard runs it with
  `vars.request.env_setup == true` (while the analyst designs the field
  mapping), it returns the first fetched, already-mapped incident as the
  sample so the wizard can preview real alert fields instead of silently
  proceeding to create records. Falls back to a representative hardcoded
  record when the pull window is empty.

#### 6.1.3

- The Data Ingestion sample collection and its ingestion playbooks now carry
  `dataingestion` in their `recordTags`, so the Data Ingestion Wizard can find
  them. The wizard discovers a collection by querying
  `/api/3/workflow_collections?recordTags=dataingestion`; previously the
  ingestion tags lived only in `exported_tags` and the playbooks' legacy `tag`
  field, so the collection's `recordTags` was empty and the wizard returned
  nothing. The collection is tagged `dataingestion` / `fortinet-fortisiemv2` /
  `Fortinet`, and the Fetch / Ingest / Init Macros playbooks carry
  `fetch` / `ingest` / `create` alongside `dataingestion`.

#### 6.1.2

- The Data Ingestion sample playbooks now build with the current version in
  the collection name, so they auto-import on connector upgrade. Previously the
  committed `playbooks.json` was still stamped for 6.0.4; FortiSOAR deletes a
  connector's sample collection on upgrade and re-imports it under the new
  version-derived name, so the ingestion playbooks (Fetch / Ingest / Init
  Macros) were missing after updating. The wizard contract
  (`exported_tags`, the Fetch config schema, and the Ingest Execute-menu
  trigger) is now expressed in the YAML source and compiled natively, with
  `playbooks/build.py` reduced to deterministic version stamping.

#### 6.1.1

- A non-JSON error body now reaches the caller as itself. FortiSIEM answers some
  bad requests (an incident id that is not an integer, for one) with plain text,
  and the JSON REST path parsed the body even to log it. The real error was lost
  behind "Expecting value: line 1 column 1". Bare JSON-string responses (the
  pre-7.5 query id) still decode as before.

#### 6.1.0

- v2 now runs playbooks written for `fortinet-fortisiem` (v1) with only the
  connector name changed. Every v1 6.0.0 operation exists here under the same
  name and accepts the same parameters:
  - Case management (`create_case`, `update_cases`, `get_list_cases`,
    `get_case_analysts`, `get_case_field_schema`, `upload_attachment_for_case`),
    `create_task` and `execute_api_request` are ported from v1 onto v2's REST
    client.
  - `run_report` accepts v1's `query_type: SQL Query` / `sql_query` (ClickHouse
    SQL report). Omitting `query_type` keeps the attribute/condition form.
  - `get_associated_events_new` is a hidden alias. New playbooks should use
    `get_associated_events`, which already runs the start/progress/result
    lifecycle.
  - `update_incident` declares v1's `actionStatus`.
- Fix: `get_associated_events` ignored its page size. info.json names the
  parameter `per_page`, but the code read only `perPage`. Both spellings now work.
- `create_task` with no metadata raises a clear error. The v1 code it was ported
  from failed with a NameError there.

#### 6.0.4

- Fixes a regression in 6.0.2: `sourcedata` was stored as the literal string
  `Array` on every alert. 6.0.2 had the mapper pre-serialise the payload and
  the playbook assign it with a bare `{{ }}`, which makes FortiSOAR parse the
  leading `{...}` and collapse the value -- the same trap the rendered
  description hit in 6.0.1. The mapper now emits `source_payload` as a dict
  and the playbook renders it with `| toJSON`, which keeps the description out
  of the blob without tripping the parse.

#### 6.0.3

- Ingestion no longer cold-starts forever when the watermark macro is missing.
  `Environment Setup` ran only on the wizard's `vars.request.env_setup` first
  pass, and `Update Last Alert Pull Time` only updates an existing macro -- so a
  configuration whose macro never got created would re-read the same `minutes`
  window on every run and silently ingest nothing. Observed on a live 8.0.0
  appliance as 100 scheduled runs, all reporting `finished`, with zero records
  created. `Get Macro Value` now runs first so the macro's absence is visible,
  and `Environment Setup` fires on that condition too.

#### 6.0.2

- `sourcedata` no longer carries a second copy of the rendered `description`.
  It is serialised in `field_mapping` with that key excluded, instead of by
  `| toJSON` in the ingestion playbook. The HTML is presentation derived from
  values already in the payload, and storing it twice accounted for roughly
  30% of every alert's source data.

#### 6.0.1

Alert field mapping.

- `description` is now rich text built from the incident (headline, overview
  table, MITRE ATT&CK list, incident detail) instead of FortiSIEM's raw
  `incidentDetail` JSON. The raw value was being parsed by FortiSOAR's
  templating and collapsed to the literal string `Array` on every alert.
- `alert_type` now resolves only to members of the `AlertType` picklist. It
  previously emitted `Security`, `Availability`, `Change` and
  `Anomaly Detection`, none of which are picklist values.
- The ingestion playbook maps `type`, `alertDetectionDate`, `eventTime`,
  `hostName`, `hostIPAddress`, `destinationIp`, `destinationPort`,
  `mitreattackid` and `mitreTechnique` in addition to the previous fields.
- Incident timestamps are also emitted as epoch seconds
  (`alert_generation_epoch`, `last_observed_epoch`) so the playbook assigns
  FortiSOAR's integer date columns directly.

#### What's Fixed
- Added a parameter Group By in the action Run Advanced Search Query.
- Fixed the issue where widget spinner would always show the following message on the alert's detailed view when an alert was updated during re-ingestion: Please wait while Indicators are being extracted. NOTE: You need to reconfigure data ingestion for this to work.

> **Notes**
> - Only FortiSIEM versions 7.1.0 and later are supported by this connector version.
> - The FortiSIEM API no longer supports filtering incidents based on sub-categories in the List Incidents action.
> - The Time From and Time To parameters in the Get Events For Incident action are supported only in the FortiSIEM v6.7.6.
