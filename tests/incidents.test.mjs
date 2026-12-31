import { test } from "node:test";
import assert from "node:assert/strict";
import {
  INCIDENT_STATUSES,
  SAMPLE_INCIDENTS,
  analystNextStep,
  canTransition,
  filterIncidents,
  incidentsFromAlerts,
  isOverdue,
  nextStatuses,
  sortIncidents,
  summariseIncidents,
  transitionIncident,
} from "../js/incidents.js";
import { SAMPLE_DETECTOR_EVENTS, runDetectors } from "../js/detectors.js";

test("sample incidents are simulated, doc-IP only, and cover every status", () => {
  const statuses = new Set(SAMPLE_INCIDENTS.map((incident) => incident.status));
  for (const status of INCIDENT_STATUSES) assert.ok(statuses.has(status.id), status.id);
  for (const incident of SAMPLE_INCIDENTS) {
    assert.match(incident.source, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
    assert.ok(incident.nextStep.length > 10);
    assert.ok(incident.evidence.length > 10);
  }
});

test("workflow allows forward stages and reopening, never new -> closed", () => {
  const fresh = SAMPLE_INCIDENTS.find((incident) => incident.status === "new");
  assert.deepEqual(nextStatuses("new"), ["investigating"]);
  assert.equal(canTransition(fresh, "closed"), false);
  assert.equal(transitionIncident(fresh, "closed"), null);
  const moved = transitionIncident(fresh, "investigating");
  assert.equal(moved.status, "investigating");
  assert.equal(fresh.status, "new", "original must not be mutated");
  assert.ok(nextStatuses("contained").includes("investigating"), "reopen path exists");
  assert.deepEqual(nextStatuses("closed"), ["investigating"]);
  assert.deepEqual(nextStatuses("nonsense"), []);
});

test("detector alerts become new incidents with evidence and next step", () => {
  const alerts = runDetectors(SAMPLE_DETECTOR_EVENTS);
  const incidents = incidentsFromAlerts(alerts);
  assert.equal(incidents.length, alerts.length);
  assert.ok(incidents.every((incident) => incident.status === "new"));
  assert.ok(incidents.every((incident) => incident.id.startsWith("INC-")));
  assert.deepEqual(incidentsFromAlerts([]), []);
  assert.deepEqual(incidentsFromAlerts(null), []);
});

test("filtering by severity, status and search text", () => {
  assert.ok(filterIncidents(SAMPLE_INCIDENTS, { severity: "critical" }).every(
    (incident) => incident.severity === "critical",
  ));
  assert.equal(filterIncidents(SAMPLE_INCIDENTS, { status: "new" }).length, 3);
  assert.equal(filterIncidents(SAMPLE_INCIDENTS, { query: "203.0.113.14" }).length, 1);
  assert.equal(filterIncidents(SAMPLE_INCIDENTS, { query: "INC-2003" })[0].status, "contained");
  assert.equal(filterIncidents(SAMPLE_INCIDENTS).length, SAMPLE_INCIDENTS.length);
  assert.deepEqual(filterIncidents(null), []);
});

test("priority sort puts open critical work first and closed last", () => {
  const sorted = sortIncidents(SAMPLE_INCIDENTS);
  assert.equal(sorted[0].severity, "critical");
  assert.equal(sorted.at(-1).status, "closed");
  const oldest = sortIncidents(SAMPLE_INCIDENTS, "oldest");
  assert.ok(oldest[0].ageMinutes >= oldest[1].ageMinutes);
  const byStatus = sortIncidents(SAMPLE_INCIDENTS, "status");
  assert.equal(byStatus[0].status, "new");
  assert.deepEqual(sortIncidents(null), []);
});

test("summary counts by status/severity and flags overdue open work", () => {
  const summary = summariseIncidents(SAMPLE_INCIDENTS);
  assert.equal(summary.total, SAMPLE_INCIDENTS.length);
  assert.equal(summary.bySeverity.critical, 2);
  assert.equal(summary.open, summary.total - summary.byStatus.resolved - summary.byStatus.closed);
  // INC-2001 is critical, investigating, 95 min old: past the 60-min target.
  assert.equal(isOverdue(SAMPLE_INCIDENTS.find((i) => i.id === "INC-2001")), true);
  // Resolved/closed incidents are never overdue, however old.
  assert.equal(isOverdue(SAMPLE_INCIDENTS.find((i) => i.id === "INC-2007")), false);
  assert.ok(summary.overdue >= 1);
  assert.deepEqual(summariseIncidents([]).bySeverity, { low: 0, medium: 0, high: 0, critical: 0 });
});

test("analyst next step is explicit, with triage-first for urgent new work", () => {
  const urgentNew = SAMPLE_INCIDENTS.find((i) => i.id === "INC-2008");
  assert.match(analystNextStep(urgentNew), /^Triage first:/);
  const closed = SAMPLE_INCIDENTS.find((i) => i.status === "closed");
  assert.match(analystNextStep(closed), /closed/i);
  assert.equal(analystNextStep(null), "");
});
