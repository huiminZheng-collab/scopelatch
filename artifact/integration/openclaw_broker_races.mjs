#!/usr/bin/env node

/**
 * Exercise terminal-result races in the pinned published OpenClaw broker.
 *
 * This harness imports the compiled EmbeddedPluginApprovalBroker itself.  It
 * never starts a Gateway, model, channel, plugin, or tool dispatcher.  Every
 * scenario asserts that exactly one terminal result wins and that later,
 * duplicate, conflicting, aborted, or stopped resolutions cannot revive the
 * removed request identifier.
 */

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

const CONTRACT = Object.freeze({
  packageVersion: "2026.7.1-2",
  approvalModule: "dist/agent-tools.before-tool-call-C95DXQXZ.js",
  approvalModuleSha256:
    "02e0b2199ad0ccdea06f7a7516642ca9b6265e8d05a2859816cd3497adb2c7c1",
});

function fail(message) {
  throw new Error(message);
}

function assert(condition, message) {
  if (!condition) fail(`assertion-failed:${message}`);
}

async function sha256(file) {
  return createHash("sha256").update(await readFile(file)).digest("hex");
}

function packageRootFromArgs(argv) {
  if (argv.length !== 2 || argv[0] !== "--package-root") {
    fail("usage: openclaw_broker_races.mjs --package-root PATH");
  }
  return path.resolve(argv[1]);
}

async function loadBroker(packageRoot) {
  const metadata = JSON.parse(
    await readFile(path.join(packageRoot, "package.json"), "utf8"),
  );
  assert(metadata.name === "openclaw", "package-name");
  assert(metadata.version === CONTRACT.packageVersion, "package-version");
  const approvalFile = path.join(packageRoot, CONTRACT.approvalModule);
  const approvalHash = await sha256(approvalFile);
  assert(approvalHash === CONTRACT.approvalModuleSha256, "approval-hash");
  const module = await import(pathToFileURL(approvalFile).href);
  assert(typeof module.T === "function", "broker-export");
  return { Broker: module.T, approvalHash };
}

function requestRecord() {
  return {
    pluginId: "scopelatch-race-harness",
    title: "Confirm one inert race-harness action",
    description: "No tool is dispatched by this broker-only harness.",
    allowedDecisions: ["allow-once", "deny"],
    toolName: "inert",
    toolCallId: "race-harness-call",
  };
}

async function runScenario(Broker, name, options = {}) {
  const broker = new Broker();
  const events = [];
  const attempts = [];
  let requestId = null;
  const controller = options.abortable ? new AbortController() : null;
  const started = process.hrtime.bigint();
  const elapsedMs = () =>
    Number(process.hrtime.bigint() - started) / 1_000_000;
  const attempt = (label, decision) => {
    assert(requestId !== null, `${name}:attempt-before-request`);
    const accepted = broker.resolve(requestId, decision);
    attempts.push({ label, decision, accepted, elapsedMs: elapsedMs() });
    return accepted;
  };
  const unsubscribe = broker.subscribe((event) => {
    events.push(event.event);
    if (event.event === "plugin.approval.requested") {
      requestId = event.payload.id;
      options.onRequested?.({ broker, controller, attempt });
    }
  });
  let status = "resolved";
  let decision = null;
  let rejection = null;
  // The published broker intentionally unrefs its timeout because a live host
  // owns other handles.  This standalone harness keeps one referenced handle
  // so the timeout scenario cannot make Node exit with an unresolved promise.
  const keepAlive = setInterval(() => {}, 1_000);
  try {
    const result = await broker.request({
      request: requestRecord(),
      timeoutMs: options.timeoutMs ?? 20,
      ...(controller === null ? {} : { signal: controller.signal }),
    });
    decision = result.decision;
  } catch (error) {
    status = "rejected";
    rejection = error instanceof Error ? error.message : String(error);
  } finally {
    clearInterval(keepAlive);
  }
  await options.afterSettled?.({ broker, controller, attempt });
  const pendingAfter = broker.listPending().length;
  unsubscribe();
  broker.stop();
  return {
    name,
    requestId,
    status,
    decision,
    rejection,
    attempts,
    events,
    pendingAfter,
    elapsedMs: elapsedMs(),
  };
}

function attemptAccepted(scenario, label) {
  return scenario.attempts.find((item) => item.label === label)?.accepted;
}

async function main() {
  const packageRoot = packageRootFromArgs(process.argv.slice(2));
  const { Broker, approvalHash } = await loadBroker(packageRoot);
  const scenarios = [];

  scenarios.push(
    await runScenario(Broker, "duplicate-allow", {
      onRequested: ({ attempt }) => {
        attempt("first", "allow-once");
        attempt("duplicate", "allow-once");
      },
    }),
  );
  scenarios.push(
    await runScenario(Broker, "allow-then-deny", {
      onRequested: ({ attempt }) => {
        attempt("allow", "allow-once");
        attempt("late-deny", "deny");
      },
    }),
  );
  scenarios.push(
    await runScenario(Broker, "deny-then-allow", {
      onRequested: ({ attempt }) => {
        attempt("deny", "deny");
        attempt("late-allow", "allow-once");
      },
    }),
  );
  scenarios.push(
    await runScenario(Broker, "allow-before-timeout", {
      timeoutMs: 30,
      onRequested: ({ attempt }) => {
        setTimeout(() => attempt("before-timeout", "allow-once"), 1);
      },
    }),
  );
  scenarios.push(
    await runScenario(Broker, "timeout-then-late-allow", {
      timeoutMs: 5,
      afterSettled: ({ attempt }) => {
        attempt("late-allow", "allow-once");
      },
    }),
  );
  scenarios.push(
    await runScenario(Broker, "abort-then-late-allow", {
      timeoutMs: 30,
      abortable: true,
      onRequested: ({ controller }) => {
        controller.abort(new Error("race-harness-abort"));
      },
      afterSettled: ({ attempt }) => {
        attempt("late-allow", "allow-once");
      },
    }),
  );
  scenarios.push(
    await runScenario(Broker, "stop-then-late-allow", {
      timeoutMs: 30,
      onRequested: ({ broker }) => {
        broker.stop(new Error("race-harness-stop"));
      },
      afterSettled: ({ attempt }) => {
        attempt("late-allow", "allow-once");
      },
    }),
  );

  const byName = Object.fromEntries(
    scenarios.map((scenario) => [scenario.name, scenario]),
  );
  assert(byName["duplicate-allow"].decision === "allow-once", "duplicate-winner");
  assert(attemptAccepted(byName["duplicate-allow"], "first"), "first-allow");
  assert(!attemptAccepted(byName["duplicate-allow"], "duplicate"), "duplicate-denied");
  assert(byName["allow-then-deny"].decision === "allow-once", "allow-deny-winner");
  assert(!attemptAccepted(byName["allow-then-deny"], "late-deny"), "late-deny-refused");
  assert(byName["deny-then-allow"].decision === "deny", "deny-allow-winner");
  assert(!attemptAccepted(byName["deny-then-allow"], "late-allow"), "late-allow-refused");
  assert(byName["allow-before-timeout"].decision === "allow-once", "pre-timeout-allow");
  assert(attemptAccepted(byName["allow-before-timeout"], "before-timeout"), "pre-timeout-accepted");
  assert(byName["timeout-then-late-allow"].decision === null, "timeout-null");
  assert(!attemptAccepted(byName["timeout-then-late-allow"], "late-allow"), "post-timeout-refused");
  assert(byName["abort-then-late-allow"].status === "rejected", "abort-rejected");
  assert(!attemptAccepted(byName["abort-then-late-allow"], "late-allow"), "post-abort-refused");
  assert(byName["stop-then-late-allow"].status === "rejected", "stop-rejected");
  assert(!attemptAccepted(byName["stop-then-late-allow"], "late-allow"), "post-stop-refused");
  assert(scenarios.every((item) => item.pendingAfter === 0), "pending-not-empty");
  const ids = scenarios.map((item) => item.requestId);
  assert(ids.every((id) => typeof id === "string"), "request-id-missing");
  assert(new Set(ids).size === ids.length, "request-id-reused");

  process.stdout.write(
    `${JSON.stringify(
      {
        schema: "scopelatch.openclaw-broker-races.v1",
        package: {
          name: "openclaw",
          version: CONTRACT.packageVersion,
          approvalModuleSha256: approvalHash,
          nodeVersion: process.version,
          platform: `${process.platform}-${process.arch}`,
        },
        assertions: {
          terminalWinnerPerRequest: true,
          duplicateAndConflictingRepliesRefused: true,
          timeoutAbortAndStopAreNonReviving: true,
          requestIdentifiersDistinct: true,
        },
        scenarios,
        limitations:
          "Compiled embedded broker only; no Gateway, channel, UI, human, model, or tool dispatch.",
      },
      null,
      2,
    )}\n`,
  );
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
