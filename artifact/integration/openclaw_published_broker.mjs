#!/usr/bin/env node

/**
 * Drive the approval boundary from the pinned, published OpenClaw package.
 *
 * This is deliberately not a reimplementation of the broker.  It verifies the
 * package version and the two audited compiled artifacts, imports OpenClaw's
 * EmbeddedPluginApprovalBroker and deferred approval function, and records the
 * actual result returned by that code.  It never starts a Gateway, loads a
 * model, opens a channel, or dispatches a tool.
 */

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

const CONTRACT = Object.freeze({
  schemaVersion: 1,
  packageVersion: "2026.7.1-2",
  approvalModule: "dist/agent-tools.before-tool-call-C95DXQXZ.js",
  approvalModuleSha256:
    "02e0b2199ad0ccdea06f7a7516642ca9b6265e8d05a2859816cd3497adb2c7c1",
  hookModule: "dist/hook-runner-global-BmIrGlLG.js",
  hookModuleSha256:
    "c066170e97a2355603f0bdd3079a687bf835632856a741fa9a92683d7d4b2750",
});

const MAX_INPUT_BYTES = 1_048_576;
const DECISIONS = new Set(["allow-once", "allow-always", "deny", "timeout"]);
const ALLOWED_DECISIONS = new Set(["allow-once", "allow-always", "deny"]);

function fail(message) {
  throw new Error(message);
}

function object(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    fail(`${label}-must-be-object`);
  }
  return value;
}

function exactFields(value, required, optional, label) {
  const keys = new Set(Object.keys(value));
  for (const key of required) {
    if (!keys.has(key)) fail(`${label}-missing-field:${key}`);
  }
  for (const key of keys) {
    if (!required.has(key) && !optional.has(key)) {
      fail(`${label}-unexpected-field:${key}`);
    }
  }
}

function nonemptyString(value, label) {
  if (typeof value !== "string" || value.length === 0 || value.includes("\0")) {
    fail(`${label}-must-be-nonempty-string`);
  }
  return value;
}

function normalizeRequest(value, index) {
  const label = `request-${index}`;
  const request = object(value, label);
  exactFields(
    request,
    new Set(["id", "toolName", "baseParams", "approval", "decision"]),
    new Set(["overrideParams", "toolCallId", "context"]),
    label,
  );
  const decision = nonemptyString(request.decision, `${label}-decision`);
  if (!DECISIONS.has(decision)) fail(`${label}-decision-invalid`);
  const approval = object(request.approval, `${label}-approval`);
  exactFields(
    approval,
    new Set([
      "pluginId",
      "title",
      "description",
      "allowedDecisions",
      "timeoutMs",
      "timeoutBehavior",
    ]),
    new Set(["severity", "timeoutReason"]),
    `${label}-approval`,
  );
  if (!Array.isArray(approval.allowedDecisions)) {
    fail(`${label}-allowed-decisions-must-be-array`);
  }
  const allowedDecisions = approval.allowedDecisions.map((item, itemIndex) => {
    const normalized = nonemptyString(
      item,
      `${label}-allowed-decision-${itemIndex}`,
    );
    if (!ALLOWED_DECISIONS.has(normalized)) {
      fail(`${label}-allowed-decision-invalid`);
    }
    return normalized;
  });
  if (new Set(allowedDecisions).size !== allowedDecisions.length) {
    fail(`${label}-allowed-decisions-duplicate`);
  }
  if (
    typeof approval.timeoutMs !== "number" ||
    !Number.isFinite(approval.timeoutMs) ||
    approval.timeoutMs < 1 ||
    approval.timeoutMs > 600_000
  ) {
    fail(`${label}-timeout-ms-invalid`);
  }
  if (approval.timeoutBehavior !== "allow" && approval.timeoutBehavior !== "deny") {
    fail(`${label}-timeout-behavior-invalid`);
  }
  return {
    id: nonemptyString(request.id, `${label}-id`),
    toolName: nonemptyString(request.toolName, `${label}-tool-name`),
    baseParams: object(request.baseParams, `${label}-base-params`),
    overrideParams:
      request.overrideParams === undefined
        ? undefined
        : object(request.overrideParams, `${label}-override-params`),
    toolCallId:
      request.toolCallId === undefined
        ? undefined
        : nonemptyString(request.toolCallId, `${label}-tool-call-id`),
    context:
      request.context === undefined
        ? undefined
        : object(request.context, `${label}-context`),
    approval: {
      pluginId: nonemptyString(approval.pluginId, `${label}-plugin-id`),
      title: nonemptyString(approval.title, `${label}-title`),
      description: nonemptyString(
        approval.description,
        `${label}-description`,
      ),
      allowedDecisions,
      timeoutMs: Math.floor(approval.timeoutMs),
      timeoutBehavior: approval.timeoutBehavior,
      ...(approval.severity === undefined ? {} : { severity: approval.severity }),
      ...(approval.timeoutReason === undefined
        ? {}
        : {
            timeoutReason: nonemptyString(
              approval.timeoutReason,
              `${label}-timeout-reason`,
            ),
          }),
    },
    decision,
  };
}

async function sha256(file) {
  const bytes = await readFile(file);
  return createHash("sha256").update(bytes).digest("hex");
}

async function verifyPackage(packageRoot) {
  const packageFile = path.join(packageRoot, "package.json");
  const metadata = JSON.parse(await readFile(packageFile, "utf8"));
  if (metadata.name !== "openclaw") fail("package-name-mismatch");
  if (metadata.version !== CONTRACT.packageVersion) fail("package-version-mismatch");
  const approvalFile = path.join(packageRoot, CONTRACT.approvalModule);
  const hookFile = path.join(packageRoot, CONTRACT.hookModule);
  const [approvalHash, hookHash] = await Promise.all([
    sha256(approvalFile),
    sha256(hookFile),
  ]);
  if (approvalHash !== CONTRACT.approvalModuleSha256) {
    fail("approval-module-hash-mismatch");
  }
  if (hookHash !== CONTRACT.hookModuleSha256) {
    fail("hook-module-hash-mismatch");
  }
  return { approvalFile, approvalHash, hookHash };
}

async function driveRequest(runtime, request) {
  const broker = new runtime.EmbeddedPluginApprovalBroker();
  const events = [];
  let callbackResolution = null;
  const unsubscribe = broker.subscribe((event) => {
    events.push(event.event);
    if (event.event === "plugin.approval.requested" && request.decision !== "timeout") {
      if (!broker.resolve(event.payload.id, request.decision)) {
        fail(`broker-refused-decision:${request.id}`);
      }
    }
  });
  runtime.setEmbeddedMode(true);
  runtime.setEmbeddedBroker(broker);
  const started = process.hrtime.bigint();
  // OpenClaw intentionally unrefs its approval timeout timer because a live
  // host already has other event-loop handles.  The standalone harness needs
  // one referenced handle so an unresolved request can actually reach timeout.
  const keepAlive = setInterval(() => {}, 1_000);
  try {
    const outcome = await runtime.requestDeferred({
      deferredApproval: {
        approval: {
          ...request.approval,
          onResolution: (resolution) => {
            callbackResolution = resolution;
          },
        },
        toolName: request.toolName,
        ...(request.toolCallId === undefined
          ? {}
          : { toolCallId: request.toolCallId }),
        ...(request.context === undefined ? {} : { ctx: request.context }),
        baseParams: request.baseParams,
        ...(request.overrideParams === undefined
          ? {}
          : { overrideParams: request.overrideParams }),
      },
    });
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1_000_000;
    return {
      id: request.id,
      requestedDecision: request.decision,
      blocked: outcome.blocked === true,
      legacyAllowed: outcome.blocked !== true,
      approvalResolution:
        outcome.approvalResolution ?? callbackResolution ?? null,
      params: outcome.params,
      reason: outcome.reason ?? null,
      disposition: outcome.disposition ?? null,
      deniedReason: outcome.deniedReason ?? null,
      brokerEvents: events,
      elapsedMs,
    };
  } finally {
    clearInterval(keepAlive);
    runtime.clearEmbeddedBroker(broker);
    runtime.setEmbeddedMode(false);
    unsubscribe();
    broker.stop();
  }
}

async function readStdin() {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_INPUT_BYTES) fail("input-too-large");
    chunks.push(chunk);
  }
  if (size === 0) fail("input-empty");
  return Buffer.concat(chunks).toString("utf8");
}

function optionsFromArgs(argv) {
  const values = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (
      (flag !== "--package-root" && flag !== "--input-file") ||
      value === undefined ||
      values.has(flag)
    ) {
      fail("unexpected-command-line-arguments");
    }
    values.set(flag, nonemptyString(value, flag.slice(2)));
  }
  const packageRoot = values.get("--package-root");
  if (packageRoot === undefined) fail("package-root-required");
  return {
    packageRoot: path.resolve(packageRoot),
    inputFile:
      values.get("--input-file") === undefined
        ? undefined
        : path.resolve(values.get("--input-file")),
  };
}

async function main() {
  const options = optionsFromArgs(process.argv.slice(2));
  const packageRoot = options.packageRoot;
  const verified = await verifyPackage(packageRoot);
  const inputText =
    options.inputFile === undefined
      ? await readStdin()
      : await readFile(options.inputFile, "utf8");
  if (Buffer.byteLength(inputText, "utf8") > MAX_INPUT_BYTES) {
    fail("input-too-large");
  }
  const input = object(JSON.parse(inputText), "input");
  exactFields(
    input,
    new Set(["schemaVersion", "requests"]),
    new Set(),
    "input",
  );
  if (input.schemaVersion !== CONTRACT.schemaVersion) {
    fail("schema-version-mismatch");
  }
  if (!Array.isArray(input.requests) || input.requests.length === 0) {
    fail("requests-must-be-nonempty-array");
  }
  const requests = input.requests.map(normalizeRequest);
  const module = await import(pathToFileURL(verified.approvalFile).href);
  const runtime = {
    requestDeferred: module.u,
    EmbeddedPluginApprovalBroker: module.T,
    setEmbeddedBroker: module.D,
    clearEmbeddedBroker: module.E,
    setEmbeddedMode: module.k,
  };
  if (
    typeof runtime.requestDeferred !== "function" ||
    typeof runtime.EmbeddedPluginApprovalBroker !== "function" ||
    typeof runtime.setEmbeddedBroker !== "function" ||
    typeof runtime.clearEmbeddedBroker !== "function" ||
    typeof runtime.setEmbeddedMode !== "function"
  ) {
    fail("published-module-export-contract-mismatch");
  }
  const results = [];
  for (const request of requests) {
    results.push(await driveRequest(runtime, request));
  }
  process.stdout.write(
    `${JSON.stringify({
      schemaVersion: CONTRACT.schemaVersion,
      package: {
        name: "openclaw",
        version: CONTRACT.packageVersion,
        approvalModuleSha256: verified.approvalHash,
        hookModuleSha256: verified.hookHash,
        nodeVersion: process.version,
        platform: `${process.platform}-${process.arch}`,
      },
      results,
    })}\n`,
  );
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
