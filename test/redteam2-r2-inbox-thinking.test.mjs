import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { stripThinking as stripBrowser } from "../src/brain-browser.mjs";
import { stripThinking } from "../src/brain-commons.mjs";
import { revokePillarOs } from "../src/first-boot.mjs";
import { createMeshInboxLog, deleteMeshInbox, MAX_MESH_INBOX_BYTES } from "../src/mesh-inbox.mjs";

const consentCheck = (state) => () => {
  const p = join(state, "consent-state.json");
  if (existsSync(p) && JSON.parse(readFileSync(p, "utf8")).revoked === true) throw new Error("CONSENT_REVOKED: test");
};

async function withState(fn) {
  const state = mkdtempSync(join(tmpdir(), "pillar-mesh-inbox-"));
  try {
    await fn(state, join(state, "mesh-inbox.jsonl"));
  } finally {
    rmSync(state, { recursive: true, force: true });
  }
}

test("RedTeam-2 H1: a mesh that still runs after revoke does not write mesh-inbox.jsonl again", async () => {
  await withState(async (state, file) => {
    const log = createMeshInboxLog({ stateDir: state, assertConsent: consentCheck(state) });
    assert.equal(log.record({ sender: "a", body: "before" }), true);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    await revokePillarOs({ stateDir: state });
    assert.equal(existsSync(file), false);
    assert.equal(log.record({ sender: "a", body: "after" }), false);
    assert.equal(existsSync(file), false);
  });
});

test("RedTeam-2 H1: a revoke between the consent check and the write leaves no file", async () => {
  await withState(async (state, file) => {
    const check = consentCheck(state);
    let calls = 0;
    const log = createMeshInboxLog({
      stateDir: state,
      assertConsent: () => {
        calls += 1;
        check();
        if (calls === 1) {
          // The other process does its whole revoke right after this check passed.
          writeFileSync(join(state, "consent-state.json"), JSON.stringify({ revoked: true }));
          deleteMeshInbox(state);
        }
      },
    });
    assert.equal(log.record({ sender: "a", body: "in the gap" }), false);
    assert.equal(calls, 2);
    assert.equal(existsSync(file), false);
  });
});

test("RedTeam-2 H1: an expired consent stops the log but keeps the owner's file", async () => {
  await withState(async (state, file) => {
    let expired = false;
    const log = createMeshInboxLog({
      stateDir: state,
      assertConsent: () => {
        if (expired) throw new Error("CONSENT_EXPIRED: test");
      },
    });
    log.record({ sender: "a", body: "kept" });
    const before = readFileSync(file, "utf8");
    expired = true;
    assert.equal(log.record({ sender: "a", body: "dropped" }), false);
    assert.equal(readFileSync(file, "utf8"), before);
  });
});

test("mesh-inbox.jsonl keeps its size cap, its rate per sender and the newest rows", async () => {
  await withState(async (state, file) => {
    let t = 1_000_000;
    const log = createMeshInboxLog({ stateDir: state, assertConsent: () => {}, now: () => t });
    for (let i = 0; i < 40; i += 1) assert.equal(log.record({ sender: "a", n: i }), true);
    assert.equal(readFileSync(file, "utf8").trim().split("\n").length, 30);
    for (let i = 0; i < 60; i += 1) {
      t += 3_000;
      log.record({ sender: "b", n: i, body: "x".repeat(9_000) });
    }
    assert.ok(statSync(file).size <= MAX_MESH_INBOX_BYTES);
    assert.equal(JSON.parse(readFileSync(file, "utf8").trim().split("\n").at(-1)).n, 59);
    assert.equal(existsSync(`${file}.tmp`), false);
  });
});

test("RedTeam-2 H4: stripThinking removes every common form of model reasoning", () => {
  for (const [input, expected] of [
    ["Hello", "Hello"],
    ["<think>a</think>Hi", "Hi"],
    ["a plan</think>Hi", "Hi"],
    ["Yes. <think>a</think> Done.", "Yes.  Done."],
    ["Hi <think>never closed", "Hi"],
    ["<thinking>a</thinking>Hi", "Hi"],
    ['<THINK class="x">a</THINK >Hi', "Hi"],
    ["<think>a<think>b</think>c</think>Hi", "Hi"],
    ["<thi<think>q</think>nk>secret", ""],
    ["I think 1 < 2 and <thinker> is a word", "I think 1 < 2 and <thinker> is a word"],
    [null, ""],
  ]) {
    assert.equal(stripThinking(input), expected, String(input));
  }
  assert.equal(stripBrowser, stripThinking, "browser and Node must share one filter");
  const started = Date.now();
  for (const hostile of ["<think>", "<think ", "</think>", "<think"]) stripThinking(hostile.repeat(200_000));
  assert.ok(Date.now() - started < 5_000, "a hostile reply must not make the filter slow");
});
