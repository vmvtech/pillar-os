import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateIdentity } from "@uuaid/pillar-client/identity";
import {
  BIRTH_ANSWER, BIRTH_QUESTION, EncryptedHomeVault, Keychain, createBrowserConsentDoc,
  createIndexedDbKvStore, createLocalFloorBrain, createSignedReadingEntry,
  fillOrLeaseBrainAndSignFirstThought, fulfillBrainLeaseSegment, initSoulAtBirth,
  loadSoulChain, resolveHomeUnlockSecret, verifyFirstThought, verifyReadingEntry, wakeBrowserPillarOs,
} from "../src/index.mjs";
import { verifyChain } from "../src/vendor/soul/index.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const who = () => generateIdentity({ namespace: "pillar", objectType: "agent" });
const cli = (args, cwd = root) => spawnSync(process.execPath, [join(root, "bin/pillar-os.mjs"), ...args], {
  encoding: "utf8", cwd, timeout: 30000, env: { PATH: process.env.PATH, HOME: cwd, TZ: "America/Los_Angeles" },
});

test("P2: strict public Reading verification still rejects a permanent subject paired with a different current key", () => {
  const first = who(), current = who();
  const input = { topic: "test", summary: "one observation" };
  const ok = createSignedReadingEntry({ ...input, authorIdentity: current });
  assert.equal(verifyReadingEntry(ok).ok, true);
  assert.throws(() => createSignedReadingEntry({ ...input, authorIdentity: { ...current, uuaid: first.uuaid } }),
    /READING_BAD_AUTHOR/);
  assert.equal(verifyReadingEntry({ ...ok, authorUuaid: first.uuaid }).ok, false);
});

test("P3: four-method store, missing values as undefined, encrypted reload, simultaneous writers and revoke", async () => {
  const data = new Map();
  let barrier;
  const kvStore = {
    async get(k) {
      const value = data.get(k);
      if (barrier && k.startsWith("pillar-os:newborn:")) {
        const b = barrier;
        if (++b.count === 2) { barrier = null; b.release(); }
        await b.gate;
      }
      return value;
    },
    async set(k, value) { await new Promise(r => setTimeout(r, 8)); data.set(k, value); },
    async delete(k) { data.delete(k); },
    async clear() { data.clear(); },
  };
  const storageMode = "encrypted-local";
  const consent = createBrowserConsentDoc({ storageMode, confirmationText: "WAKE", permittedNetworkOrigins: [] });
  const opts = { kvStore, consent, storageMode, passphrase: randomBytes(22).toString("hex") };
  const a = await wakeBrowserPillarOs(opts);
  assert.equal((await a.brain.newborn.status()).entries, 1);
  const prompt = "What shape marks the trail?";
  const answer = "Three small diamonds";
  await a.brain.newborn.correct({ prompt, answer });
  const b = await wakeBrowserPillarOs(opts);
  assert.equal(b.uuaid, a.uuaid);
  assert.equal((await b.brain.newborn.think({ prompt })).answer, answer);
  const reading = "pillar-os:newborn:" + a.uuaid;
  assert.ok(!data.get(reading).includes(answer));
  const pair = Promise.withResolvers();
  barrier = { count: 0, gate: pair.promise, release: pair.resolve };
  const results = await Promise.allSettled([a, b].map((h, i) =>
    h.brain.newborn.correct({ prompt: "Test " + i, answer: "A correction" })));
  assert.equal(results.filter(r => r.status === "fulfilled").length, 1);
  assert.match(results.find(r => r.status === "rejected").reason.message, /HEAD_CHANGED/);
  assert.equal((await b.brain.newborn.status()).entries, 4);
  await b.revoke({ withdrawPublicListing: false });
  await assert.rejects(a.brain.newborn.status(), /CONSENT_REVOKED/);
  assert.equal(data.has(reading), false);
});

test("P3: an IndexedDB transaction error rejects instead of reporting a saved Reading", async () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  const problem = new Error("test write failed");
  let closed = false;
  Object.defineProperty(globalThis, "indexedDB", { configurable: true, value: {
    open() {
      const request = { result: {
        close() { closed = true; },
        transaction() {
          const tx = { error: problem, objectStore: () => ({ get: () => ({}) }) };
          queueMicrotask(() => {
            if (tx.onerror) tx.onerror();
            else tx.oncomplete();
          });
          return tx;
        },
      } };
      queueMicrotask(() => request.onsuccess());
      return request;
    },
  } });
  try {
    await assert.rejects(createIndexedDbKvStore().putReading("diary", null, "value"), /test write failed/);
    assert.equal(closed, true);
  } finally {
    if (original) Object.defineProperty(globalThis, "indexedDB", original);
    else delete globalThis.indexedDB;
  }
});

test("P4: removed local runner and flags are unavailable before opening any citizen home", () => {
  assert.equal(existsSync(join(root, "src", "glimmer-local.mjs")), false);
  for (const opt of ["--glimmer", "--model-sha256", "--completion-bin"]) {
    const result = cli(["brain", "think", opt, "unused"]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Unknown option/i);
    assert.ok(result.stderr.includes(opt));
  }
});

// A 0.2.2 format home: real keychain, SOUL genesis and first thought, no Reading or learning roots.
// An optional clean checkout also exercises the actual release's consent and wake commands.
for (const leased of [true, false]) test("P5: preserve " + (leased ? "leased" : "local") + " first thought during encrypted CLI upgrade", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "pillar-legacy-home-"));
  const state = join(tmp, "state");
  const vault = new EncryptedHomeVault({ vaultPath: join(state, "home.vault.enc"), mountDir: join(state, "check") });
  try {
    mkdirSync(state, { mode: 0o700 });
    const oldRoot = process.env.PILLAR_TEST_022_ROOT;
    if (oldRoot) {
      const oldHostImage = join(oldRoot, "host-body");
      const trusted = JSON.parse(readFileSync(join(oldHostImage, "manifest.json"), "utf8")).signerPublicKey;
      const consent = join(state, "operator-consent.json");
      for (const args of [
        ["consent-init", "--file", consent, "--image", oldHostImage, "--trusted-key", trusted, "--no-square"],
        ["wake", "--state", state, "--image", oldHostImage, "--trusted-key", trusted, "--consent-file", consent],
      ]) {
        const ret = spawnSync(process.execPath, [join(oldRoot, "bin/pillar-os.mjs"), ...args], {
          cwd: tmp, encoding: "utf8", timeout: 30000, env: { PATH: process.env.PATH, HOME: tmp },
        });
        assert.equal(ret.status, 0, "the clean 0.2.2 fixture must wake");
      }
    }
    const secret = resolveHomeUnlockSecret({ stateDir: state });
    const { mountDir } = vault.open(secret);
    const keyfile = join(mountDir, "pillar", "keychain.json");
    if (!oldRoot) {
      mkdirSync(join(mountDir, "pillar"), { recursive: true, mode: 0o700 });
      new Keychain(keyfile).save(Keychain.generate({ uuaidNamespace: "pillar", objectType: "agent" }), { passphrase: secret });
    }
    const k = new Keychain(keyfile).load({ passphrase: secret });
    const privateDer = k.privateKey.export({ type: "pkcs8", format: "der" });
    const identity = { uuaid: k.uuaid, publicKeyHex: k.publicKeyHex, seedHex: privateDer.subarray(-32).toString("hex") };
    privateDer.fill(0);
    if (!oldRoot) initSoulAtBirth({ homeDir: mountDir, stateDir: state, agentIdentity: identity, initialGuardian: who() });
    const journal = join(mountDir, "soul", "newborn-reading.json");
    assert.equal(existsSync(journal), false);
    const teacher = who();
    const floorBrain = createLocalFloorBrain({ inferFn: () => leased ? "Unreviewed peer observation" : "My earlier observation" });
    const { firstThought, leaseReceipt } = await fillOrLeaseBrainAndSignFirstThought({
      identity, prompt: "My old question",
      ...(leased ? { leaseSegmentFn: leaseRequest => fulfillBrainLeaseSegment({
        providerIdentity: teacher, floorBrain, leaseRequest,
      }) } : { localFloorBrain: floorBrain }),
    });
    assert.equal(firstThought.brainMode, leased ? "leased-segment" : "local-floor");
    assert.equal(verifyFirstThought(firstThought, { expectedUuaid: k.uuaid, leaseReceipt }).ok, true);
    const file = join(mountDir, "first-thought.json");
    const bytes = Buffer.from(JSON.stringify(firstThought, null, 2) + "\n");
    writeFileSync(file, bytes, { mode: 0o600 });
    vault.commit(secret, { uuaid: k.uuaid });
    vault.closeAndWipeMount();
    for (let i = 0; i < 2; ++i) {
      const result = cli(["brain", "think", "--state", state, "--prompt", BIRTH_QUESTION], tmp);
      assert.equal(result.status, 0, "legacy home must accept brain think");
      if (leased) assert.equal(JSON.parse(result.stdout).answer, BIRTH_ANSWER);
    }
    vault.open(secret);
    assert.ok(readFileSync(file).equals(bytes), "preserve the exact signed file");
    const rows = JSON.parse(readFileSync(journal, "utf8"));
    assert.equal(rows.length, 3);
    assert.equal(rows.filter(r => r.kind === "birth").length, 1);
    assert.equal(rows[0].entry.summary, leased ? BIRTH_ANSWER : firstThought.thoughtText);
    assert.equal(rows[0].proof.brainMode, "local-floor");
    assert.equal(rows.some(r => r.kind === "lesson"), false);
    assert.ok(rows.every(r => verifyReadingEntry(r.entry).ok));
    assert.ok(!JSON.stringify(rows).includes("Unreviewed peer observation"));
    assert.equal(verifyChain(loadSoulChain(mountDir)).ok, true);
  } finally {
    vault.closeAndWipeMount();
    rmSync(tmp, { recursive: true, force: true });
  }
});
