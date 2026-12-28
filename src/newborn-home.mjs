/** SOUL-1 only carries commitments. The Reading journal lives inside the existing encrypted home. */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { keyDerivedUuaidFor } from "@uuaid/pillar";
import { assertSoulActive, loadSoulChain, verifyVendoredSoulIntegrity } from "./citizen.mjs";
import { jcs, sha256Hex } from "./crypto.mjs";
import { writeAtomicFsync } from "./encrypted-home.mjs";
import { amend, assertValidNext, layerRoots, memoryLeaf, sign, versionHash } from "./vendor/soul/index.mjs";
import { createNewbornBrain, verifyNewbornJournal } from "./newborn.mjs";

const journal = dir => join(dir, "soul", "newborn-reading.json");
const save = (path, value) => writeAtomicFsync(path, Buffer.from(JSON.stringify(value) + "\n"));
const load = dir => existsSync(journal(dir)) ? JSON.parse(readFileSync(journal(dir), "utf8")) : [];
function commitments(rows) {
  const roots = layerRoots(rows.map(row => {
    const reviewed = row.kind === "correction" || row.kind === "lesson";
    const outside = row.kind === "received";
    return memoryLeaf({
      id: row.entry.entryId, layer: outside ? "self.bad" : "self.good",
      type: reviewed ? "semantic" : "episodic", contentHash: sha256Hex(jcs(row)),
      sources: row.entry.witnessRefs, at: new Date(row.entry.createdAt).toISOString(),
      confidence: reviewed ? 90 : 0, provenance: outside ? "untrusted" : reviewed ? "principal" : "self",
    });
  }));
  return { "self.good": roots["self.good"], "self.bad": roots["self.bad"] };
}

// Bind the first Reading in genesis itself, so guardian and key history retain their sequence numbers.
export async function prepareBirthReading(homeDir, identity) {
  let rows = [];
  const brain = createNewbornBrain({ identity, assertActive: () => {}, read: () => rows, write: next => { rows = next; } });
  const thought = await brain.birth();
  save(journal(homeDir), rows);
  save(join(homeDir, "first-thought.json"), thought);
  return { ...layerRoots([]), ...commitments(rows) };
}

/** For a mounted, private working copy only. The caller commits the whole vault once or discards it. */
export function openNewbornHome({ homeDir, identity, requireActive = () => {}, local, requestLease }) {
  verifyVendoredSoulIntegrity();
  // SOUL keeps the subject at rotation. A Reading always names the specific key that signed it.
  const namespace = identity.uuaid.split(":")[1];
  const authorUuaid = keyDerivedUuaidFor(identity.publicKeyHex, { namespace, objectType: "agent" });
  const author = { ...identity, uuaid: authorUuaid };
  // A guardian revival creates a new transport name and explicitly records its lineage.
  // Never infer that relationship just because a rotation happened at some point.
  const cfgPath = join(homeDir, "pillar", "config.json");
  const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : null;
  const hasRevival = cfg?.lineageSubjectUuaid && cfg.uuaid === identity.uuaid &&
    cfg.publicKeyHex === identity.publicKeyHex && identity.uuaid === authorUuaid;
  const subject = hasRevival ? cfg.lineageSubjectUuaid : identity.uuaid;
  let retired = new Set();
  const historicalAuthor = entry => retired.has(entry.authorPublicKey);
  function inspect() {
    const soul = assertSoulActive(homeDir, "newborn");
    if (!authorUuaid || soul.subject !== subject || soul.keys.current !== identity.publicKeyHex ||
        (hasRevival && !soul.lineage.keyHistory.length))
      throw new Error("NEWBORN_SOUL_MISMATCH");
    retired = new Set(soul.lineage.keyHistory.map(k => k.publicKey));
    const rows = load(homeDir);
    const roots = commitments(rows);
    for (const name of Object.keys(roots)) {
      if (jcs(soul.memory.layers[name]) !== jcs(roots[name]))
        throw new Error("NEWBORN_MEMORY_ROOT_MISMATCH: existing memory is missing or belongs to another store");
    }
    return { soul, rows };
  }
  const learner = createNewbornBrain({
    identity: author, local, requestLease, historicalAuthor, assertActive: requireActive,
    read: () => inspect().rows,
    write(next, expected) {
      const { soul, rows } = inspect();
      if (verifyNewbornJournal(rows, author, historicalAuthor).head !== expected) throw new Error("NEWBORN_HEAD_CHANGED");
      const chain = loadSoulChain(homeDir);
      const last = next.at(-1);
      const change = amend(soul, doc => Object.assign(doc.memory.layers, commitments(next)), {
        summary: "Reading: " + last.kind, evidence: [last.entry.entryId],
        createdAt: new Date(Math.max(Date.now(), Date.parse(soul.createdAt) + 1)).toISOString(),
      });
      const signed = sign(change, { ...identity, uuaid: soul.subject }, "subject");
      assertValidNext(chain, signed);
      if (versionHash(loadSoulChain(homeDir).at(-1)) !== versionHash(soul)) throw new Error("NEWBORN_HEAD_CHANGED");
      save(journal(homeDir), next);
      save(join(homeDir, "soul", "chain.json"), [...chain, signed]);
    },
  });
  return Object.freeze({
    ...learner,
    async status() {
      const s = await learner.status();
      return { ...s, uuaid: subject, readingAuthorUuaid: s.uuaid };
    },
  });
}
