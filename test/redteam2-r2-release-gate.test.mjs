import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { readStrictTarEntries } from "../scripts/match-signed-release.mjs";

function entry(name, { data = "", type = "0", mode = 0o644, size = null, breakSum = false } = {}) {
  const body = Buffer.from(data);
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, "latin1");
  h.write(`${mode.toString(8).padStart(6, "0")} \0`, 100, "latin1");
  h.write(`${(size ?? body.length).toString(8).padStart(11, "0")} `, 124, "latin1");
  h.write(type, 156, "latin1");
  h.write("ustar\u000000", 257, "latin1");
  h.fill(0x20, 148, 156);
  const sum = h.reduce((a, b) => a + b, 0) + (breakSum ? 1 : 0);
  h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "latin1");
  return Buffer.concat([h, body, Buffer.alloc((512 - (body.length % 512)) % 512)]);
}
const tar = (...parts) => Buffer.concat([...parts, Buffer.alloc(1024)]);
const good = entry("package/a.mjs", { data: "1" });

test("RedTeam-2 H5: the raw tar reader accepts plain files and empty directories", () => {
  const r = readStrictTarEntries(tar(entry("package/", { type: "5", mode: 0o755 }), good));
  assert.equal(r.ok, true, r.reason);
  assert.deepEqual(r.entries, ["5 755 package", "0 644 package/a.mjs"]);
});

test("RedTeam-2 H5: the raw tar reader refuses what macOS tar and npm read differently", () => {
  for (const [label, bytes, reason] of [
    ["PAX header", tar(entry("x", { type: "x", data: "a" }), good), /entry type 'x'/],
    ["global PAX header", tar(entry("g", { type: "g", data: "a" }), good), /entry type 'g'/],
    ["GNU long name", tar(entry("././@LongLink", { type: "L", data: "a" }), good), /entry type 'L'/],
    ["symbolic link", tar(entry("package/l", { type: "2" }), good), /entry type '2'/],
    ["AppleDouble name", tar(entry("package/._a.mjs", { data: "2" }), good), /unsafe tar entry name/],
    ["parent folder", tar(entry("package/../b", { data: "2" })), /unsafe tar entry name/],
    ["absolute path", tar(entry("/b", { data: "2" })), /unsafe tar entry name/],
    ["same name twice", tar(good, good), /used twice/],
    ["same name, other case", tar(good, entry("package/A.mjs", { data: "2" })), /used twice/],
    ["directory with a body", tar(entry("package/", { type: "5", data: "hidden" }), good), /directory with a body/],
    ["wrong checksum", tar(entry("package/b", { data: "2", breakSum: true })), /checksum/],
    ["size past the end", tar(entry("package/b", { data: "2", size: 1 << 20 })), /bad mode or size/],
    ["record after one empty block", tar(good, Buffer.alloc(512), entry("package/b", { data: "2" })), /RedTeam-2 G1/],
    ["record after the end", tar(good, Buffer.alloc(1024), entry("package/b", { data: "2" })), /RedTeam-2 G1/],
    ["no end block", good, /no zero EOF block/],
  ]) {
    const r = readStrictTarEntries(bytes);
    assert.equal(r.ok, false, label);
    assert.match(r.reason, reason, label);
  }
});

test("RedTeam-2 H3: signed RELEASE-METADATA.json takes buildSeq from the signed manifest", () => {
  const src = readFileSync(join(process.cwd(), "scripts", "sign-release-in-place.mjs"), "utf8");
  assert.equal(/buildSeq:\s*\d/.test(src), false, "buildSeq must not be a fixed number");
});
