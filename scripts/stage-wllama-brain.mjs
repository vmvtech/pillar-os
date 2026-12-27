#!/usr/bin/env node
import { parseArgs } from "node:util";
import { stageWllamaBrain } from "../src/wllama-stage.mjs";

const { values } = parseArgs({
  options: {
    out: { type: "string" },
    "wllama-dir": { type: "string" },
    "wllama-tarball": { type: "string" },
  },
});

if (!values.out) {
  process.stderr.write("Usage: node scripts/stage-wllama-brain.mjs --out <BROWSER_DIR> [--wllama-dir <DIR> | --wllama-tarball <TGZ>]\n");
  process.exit(2);
}

const res = await stageWllamaBrain({
  targetBrowserDir: values.out,
  wllamaSourceDir: values["wllama-dir"] ?? null,
  wllamaTarball: values["wllama-tarball"] ?? null,
});
process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
