/**
 * wllama-stage.mjs — SHA-256-pinned, zero-`blob:` static worker staging & verification
 * for `@wllama/wllama@4.1.0` (`--with-wasm-brain`, Steps B & C / RedTeam C2 & C4).
 *
 * Keeps the default npm tarball lightweight (~215 KB) by staging the 10.1 MB `wllama.wasm`
 * and its deterministic static same-origin workers (`wllama-main-worker.js`,
 * `wllama-pthread-worker.js`, `wllama-opfs-worker.js`, `index.js`) only when
 * `--with-wasm-brain` is requested, failing closed on 1-bit drift.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VENDOR_MANIFEST_PATH = join(PKG_ROOT, "src", "vendor", "VENDOR-SHA256SUMS.json");

function sha256HexBytes(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function extractDoubleQuotedConst(jsText, varName) {
  const prefix = `var ${varName} = "`;
  const start = jsText.indexOf(prefix);
  if (start === -1) throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Missing ${varName}`);
  const end = jsText.indexOf('";\n', start);
  if (end === -1) throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Unterminated ${varName}`);
  return JSON.parse(jsText.slice(start + `var ${varName} = `.length, end + 1));
}

function decodeNoSubstitutionTemplateBody(raw, varName) {
  const normalized = raw.replace(/\r\n?/g, "\n");
  let out = "";
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === "$" && normalized[i + 1] === "{") {
      throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Unexpected template interpolation in ${varName}`);
    }
    if (ch !== "\\") {
      out += ch;
      i += 1;
      continue;
    }
    if (i + 1 >= normalized.length) {
      throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Trailing backslash in ${varName}`);
    }
    const esc = normalized[i + 1];
    switch (esc) {
      case "\\":
      case "`":
      case "$":
      case "'":
      case '"':
      case "/":
        out += esc;
        i += 2;
        break;
      case "n":
        out += "\n";
        i += 2;
        break;
      case "r":
        out += "\r";
        i += 2;
        break;
      case "t":
        out += "\t";
        i += 2;
        break;
      case "b":
        out += "\b";
        i += 2;
        break;
      case "f":
        out += "\f";
        i += 2;
        break;
      case "v":
        out += "\v";
        i += 2;
        break;
      case "\n":
        // Line continuation: backslash + LF produces empty string per ECMA-262 TV rules
        i += 2;
        break;
      case "0":
        if (/[0-9]/.test(normalized[i + 2] ?? "")) {
          throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Octal escape forbidden in template ${varName}`);
        }
        out += "\0";
        i += 2;
        break;
      case "x": {
        const hex2 = normalized.slice(i + 2, i + 4);
        if (!/^[0-9a-fA-F]{2}$/.test(hex2)) {
          throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Invalid \\x escape in ${varName}`);
        }
        out += String.fromCharCode(parseInt(hex2, 16));
        i += 4;
        break;
      }
      case "u": {
        if (normalized[i + 2] === "{") {
          const closeBrace = normalized.indexOf("}", i + 3);
          const hexCode = closeBrace === -1 ? "" : normalized.slice(i + 3, closeBrace);
          if (!/^[0-9a-fA-F]{1,6}$/.test(hexCode)) {
            throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Invalid \\u{...} escape in ${varName}`);
          }
          out += String.fromCodePoint(parseInt(hexCode, 16));
          i = closeBrace + 1;
        } else {
          const hex4 = normalized.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex4)) {
            throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Invalid \\uHHHH escape in ${varName}`);
          }
          out += String.fromCharCode(parseInt(hex4, 16));
          i += 6;
        }
        break;
      }
      default:
        if (/[1-9]/.test(esc)) {
          throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Octal/decimal escape forbidden in template ${varName}`);
        }
        out += esc;
        i += 2;
        break;
    }
  }
  return out;
}

function extractTemplateConst(jsText, varName) {
  const prefix = `var ${varName} = \``;
  const start = jsText.indexOf(prefix);
  if (start === -1) throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Missing ${varName}`);
  let i = start + prefix.length;
  while (i < jsText.length) {
    if (jsText[i] === "\\") {
      i += 2;
      continue;
    }
    if (jsText[i] === "`" && jsText.slice(i, i + 3) === "`;\n") {
      return decodeNoSubstitutionTemplateBody(jsText.slice(start + prefix.length, i), varName);
    }
    i += 1;
  }
  throw new Error(`WLLAMA_PATCH_PARSE_ERROR: Unterminated ${varName}`);
}

export function loadWllamaVendorSpec() {
  const raw = JSON.parse(readFileSync(VENDOR_MANIFEST_PATH, "utf8"));
  if (!raw.optionalStagedWllama) {
    throw new Error("WLLAMA_VENDOR_SPEC_MISSING: optionalStagedWllama missing in VENDOR-SHA256SUMS.json");
  }
  return raw.optionalStagedWllama;
}

export async function buildDeterministicZeroBlobWllama({ indexJsBytes, wasmBytes, checkUpstreamPins = true }) {
  const spec = checkUpstreamPins ? loadWllamaVendorSpec() : null;
  const actualIndexSha = sha256HexBytes(indexJsBytes);
  const actualWasmSha = sha256HexBytes(wasmBytes);
  if (spec) {
    if (actualIndexSha !== spec.upstreamFiles["esm/index.js"]) {
      throw new Error(
        `WLLAMA_UPSTREAM_HASH_MISMATCH: esm/index.js sha256=${actualIndexSha} expected=${spec.upstreamFiles["esm/index.js"]}`,
      );
    }
    if (actualWasmSha !== spec.upstreamFiles["esm/wasm/wllama.wasm"]) {
      throw new Error(
        `WLLAMA_UPSTREAM_HASH_MISMATCH: esm/wasm/wllama.wasm sha256=${actualWasmSha} expected=${spec.upstreamFiles["esm/wasm/wllama.wasm"]}`,
      );
    }
  }

  const indexText = indexJsBytes.toString("utf8");
  const llamaWorkerCode = extractDoubleQuotedConst(indexText, "LLAMA_CPP_WORKER_CODE");
  const opfsWorkerCode = extractDoubleQuotedConst(indexText, "OPFS_UTILS_WORKER_CODE");
  const rpcWorkerCode = extractDoubleQuotedConst(indexText, "RPC_TRANSPORT_WORKER_CODE");
  const webgpuPatchCode = extractTemplateConst(indexText, "WEBGPU_POLL_PATCH_CODE");
  const jspiStub = extractTemplateConst(indexText, "JSPI_STUB");

  const compiled = await WebAssembly.compile(wasmBytes);
  const customSections = WebAssembly.Module.customSections(compiled, "wllama_js");
  if (!customSections.length) {
    throw new Error("WLLAMA_WASM_JS_SECTION_MISSING: wllama_js custom section missing in wllama.wasm");
  }
  const embeddedModuleCode = new TextDecoder("utf-8").decode(customSections[0]);
  const fullModuleCode = jspiStub + embeddedModuleCode;
  const mainModuleCode = fullModuleCode.replace("var Module", "var ___Module");

  const mainWorkerJs = [
    "// Deterministic zero-blob static main worker for @wllama/wllama@4.1.0",
    "let RUN_OPTIONS = { pathConfig: {}, nbThread: 1, compat: {} };",
    webgpuPatchCode,
    `function wModuleInit() { ${mainModuleCode}; return Module; }`,
    rpcWorkerCode,
    llamaWorkerCode,
    `const __pillarOrigOnMessage = self.onmessage;
self.onmessage = async (e) => {
  if (e && e.data && e.data.verb === "__pillar.bootstrap") {
    RUN_OPTIONS = e.data.runOptions;
    if (e.data.noWebGPU) {
      try {
        Object.defineProperty(WorkerNavigator.prototype, "gpu", {
          get: () => ({ requestAdapter: async () => null }),
        });
      } catch {}
    }
    return;
  }
  return __pillarOrigOnMessage(e);
};
`,
  ].join(";\n\n");

  const pthreadWorkerJs = [
    "// Deterministic zero-blob static pthread worker for @wllama/wllama@4.1.0",
    `if (typeof self !== "undefined" && self.location && new URL(self.location.href).searchParams.get("nowebgpu") === "1") {
  try {
    Object.defineProperty(WorkerNavigator.prototype, "gpu", {
      get: () => ({ requestAdapter: async () => null }),
    });
  } catch {}
}`,
    rpcWorkerCode,
    fullModuleCode,
  ].join(";\n");

  const opfsWorkerJs = `// Deterministic zero-blob static OPFS worker for @wllama/wllama@4.1.0\n${opfsWorkerCode}\n`;

  const oldCreateWorker = `var createWorker = (workerCode) => {
  const workerURL = URL.createObjectURL(
    isString(workerCode) ? new Blob([workerCode], { type: "text/javascript" }) : workerCode
  );
  return new Worker(workerURL, { type: "module" });
};`;
  const newCreateWorker = `var createWorker = () => {
  throw new Error("WLLAMA_BLOB_WORKER_DISABLED: Pillar-OS enforces static same-origin workers (worker-src 'self')");
};`;

  const oldOpenWritable = `    const worker = createWorker(OPFS_UTILS_WORKER_CODE);`;
  const newOpenWritable = `    const worker = new Worker(new URL("./wllama-opfs-worker.js", import.meta.url), { type: "module" });`;

  const oldModuleInitBlock = `      const completeCode = [
        \`const RUN_OPTIONS = \${JSON.stringify(runOptions)};\`,
        WEBGPU_POLL_PATCH_CODE,
        \`function wModuleInit() { \${mainModuleCode}; return Module; }\`,
        RPC_TRANSPORT_WORKER_CODE,
        LLAMA_CPP_WORKER_CODE
      ].join(";\\n\\n");
      this.worker = createWorker(completeCode);
      this.worker.onmessage = this.onRecvMsg.bind(this);
      this.worker.onerror = (event) => {
        const message = typeof event.message === "string" && event.message ? event.message : "Wllama worker failed";
        this.abort(message, "");
        this.logger.error(event);
      };
      const res = yield this.pushTask({
        verb: "module.init",
        args: [
          // pthread workers also need the rpc transport
          new Blob([RPC_TRANSPORT_WORKER_CODE, ";\\n", moduleCode], {
            type: "text/javascript"
          }),
          this.useAsyncFile,
          wasmModule,
          rpc
        ],
        callbackId: this.taskId++
      });`;

  const newModuleInitBlock = `      this.worker = new Worker(new URL("./wllama-main-worker.js", import.meta.url), { type: "module" });
      this.worker.onmessage = this.onRecvMsg.bind(this);
      this.worker.onerror = (event) => {
        const message = typeof event.message === "string" && event.message ? event.message : "Wllama worker failed";
        this.abort(message, "");
        this.logger.error(event);
      };
      this.worker.postMessage({
        verb: "__pillar.bootstrap",
        runOptions,
        noWebGPU: Boolean(this.resources.noWebGPU)
      });
      const pthreadUrl = new URL(
        this.resources.noWebGPU ? "./wllama-pthread-worker.js?nowebgpu=1" : "./wllama-pthread-worker.js",
        import.meta.url
      ).href;
      const res = yield this.pushTask({
        verb: "module.init",
        args: [
          pthreadUrl,
          this.useAsyncFile,
          wasmModule,
          rpc
        ],
        callbackId: this.taskId++
      });`;

  for (const [label, needle] of [
    ["createWorker", oldCreateWorker],
    ["openWritable", oldOpenWritable],
    ["moduleInit", oldModuleInitBlock],
  ]) {
    if (!indexText.includes(needle)) {
      throw new Error(`WLLAMA_PATCH_TARGET_MISMATCH: Could not locate exact ${label} block in esm/index.js`);
    }
  }

  const patchedIndexJs = indexText
    .replace(oldCreateWorker, newCreateWorker)
    .replace(oldOpenWritable, newOpenWritable)
    .replace(oldModuleInitBlock, newModuleInitBlock);

  const files = {
    "index.js": Buffer.from(patchedIndexJs, "utf8"),
    "wllama.wasm": Buffer.from(wasmBytes),
    "wllama-main-worker.js": Buffer.from(mainWorkerJs, "utf8"),
    "wllama-pthread-worker.js": Buffer.from(pthreadWorkerJs, "utf8"),
    "wllama-opfs-worker.js": Buffer.from(opfsWorkerJs, "utf8"),
  };

  for (const [name, buf] of Object.entries(files)) {
    if (!name.endsWith(".js")) continue;
    const check = spawnSync(process.execPath, ["--input-type=module", "--check"], {
      input: buf,
      encoding: "utf8",
    });
    if (check.status !== 0) {
      throw new Error(
        `WLLAMA_STAGED_JS_SYNTAX_ERROR: ${name} failed ES module syntax check:\n${check.stderr || check.stdout}`,
      );
    }
  }

  const digests = Object.fromEntries(Object.entries(files).map(([k, buf]) => [k, sha256HexBytes(buf)]));
  return { files, digests, upstreamDigests: { "esm/index.js": actualIndexSha, "esm/wasm/wllama.wasm": actualWasmSha } };
}

export function verifyStagedWllamaDirectory(vendorWllamaDir) {
  const spec = loadWllamaVendorSpec();
  if (spec.patchModule && spec.patchModuleSha256) {
    const patchModulePath = join(PKG_ROOT, spec.patchModule);
    const actualPatchSha = sha256HexBytes(readFileSync(patchModulePath));
    if (actualPatchSha !== spec.patchModuleSha256) {
      throw new Error(
        `WLLAMA_PATCH_MODULE_HASH_MISMATCH: ${spec.patchModule} sha256=${actualPatchSha} expected=${spec.patchModuleSha256}`,
      );
    }
  }
  for (const [fileName, expectedSha] of Object.entries(spec.stagedFiles)) {
    const filePath = join(vendorWllamaDir, fileName);
    if (!existsSync(filePath)) {
      throw new Error(`WLLAMA_VENDOR_FILE_MISSING: Missing staged file ${filePath}`);
    }
    const actualSha = sha256HexBytes(readFileSync(filePath));
    if (actualSha !== expectedSha) {
      throw new Error(
        `WLLAMA_VENDOR_HASH_MISMATCH: ${fileName} sha256=${actualSha} expected=${expectedSha}`,
      );
    }
  }
  return { ok: true, vendorWllamaDir, filesVerified: Object.keys(spec.stagedFiles).length };
}

export async function stageWllamaBrain({
  targetBrowserDir,
  wllamaSourceDir = null,
  wllamaTarball = null,
}) {
  let tmpExtractDir = null;
  try {
    let srcRoot = wllamaSourceDir ? resolve(wllamaSourceDir) : null;
    if (!srcRoot && wllamaTarball) {
      tmpExtractDir = mkdtempSync(join(tmpdir(), "pillar-wllama-stage-"));
      execFileSync("tar", ["-xzf", resolve(wllamaTarball), "-C", tmpExtractDir]);
      srcRoot = existsSync(join(tmpExtractDir, "package", "esm", "index.js"))
        ? join(tmpExtractDir, "package")
        : tmpExtractDir;
    }
    if (!srcRoot) {
      const localCandidate = join(PKG_ROOT, "node_modules", "@wllama", "wllama");
      if (existsSync(join(localCandidate, "esm", "index.js"))) {
        srcRoot = localCandidate;
      }
    }
    if (!srcRoot || !existsSync(join(srcRoot, "esm", "index.js"))) {
      throw new Error(
        "WLLAMA_SOURCE_REQUIRED: Pass --wllama-dir <DIR> or --wllama-tarball <TGZ> containing @wllama/wllama@4.1.0",
      );
    }

    const indexJsBytes = readFileSync(join(srcRoot, "esm", "index.js"));
    const wasmBytes = readFileSync(join(srcRoot, "esm", "wasm", "wllama.wasm"));
    const built = await buildDeterministicZeroBlobWllama({
      indexJsBytes,
      wasmBytes,
      checkUpstreamPins: true,
    });

    const outVendorDir = join(resolve(targetBrowserDir), "vendor", "wllama");
    mkdirSync(outVendorDir, { recursive: true });
    for (const [name, buf] of Object.entries(built.files)) {
      writeFileSync(join(outVendorDir, name), buf);
    }
    const verified = verifyStagedWllamaDirectory(outVendorDir);
    return {
      ok: true,
      outVendorDir,
      filesVerified: verified.filesVerified,
      digests: built.digests,
    };
  } finally {
    if (tmpExtractDir) {
      rmSync(tmpExtractDir, { recursive: true, force: true });
    }
  }
}
