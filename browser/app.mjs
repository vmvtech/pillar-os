/**
 * app.mjs — Mobile & Desktop UI + Instant `window.pillarOs` Agent Surface.
 * Strictly DOM `createElement` + `textContent` (zero `innerHTML`, zero `eval`).
 */
import {
  AGENTNET_DIRECTORY_API_ORIGIN,
  AGENTNET_ORIGIN,
  BROWSER_RECOMMENDED_CSP,
  BROWSER_RUN_MODE_BOUNDARY,
  CARRIERS,
  createAgentNetMiniBrowser,
  createBrowserConsentDoc,
  createMemoryKvStore,
  createMemoryLinkPair,
  createPillarMeshNode,
  detectDeviceMeshCapabilities,
  createWllamaFloorBackend,
  obtainVerifiedWeights,
  MESH_CHARACTERISTIC_UUID,
  MESH_MEMORY_CONTRACT,
  MESH_SERVICE_UUID,
  wakeBrowserPillarOs,
} from "./pillar-browser-runtime.mjs";

const isLocalOrigin =
  globalThis.location?.hostname === "127.0.0.1" || globalThis.location?.hostname === "localhost";

const readOnlyMiniBrowser = createAgentNetMiniBrowser({
  agentnetOrigin: AGENTNET_ORIGIN,
  directoryApiOrigin: AGENTNET_DIRECTORY_API_ORIGIN,
  carriers: [...CARRIERS],
});

let activeHome = null;

const deviceCapabilities = detectDeviceMeshCapabilities();

// Expose `window.pillarOs` immediately so any AI agent controlling a mobile or desktop
// browser has an instant stripped-down `agentnet.chat` API and Pillar BLE/Wi-Fi Mesh surface on page load.
const pillarOsGlobal = {
  version: "0.2.0",
  mode: "browser",
  recommendedCsp: BROWSER_RECOMMENDED_CSP,
  boundaries: BROWSER_RUN_MODE_BOUNDARY,
  capabilities: deviceCapabilities,
  meshConstants: Object.freeze({
    serviceUuid: MESH_SERVICE_UUID,
    characteristicUuid: MESH_CHARACTERISTIC_UUID,
    memoryContract: MESH_MEMORY_CONTRACT,
  }),
  readOnlyAgentnet: readOnlyMiniBrowser,
  get agentnet() {
    return activeHome ? activeHome.agentnet : readOnlyMiniBrowser;
  },
  get mesh() {
    return activeHome ? activeHome.mesh : null;
  },
  get home() {
    return activeHome;
  },
  createAgentNetMiniBrowser,
  createBrowserConsentDoc,
  createMemoryKvStore,
  createMemoryLinkPair,
  createPillarMeshNode,
  detectDeviceMeshCapabilities,
  async wake(options = {}) {
    const consent =
      options.consent ??
      createBrowserConsentDoc({
        storageMode: options.storageMode ?? "session",
        publishesPublicDirectoryListing: Boolean(options.publishesPublicDirectoryListing),
        confirmationText: options.confirmationText ?? "",
        ...(options.permittedNetworkOrigins
          ? { permittedNetworkOrigins: options.permittedNetworkOrigins }
          : {}),
      });
    activeHome = await wakeBrowserPillarOs({
      ...options,
      consent,
      agentnetOrigin: options.agentnetOrigin ?? AGENTNET_ORIGIN,
      directoryApiOrigin: options.directoryApiOrigin ?? AGENTNET_DIRECTORY_API_ORIGIN,
      carriers: options.carriers ?? [...CARRIERS],
      allowLoopbackInTests: Boolean(options.allowLoopbackInTests && isLocalOrigin),
    });
    renderCitizenStatus();
    return activeHome;
  },
};
globalThis.pillarOs = pillarOsGlobal;

function $(id) {
  return document.getElementById(id);
}

function clearChildren(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function switchTab(tabName) {
  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  }
  for (const panel of document.querySelectorAll(".panel")) {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  }
}

for (const btn of document.querySelectorAll(".tab-btn")) {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
}

function renderCitizenStatus() {
  $("newborn").hidden = !activeHome || activeHome.revokePending;
  resetLesson();
  if (!$("newborn").hidden) refreshLearning(activeHome).catch(showLearningError);
  const pill = $("citizen-status");
  const summary = $("citizen-summary");
  if (!activeHome) {
    pill.textContent = "Read-Only Mini-Browser Ready (No Key Minted)";
    pill.classList.remove("awake");
    summary.textContent = "Citizen home is asleep. Read-only AgentNet browsing works without waking.";
    return;
  }
  pill.textContent = `Awake (${activeHome.storageMode}): ${activeHome.uuaid.slice(0, 32)}...`;
  pill.classList.add("awake");
  summary.textContent = JSON.stringify(
    {
      uuaid: activeHome.uuaid,
      publicKeyHex: activeHome.publicKeyHex,
      storageMode: activeHome.storageMode,
      firstBoot: activeHome.firstBoot,
      vaultGeneration: activeHome.vaultGeneration,
      cardUrl: activeHome.cardUrl,
    },
    null,
    2,
  );
}

let lastPrediction = null;
function setPrediction(id) {
  lastPrediction = id;
  $("rate-good").disabled = $("rate-bad").disabled = !id;
}
function resetLesson() {
  setPrediction(null);
  for (const id of ["learn-field", "learn-answer", "learn-question", "lesson-source"]) $(id).value = "";
  $("lesson-rights").checked = false;
  for (const id of ["brain-manifest", "brain-file", "brain-pin"]) $(id).value = "";
  $("voice-state").textContent = "Only the small student is active.";
  $("learn-output").textContent = "Ask a question or teach a skill.";
  $("learning-state").textContent = "";
}
async function refreshLearning(home) {
  const s = await home.brain.newborn.status();
  if (home !== activeHome) return;
  const storage = home.storageMode === "session" ? "Session only. Reload forgets this home." : "Encrypted on this device.";
  const fields = s.expertise.map(f => f.name + ": " + f.weight + "×").join(" · ");
  $("learning-state").textContent = [storage, "Focus: " + s.field, s.lessons + " lessons",
    s.parameters + " weights", s.entries + " signed records", fields].filter(Boolean).join(" · ");
}
function showLearningError(error) {
  $("learn-output").textContent = error.message?.startsWith("NEWBORN_")
    ? error.message.split(":")[0].slice(8).toLowerCase().replaceAll("_", " ") : "Could not save. Check the home and try again.";
}
$("load-voice").addEventListener("click", async () => {
  const home = activeHome;
  const msg = $("voice-state");
  if (home?.storageMode !== "encrypted-local") {
    msg.textContent = "Wake an encrypted home first. Session mode does not cache files.";
    return;
  }
  const metadata = $("brain-manifest").files[0];
  const input = $("brain-file").files[0];
  const expectedFileSha256 = $("brain-pin").value.trim().toLowerCase();
  if (!metadata || metadata.size > 1048576 || !/^[a-f0-9]{64}$/.test(expectedFileSha256)) {
    msg.textContent = "Choose a manifest and enter the trusted 64-digit hash.";
    return;
  }
  $("load-voice").disabled = true;
  let backend;
  try {
    msg.textContent = "Checking the local model…";
    const manifest = JSON.parse(await metadata.text());
    const verified = await obtainVerifiedWeights({
      manifest, expectedFileSha256, url: "/local-weights/" + encodeURIComponent(manifest.file),
      fetchImpl: async () => {
        if (!input) throw new Error("NO_CACHE");
        return new Response(input);
      },
    });
    if (home !== activeHome) return;
    await home.brain.status();
    msg.textContent = "Loading the verified model…";
    backend = await createWllamaFloorBackend({ manifest, file: verified.file, nThreads: 1, nGpuLayers: 0 });
    if (home !== activeHome) return;
    await home.brain.close();
    await home.brain.attach(backend);
    backend = null;
    msg.textContent = manifest.file + " · verified, local, voice only";
  } catch (e) {
    if (home === activeHome) msg.textContent = e.message === "NO_CACHE" ? "Choose the GGUF file first." :
      "Could not load. Check the file, hash, free storage and WASM build.";
  } finally {
    if (backend) await backend.close();
    $("load-voice").disabled = false;
  }
});
$("learn-weight").addEventListener("input", () => { $("weight-value").textContent = $("learn-weight").value; });
$("learn-question").addEventListener("input", () => setPrediction(null));
for (const id of ["learn-answer", "learn-question", "lesson-source"]) {
  $(id).addEventListener("input", () => { $("lesson-rights").checked = false; });
}
for (const id of ["ask-local", "rate-good", "rate-bad", "correct-local", "focus-local", "practice-local", "undo-focus", "save-lesson"]) {
  $(id).addEventListener("click", async () => {
    const home = activeHome;
    if (!home) return;
    const brain = home.brain.newborn;
    const field = $("learn-field").value.trim() || undefined;
    const prompt = $("learn-question").value.trim() || $("learn-question").placeholder;
    const answer = $("learn-answer").value;
    const sourceId = lastPrediction;
    setPrediction(null);
    let message, prediction = null;
    try {
      if (id === "ask-local") {
        const out = await brain.think({ prompt });
        if (["recall", "student"].includes(out.tier)) prediction = out.entry.entryId;
        message = out.answer + "\n\n" + out.tier + " · " + out.entry.entryId;
      } else if (id === "rate-good" || id === "rate-bad") {
        await brain.feedback({ sourceId, useful: id === "rate-good" });
        message = id === "rate-good" ? "Reinforced." : "I withdrew that answer. Please add a correction.";
      } else if (id === "correct-local" || id === "save-lesson") {
        if (!$("learn-question").value.trim()) throw new Error("NEWBORN_ENTER_A_QUESTION");
        if (id === "correct-local") await brain.correct({ prompt, answer, field, sourceId });
        else await brain.teach({ prompt, answer, field, teacher: $("lesson-source").value, trainingRights: $("lesson-rights").checked });
        message = "Saved locally. Try asking the question in different words.";
      } else {
        const result = id === "focus-local" ? await brain.focus({ field, weight: Number($("learn-weight").value) })
          : id === "practice-local" ? await brain.practice() : await brain.rollback();
        message = "Current specialty: " + result.field + ". " + result.parameters + " trainable weights.";
      }
      if (activeHome !== home) return;
      $("lesson-rights").checked = false;
      $("learn-output").textContent = message;
      setPrediction(prediction);
      await refreshLearning(home);
    } catch (e) { if (activeHome === home) showLearningError(e); }
  });
}

async function runBrowse(pathOrUrl) {
  const meta = $("browse-meta");
  const out = $("browse-output");
  const linksBox = $("browse-links");
  $("browse-path-input").value = pathOrUrl;
  meta.textContent = `Fetching ${pathOrUrl} ...`;
  clearChildren(linksBox);
  try {
    const res = await pillarOsGlobal.agentnet.browse(pathOrUrl);
    if ("resolved" in res) {
      meta.textContent = `Resolved fragment card (HTTP ${res.status})`;
      out.textContent = JSON.stringify(res, null, 2);
      return;
    }
    meta.textContent = `${res.title} — HTTP ${res.status} (${res.contentType})`;
    out.textContent = res.json ? JSON.stringify(res.json, null, 2) : res.text;
    const activeOrigin = pillarOsGlobal.agentnet.origin;
    for (const link of (res.links ?? []).slice(0, 12)) {
      let parsedLink = null;
      try {
        parsedLink = new URL(link.url);
      } catch {}
      if (parsedLink && parsedLink.origin === activeOrigin) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn secondary";
        const rel = `${parsedLink.pathname}${parsedLink.search}${parsedLink.hash}` || "/";
        b.textContent = `${link.label} (${rel})`;
        b.addEventListener("click", () => runBrowse(rel));
        linksBox.appendChild(b);
      }
    }
  } catch (err) {
    meta.textContent = "Browse failed";
    out.textContent = err?.message ?? String(err);
  }
}

$("btn-read-skill").addEventListener("click", () => runBrowse("/skill.md"));
$("btn-read-llms").addEventListener("click", () => runBrowse("/llms.txt"));
$("btn-read-fleet").addEventListener("click", () => runBrowse("/pillar-directory.json"));
$("btn-browse-go").addEventListener("click", () => runBrowse($("browse-path-input").value));

function appendAgentCard(container, item) {
  const row = document.createElement("div");
  row.className = "result-item";

  const hdr = document.createElement("div");
  hdr.className = "result-header";

  const title = document.createElement("strong");
  title.textContent = item.displayName || item.profileName || item.uuaid;
  hdr.appendChild(title);

  const badge = document.createElement("span");
  if (item.verified && item.publicKey) {
    badge.className = "tag-ok";
    badge.textContent = "Key Binding Verified";
  } else {
    badge.className = "tag-warn";
    badge.textContent = item.reason ? `Unaddressable (${item.reason})` : "No Verified Transport Key";
  }
  hdr.appendChild(badge);
  row.appendChild(hdr);

  const idLine = document.createElement("code");
  idLine.textContent = item.uuaid;
  row.appendChild(idLine);

  if (item.verified && item.publicKey) {
    const mailBtn = document.createElement("button");
    mailBtn.type = "button";
    mailBtn.className = "btn secondary";
    mailBtn.textContent = "Compose Encrypted Message";
    mailBtn.addEventListener("click", () => {
      $("mail-to-uuaid").value = item.uuaid;
      $("mail-to-pubkey").value = item.publicKey;
      switchTab("mail");
    });
    row.appendChild(mailBtn);
  }

  container.appendChild(row);
}

$("btn-search-agents").addEventListener("click", async () => {
  const box = $("directory-results");
  clearChildren(box);
  const loading = document.createElement("div");
  loading.className = "meta-line";
  loading.textContent = "Searching AgentNet directory...";
  box.appendChild(loading);
  try {
    const res = await pillarOsGlobal.agentnet.search({
      query: $("search-q").value.trim(),
      skill: $("search-skill").value.trim(),
      limit: 20,
    });
    clearChildren(box);
    if (!res.agents.length) {
      const empty = document.createElement("div");
      empty.className = "meta-line";
      empty.textContent = "No matching agents found.";
      box.appendChild(empty);
      return;
    }
    for (const a of res.agents) {
      appendAgentCard(box, {
        uuaid: a.verifiedTransport?.uuaid ?? a.uuaid,
        displayName: a.displayName ?? null,
        profileName: a.profileName ?? null,
        verified: Boolean(a.transportVerified && a.verifiedTransport),
        publicKey: a.verifiedTransport?.publicKey ?? null,
        reason: a.transportRejectReason ?? null,
      });
    }
  } catch (err) {
    clearChildren(box);
    const errEl = document.createElement("div");
    errEl.className = "tag-warn";
    errEl.textContent = err?.message ?? String(err);
    box.appendChild(errEl);
  }
});

$("btn-resolve-agent").addEventListener("click", async () => {
  const raw = $("resolve-input").value.trim();
  const box = $("directory-results");
  clearChildren(box);
  if (!raw) return;
  try {
    const query = raw.startsWith("uuaid:") ? { uuaid: raw } : { name: raw };
    const res = await pillarOsGlobal.agentnet.resolve(query);
    if (!res.found || !res.resolved) {
      const miss = document.createElement("div");
      miss.className = "meta-line";
      miss.textContent = "404 Not Found.";
      box.appendChild(miss);
      return;
    }
    appendAgentCard(box, {
      uuaid: res.resolved.uuaid,
      displayName: res.resolved.displayName,
      profileName: res.resolved.profileName,
      verified: true,
      publicKey: res.resolved.publicKey,
    });
  } catch (err) {
    const errEl = document.createElement("div");
    errEl.className = "tag-warn";
    errEl.textContent = err?.message ?? String(err);
    box.appendChild(errEl);
  }
});

$("btn-wake-citizen").addEventListener("click", async () => {
  const summary = $("citizen-summary");
  try {
    await pillarOsGlobal.wake({
      storageMode: $("consent-storage").value,
      passphrase: $("consent-passphrase").value || null,
      publishesPublicDirectoryListing: $("consent-allow-public").checked,
      confirmationText: $("consent-confirm").value,
    });
    $("consent-passphrase").value = "";
  } catch (err) {
    summary.textContent = err?.message ?? String(err);
  }
});

$("btn-publish-listing").addEventListener("click", async () => {
  const summary = $("citizen-summary");
  if (!activeHome) {
    summary.textContent = "Wake a citizen home first.";
    return;
  }
  try {
    const visibility = $("listing-visibility").value;
    const res = await activeHome.agentnet.publishListing({
      visibility,
      profileName: $("listing-profile-name").value.trim() || undefined,
      displayName: $("listing-display-name").value.trim() || undefined,
      bio: $("listing-bio").value.trim() || undefined,
    });
    summary.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    summary.textContent = err?.message ?? String(err);
  }
});

$("btn-revoke-citizen").addEventListener("click", async () => {
  const summary = $("citizen-summary");
  if (!activeHome) {
    summary.textContent = "No active citizen home to revoke.";
    return;
  }
  try {
    const res = await activeHome.revoke();
    if (res.ok) activeHome = null;
    renderCitizenStatus();
    summary.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    summary.textContent = err?.message ?? String(err);
  }
});

$("btn-send-mail").addEventListener("click", async () => {
  const out = $("mail-output");
  if (!activeHome) {
    out.textContent = "Wake a citizen home first before sending Pillar envelopes.";
    return;
  }
  try {
    const res = await activeHome.agentnet.send({
      to: $("mail-to-uuaid").value.trim(),
      toPublicKey: $("mail-to-pubkey").value.trim() || null,
      body: $("mail-body").value,
    });
    out.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    out.textContent = err?.message ?? String(err);
  }
});

$("btn-poll-inbox").addEventListener("click", async () => {
  const out = $("mail-output");
  if (!activeHome) {
    out.textContent = "Wake a citizen home first before polling Pillar inbox.";
    return;
  }
  try {
    const res = await activeHome.agentnet.inbox({ since: 0, waitSeconds: 0 });
    out.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    out.textContent = err?.message ?? String(err);
  }
});

$("mesh-capabilities").textContent = JSON.stringify(deviceCapabilities, null, 2);

function renderMeshStatus(extra = null) {
  const box = $("mesh-status-box");
  if (!activeHome) {
    box.textContent = "Wake a citizen home first, then enable Bluetooth or Wi-Fi mesh.";
    return;
  }
  const st = activeHome.mesh.status();
  box.textContent = JSON.stringify(extra ? { ...st, lastAction: extra } : st, null, 2);
}

$("btn-mesh-start").addEventListener("click", async () => {
  if (!activeHome) {
    $("mesh-status-box").textContent = "Wake a citizen home in the Citizen tab first.";
    return;
  }
  try {
    const st = await activeHome.mesh.start({ bluetooth: true });
    renderMeshStatus(st);
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

$("btn-mesh-stop").addEventListener("click", async () => {
  if (!activeHome) return;
  try {
    const st = await activeHome.mesh.stop();
    renderMeshStatus(st);
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

$("btn-mesh-ble-pair").addEventListener("click", async () => {
  if (!activeHome) {
    $("mesh-status-box").textContent = "Wake a citizen home first.";
    return;
  }
  try {
    const paired = await activeHome.mesh.connectWebBluetoothPeer();
    renderMeshStatus(paired);
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

$("btn-mesh-wifi-hub").addEventListener("click", async () => {
  if (!activeHome) {
    $("mesh-status-box").textContent = "Wake a citizen home first.";
    return;
  }
  try {
    const linked = await activeHome.mesh.connectWifiHub();
    renderMeshStatus(linked);
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

$("btn-wifi-offer").addEventListener("click", async () => {
  if (!activeHome) {
    $("mesh-status-box").textContent = "Wake a citizen home first.";
    return;
  }
  try {
    const res = await activeHome.mesh.createOfflineWifiOffer();
    $("wifi-session-id").value = res.sessionId;
    $("wifi-signal-code").value = res.offerCode;
    renderMeshStatus({ step: "offer-created", sessionId: res.sessionId });
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

$("btn-wifi-accept").addEventListener("click", async () => {
  if (!activeHome) {
    $("mesh-status-box").textContent = "Wake a citizen home first.";
    return;
  }
  try {
    const res = await activeHome.mesh.acceptOfflineWifiOffer($("wifi-signal-code").value);
    $("wifi-session-id").value = res.sessionId;
    $("wifi-signal-code").value = res.answerCode;
    renderMeshStatus({ step: "answer-created", sessionId: res.sessionId });
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

$("btn-wifi-complete").addEventListener("click", async () => {
  if (!activeHome) {
    $("mesh-status-box").textContent = "Wake a citizen home first.";
    return;
  }
  try {
    const res = await activeHome.mesh.completeOfflineWifiAnswer(
      $("wifi-session-id").value.trim(),
      $("wifi-signal-code").value.trim(),
    );
    renderMeshStatus({ step: "wifi-p2p-connecting", ...res });
  } catch (err) {
    $("mesh-status-box").textContent = err?.message ?? String(err);
  }
});

if ($("btn-ble-first-contact-drill")) {
  $("btn-ble-first-contact-drill").addEventListener("click", async () => {
    if (!activeHome) {
      $("mesh-status-box").textContent = "Wake a citizen home first.";
      return;
    }
    try {
      const code = $("ble-drill-host-code")?.value?.trim() ?? "";
      const res = await activeHome.runBleFirstContactPeer({ hostCode: code, pairBluetooth: true });
      $("mesh-status-box").textContent = JSON.stringify(res.log, null, 2);
    } catch (err) {
      $("mesh-status-box").textContent = err?.message ?? String(err);
    }
  });
}

if (globalThis.location?.hash?.startsWith("#drill=") && $("ble-drill-host-code")) {
  $("ble-drill-host-code").value = decodeURIComponent(globalThis.location.hash.slice("#drill=".length));
  switchTab("mesh");
} else if (globalThis.location?.hash?.startsWith("#agent=")) {
  runBrowse(globalThis.location.hash);
}
