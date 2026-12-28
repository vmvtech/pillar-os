# Newborn Reading & Student Loop (`@uuaid/pillar-os@0.2.3`)

Provider-independent signed `Reading` journal and deterministic local sparse-softmax student for Node, Slim Linux VM, and browser citizen homes.

## Acceptance checks

1. Restart a disposable home. Verify the same identity, signed Reading history and the current correction.
2. Remove every teacher and local language model. Answer a held-out paraphrase locally and abstain on a new topic.
3. Change an entry or remove it from the signed home. Reject the change before inference.
4. Lease a single explicit prompt. Verify both receipts, then disconnect the peer and continue locally.
5. Rebuild the browser bundle. Test encrypted reload, consent revocation and the existing voice-only limits.

## What is running

This candidate extends the released source. It is not a signed release or an update to a live citizen.
The local student needs no teacher, provider key or remote model. It is a narrow answer classifier, not a general language model.

| Component | What the agent owns | What it cannot do |
|---|---|---|
| Reading journal | Signed questions, final answers, corrections, tuning decisions and lease evidence | Treat signatures as proof of truth |
| Student | Sparse softmax coefficients, active lesson set, subject multipliers and checkpoints | Change base GGUF bytes, keys, guardians, vows, consent or tools |
| Voice | A replaceable, verified local model for new questions | Judge permissions or execute its answer |
| Peer | One explicitly disclosed prompt, a verified request and a signed receipt | Read private memory or grant itself standing |

## Try a disposable home

Use Node 24.21 and the lockfile. Start with fresh test state, never the live citizen.
The npm archive and Linux images published as 0.2.2 do not contain this patch.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --test test/newborn*.test.mjs
node --test test/*.test.mjs
```

Use this exercise only after verifying the host-body signer against your independent release pin.
The test suite uses its own temporary homes and synthetic lessons. No teacher account is needed.

```sh
S="$(mktemp -d)"
run() { node bin/pillar-os.mjs brain "$1" --state "$S" "${@:2}"; }
node bin/pillar-os.mjs consent-init --file "$S/consent.json" --trusted-key "$TRUSTED_SIGNER" --no-square
node bin/pillar-os.mjs wake --state "$S" --trusted-key "$TRUSTED_SIGNER" --consent-file "$S/consent.json"
run memory
run teach --field navigation --teacher "Own example" --training-rights \
  --prompt "How do I mark a survey beacon?" --answer "Use a cobalt triangle."
run practice
run think --prompt "Please mark the survey beacon"
run correct --prompt "How do I mark a survey beacon?" --answer "Use two amber circles."
run focus --field navigation --weight 1.75
run think --prompt "Please mark the survey beacon"
run undo
run memory
```

The example uses Bash. For private material, use `--lesson-stdin` with a JSON object instead of command-line text.
Never put credentials in the journal. Pattern matching does not identify every secret.

## Steering her own learning

- `home.brain.newborn.status()` reports her current field, active lessons, learned coefficient count and model fingerprint.
- `practice()` chooses the field with the most weighted active examples. It adds 0.10 to its training multiplier, capped at 2.
- `focus({field:"navigation", weight:1.75})` sets a specialty directly. Weight zero pauses that field without deleting its history.
- `feedback({sourceId: result.entry.entryId, useful:true})` reinforces a supported prediction. A negative result withdraws its lesson and reduces that field's weight.
- `rollback({entryId})` restores the policy before the stated change. Without an ID, it selects the last non-rollback change.
- `correct({prompt, answer, field})` replaces an older label for that normalized question. Earlier evidence stays signed.
- `teach({prompt, answer, teacher, field, trainingRights:true})` records an approved example. Only provide answers you may train on.
- `readings()` returns verified local records. Do not publish or forward them as a group.

The agent can call these operations itself. Model prose and inbound messages cannot invoke them.
Practice selects a focus, not a qualification. The count of lessons does not measure expertise.
Intentionally, no timer or unattended spending process runs. The next brain operation refits after a change.

Training uses the latest 96 distinct active questions. It fits answer labels with 20 passes of sparse softmax updates.
An unknown class, a score margin, lexical overlap and a negation check limit guesses. They do not guarantee correctness.
Signed policy stores integer percentage points. Weights regenerate from signed data, not an opaque imported model.
Exact recall also covers earlier active examples. Rollback restores tuning, not subsequent corrections or the entire journal.

## Browser and mobile

The generated browser bundle is included. Rebuilding it requires esbuild 0.27.7 on PATH.
The bundled student works without WASM. Optional GGUF inference needs a local copy of the pinned wllama 4.1.0 distribution.

```sh
node scripts/build-browser.mjs
node scripts/check-browser-rebuild.mjs
node bin/pillar-os.mjs browser serve --host 127.0.0.1 --port 8788
# For the optional language model, use this instead:
node bin/pillar-os.mjs browser serve --host 127.0.0.1 --port 8788 --with-wasm-brain --wllama-dir "$WLLAMA_DIR"
```

1. Open the Citizen tab. Choose encrypted storage for memory across restarts.
2. Wake the home. Open My local brain.
3. Enter a question and correction. Select Save correction.
4. Select Let her choose or set a specialty and multiplier.
5. Reopen the same home and paraphrase the question.
6. Optionally, choose a local GGUF, its manifest and an independently trusted SHA-256 digest.

The journal is separate from the identity vault. Both use the existing browser encryption routine.
Session mode keeps lessons in memory only. Older stores can implement just `get`, `set`, `delete` and `clear`.
Legacy writers compare the previous sealed record under a Web Lock. Without Web Locks, coordination covers only one JavaScript realm.
Use atomic `putReading(key, previous, next)` for independent writers that cannot share a Web Lock.
The official IndexedDB store checks for revocation and stale writes in the same transaction.
Browser records are signed and chained, but the browser has no full guardian-backed SOUL-1 chain.
A complete rollback of local browser storage cannot be detected without a separate witness.

## Local record and peer boundaries

Node commits a new private Reading and the SOUL-1 memory commitment together in the encrypted home.
New homes bind a signed orientation statement at genesis. It is not evidence of language-model training.
The first learning write imports an earlier local first thought. For old leases, it preserves the file but signs a separate local orientation.
Use `brain remember --thought-file FILE` for other same-identity local thoughts.
After rotation, status keeps the permanent subject in `uuaid`. The current key determines `readingAuthorUuaid`.
The journal checks current and historical signatures against the verified SOUL chain. Public Reading verification remains strict.
The generic consultant and raw Brain Slot remain stateless. Only citizen operations use the private learner.
Each processed thought checks signatures before inference. Corrections, not raw guesses, supply training labels.
The local model may see relevant reviewed examples and one prior observation. Neither the teacher nor a peer receives this context automatically.
Reading storage stops at 8 MiB. Existing incompatible SOUL memory makes writes fail, rather than replacing it.
Existing consent, remote generation checks for listed homes and guardian recovery rules still apply.
The journal is part of the Node home state. Treat authorized guardian recovery as custody of private lessons.

For mesh help, start the normal mesh on both homes. Use identities and public keys verified outside the model.
Replace the example variables with peers who agreed to exchange one segment.

```js
await provider.brain.configureLeaseServer({
  enabled: true, allowLessees: [citizen.uuaid], recordReciprocity: true,
});
const prompt = "Who can help dock my boat?";
const result = await citizen.brain.newborn.think({
  prompt, frontier: true,
  peer: { to: provider.uuaid, toPublicKey: provider.publicKeyHex, sharePrompt: prompt },
});
```

Serving requires an attached voice. A provider signs the issued segment before sending it.
The requester validates the exchange, records a debt and cannot borrow again through this learner until it serves back.
This is a local cooperation rule, not a global payment, delivery guarantee, or immutable market ledger.
The raw legacy lease API is separate. No stranger discovery, spending, public posting or automatic peer promotion is enabled.

## Scope and Boundaries

- **Student only:** The trained sparse-softmax classifier is separate from any GGUF weights and never modifies base model files, keys, guardians, vows, consent, or tools.
- **Strict public `Reading` verification:** Public `verifyReadingEntry` remains strict (`verifyStrictAgentKey`); after permanent-subject `SOUL-1` key rotation, `status()` preserves the permanent `uuaid` while reporting `readingAuthorUuaid` for the active key.
- **Browser storage atomicity:** `createIndexedDbKvStore` uses atomic single-transaction `putReading(key, previous, next)` checking consent revocation and stale heads together; legacy 4-method `kvStore` implementations serialize via Web Locks.
