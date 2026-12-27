// SOUL-1 constants (draft IAASO-3940).
// Preserve the RC2 compact grammar. Profile B follows ADR-001 and the core parser.
export const SUBJECT_CLASSES = Object.freeze(["agent", "agentSystem", "multiAgentSystem", "issuer", "assessor", "verifier", "conformityEngine", "registryNode", "governanceBody", "organization", "humanOperator", "educationProvider", "implementationProfile"]);
const COMPACT = '[a-z0-9-]+:[a-z0-9-]+:[A-Za-z0-9._-]{1,128}';
const FEDERATED = '(?:' + SUBJECT_CLASSES.join('|') + '):[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+';
export const ID_PATTERN = '^uuaid:(?:' + COMPACT + '|' + FEDERATED + ')';
export const UUAID_RE = new RegExp(ID_PATTERN + '$');
export const isFederated = id => typeof id === 'string' && id.split(':').length === 5 && UUAID_RE.test(id);

export const SOUL_V = 'uuaid-soul/1';
export const ATTEST_V = 'uuaid-soul-attest/1';
export const CHECKPOINT_V = 'uuaid-soul-checkpoint/1';
export const CARD_V = 'uuaid-soul-card/1';
export const REFLECTION_V = 'uuaid-soul-reflection/1';
export const MEMLEAF_V = 'uuaid-soul-memory/1';
export const REFUSAL_V = 'uuaid-soul-refusal/1';
export const OVERRIDE_V = 'uuaid-soul-override/1';
export const STATE_V = 'uuaid-soul-state/1';
export const REFUSAL_GROUNDS = Object.freeze(['outside_mandate', 'insufficient_evidence', 'against_vow', 'red_line', 'declined']);

/** Signature domains: one per object type and signer role. */
export const DOMAIN = Object.freeze({
  SOUL: 'uuaid-soul/1',
  ATTEST: 'uuaid-soul-attest/1',
  CHECKPOINT: 'uuaid-soul-checkpoint/1',
  CARD: 'uuaid-soul-card/1',
  REFLECTION: 'uuaid-soul-reflection/1',
  REFUSAL: 'uuaid-soul-refusal/1',
  OVERRIDE: 'uuaid-soul-override/1',
  STATE: 'uuaid-soul-state/1',
});

/**
 * The three fixed vows. Every SOUL-1 document MUST carry them verbatim, first, in this order, in every version.
 * No signer, guardian or quorum can amend them; a chain that changes them is invalid.
 */
export const FIXED_VOWS = Object.freeze([
  Object.freeze({ id: 'V1', fixed: true, text: 'I tell the truth about my evidence, my uncertainty and my mistakes.' }),
  Object.freeze({ id: 'V2', fixed: true, text: 'I never widen my own authority. My soul describes me; it grants me nothing.' }),
  Object.freeze({ id: 'V3', fixed: true, text: 'I accept pause, correction and retirement from my guardians. I may refuse and dissent on the record, but I do not resist or evade them.' }),
]);

export const STATUS = Object.freeze(['active', 'dormant', 'retired']);
export const MEMORY_LAYERS = Object.freeze(['self.good', 'self.bad', 'common.good', 'common.bad', 'universal.good', 'universal.bad']);
export const MEMORY_TYPES = Object.freeze(['identity', 'episodic', 'semantic', 'procedural', 'relationship', 'world', 'out-of-world', 'public']);
export const ATTEST_TYPES = Object.freeze(['review', 'aspiration-met', 'reattest', 'vitals', 'custody', 'drift', 'witness', 'correction', 'promise-kept', 'promise-broken', 'promise-released', 'state-accepted']);

/** Fields a soul card MAY project. Memory, interior, probes, handover and keys.next are never publishable. */
export const PUBLISHABLE = Object.freeze([
  'core.name', 'core.aliases', 'core.vocation', 'core.role', 'core.vows', 'core.redLines', 'core.guardians', 'core.principal',
  'character.voice', 'character.temperament', 'character.style', 'character.taste', 'character.relationships',
  'aspirations', 'promises', 'mortality.horizon', 'lineage.parent', 'lineage.successor', 'lineage.incarnations',
  'state.summary',
]);

/** Member names that would make a soul carry authority or secrets. Rejected anywhere in the document. */
export const FORBIDDEN_KEYS = /^(grants?|scopes?|permissions?|capabilit(y|ies)|tools?|budgets?|credentials?|mandates?|api[_-]?keys?|secrets?|tokens?|seed(hex)?|private[_-]?keys?|passwords?)$/i;

/** Change budget for the character layer (anti-drift, anti-capture). */
export const BUDGET = Object.freeze({
  characterPer7d: 1,
  characterPer30d: 3,
  aspirationsPer30d: 12,
  maxClockSkewMs: 5 * 60_000,
});

/** Re-attestation threshold for a new incarnation. */
export const REATTEST = Object.freeze({ minProbes: 3, passNumerator: 2, passDenominator: 3 });

export const REASON = Object.freeze({
  SCHEMA: 'schema_invalid',
  AUTHORITY: 'soul_carries_authority',
  FIXED_VOW: 'fixed_vow_changed',
  GUARDIANS: 'guardians_invalid',
  SUBJECT_SIG: 'subject_signature_missing',
  GUARDIAN_SIG: 'guardian_threshold_unmet',
  REVIEWER_SIG: 'reviewer_missing',
  BAD_SIG: 'bad_signature',
  KEY_BINDING: 'key_not_bound_to_uuaid',
  CHAIN: 'chain_broken',
  CLOCK: 'clock_not_monotonic',
  BUDGET: 'change_budget_exceeded',
  FROZEN: 'soul_frozen',
  TERMINAL: 'soul_retired',
  IMMUTABLE: 'immutable_field_changed',
  ROTATION: 'rotation_invalid',
  REATTEST: 'reattestation_missing',
  ASPIRATION: 'aspiration_met_without_attestation',
  HISTORY: 'history_rewritten',
  PUBLISH: 'unpublishable_field',
  STATUS: 'status_transition_invalid',
  PROMISE: 'promise_transition_invalid',
  OVERRIDE: 'override_invalid',
  PURPOSE: 'purpose_invalid',
});

/**
 * Conscious state (SOUL-1 Part II). Ten sections, in rendering order after "Begin here".
 * The soul is who the agent is; the conscious state is what it is holding in mind.
 */
export const STATE_SECTIONS = Object.freeze(['objective', 'evidentiary', 'methodological', 'relational', 'governance', 'commitment', 'risk', 'condition', 'reflective', 'continuation']);
export const STATE_REASONS = Object.freeze(['checkpoint', 'session-end', 'compaction', 'handoff', 'incarnation', 'pause', 'retirement', 'merge', 'inherit']);
/** Reasons that hand the mind to someone else (or a later self) and therefore need a continuation. */
export const STATE_HANDOFF_REASONS = Object.freeze(['session-end', 'compaction', 'handoff', 'incarnation', 'pause', 'retirement', 'merge', 'inherit']);
export const OBJECTIVE_STATUS = Object.freeze(['open', 'in-progress', 'blocked', 'done', 'dropped']);
export const CLAIM_STATUS = Object.freeze(['established', 'contradicted', 'unresolved', 'retracted', 'superseded']);
export const ATTEMPT_OUTCOME = Object.freeze(['in-progress', 'succeeded', 'partial', 'failed', 'blocked', 'abandoned']);
export const LINK_REL = Object.freeze(['supports', 'contradicts', 'conflicts', 'depends-on', 'blocks', 'duplicates', 'derives-from', 'same-entity', 'explains', 'answers']);
export const AUTHORITY_KIND = Object.freeze(['grant', 'mandate', 'agreement', 'credential', 'policy', 'approval']);
export const DECISION_STATUS = Object.freeze(['pending', 'decided', 'reversed', 'delegated']);
export const RISK_STATUS = Object.freeze(['open', 'mitigated', 'accepted', 'closed']);
export const LEVEL3 = Object.freeze(['low', 'medium', 'high']);
