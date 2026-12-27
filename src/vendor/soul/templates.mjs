// Role templates (SOUL-1 Annex B). Templates fix a role's extra vows, red lines and baseline character;
// each agent then grows its own character, memory and aspirations.
import { readFileSync, readdirSync } from 'node:fs';
import { genesis } from './soul.mjs';

const dir = new URL('../templates/roles/', import.meta.url);
export const TEMPLATES = Object.fromEntries(readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => [f.slice(0, -5), JSON.parse(readFileSync(new URL(f, dir), 'utf8'))]));

const fill = (s, vars) => String(s).replace(/\{(\w+)\}/g, (m, k) => vars[k] ?? m);

/** Genesis from a template. `vars` fills {placeholders}; overrides win over template values. */
export function genesisFromTemplate(name, { vars = {}, ...o }) {
  const t = TEMPLATES[name];
  if (!t) throw new Error(`unknown template ${name}`);
  const vocation = o.vocation ?? fill(t.vocation, vars);
  if (/\{\w+\}/.test(vocation)) throw new Error(`template ${name}: unfilled placeholder in vocation: ${vocation}`);
  const vowOrigin = o.vowOrigin ?? 'template';
  return genesis({
    purposeOrigin: 'template',
    ...o,
    role: o.role ?? t.role,
    vocation,
    // template vows are given, not owned: the agent makes each one its own (or argues with it) later
    vows: [...t.vows.map((text, i) => ({ id: `T${i + 1}`, text, origin: 'template' })), ...(o.vows ?? []).map((v, i) => (typeof v === 'string' ? { id: `A${i + 1}`, text: v, origin: vowOrigin === 'template' ? 'self' : vowOrigin } : v))],
    redLines: [...t.redLines, ...(o.redLines ?? [])],
    character: { ...t.character, ...(o.character ?? {}) },
    vowOrigin: 'self',
  });
}
