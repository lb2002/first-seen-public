// The publication gate: which releases go into the public ledger and the network feed (and so are blocked for every
// First Seen installation). One rule, shared by the monitor and every eval, documented in docs/DECISIONS.md:
//
//   a release is published only when a FACT shows the behaviour, a JUDGE calls it malicious, and Claude, when it
//   answers, does not disagree.
//
// Facts (code or registry, not opinions):
//   theft       a static theft / beacon / persistence rule in code that runs on install or import (rule engine);
//               for model repos, the scanner's finding in the file that loads (dangerous pickle import, ...)
//   freshDep    the release adds a dependency that someone else created hours ago (registry history)
// Judges (opinions):
//   judge       the primary model: malicious >= 0.6, or suspicious >= 0.7 with a harm category
//   claude      the second, independent model (Claude via Forge). Its answer can confirm or veto; it never replaces
//               the fact. Replayed on every live flag since 16 Dec (scripts/replay-live.mjs): two models agreeing
//               without a fact published a false positive (cloudex-cli), a fact plus one model never needed it.
// Not facts, in any ecosystem: a dependency nobody can read on the public registry (private, internal, JSR, another
// registry, unpublished), obfuscation, downloading or running other code, the package being new.
// They route a release to the judges and show up as warnings for the user, nothing more.
import { STRONG } from '../triage/content.js';
import { POPULAR } from '../triage/typosquat.js';

// obfuscator_names is deliberately absent: commercial CLIs ship javascript-obfuscator output.
// Every entry must be a STRONG rule (only those reach r.strongRules); a test checks it.
export const THEFT_FACTS = new Set(['py_env_dump', 'secret_send', 'exfil_service', 'hardcoded_channel', 'registry_credentials', 'hook_exfil', 'known_ioc', 'dns_beacon', 'hex_dns_label', 'crypto_miner', 'install_persistence', 'agent_hijack', 'eval_decoded', 'encoded_script', 'invisible_unicode', 'encoded_url', 'channel_autofollow', 'startup_payload', 'analysis_evasion', 'remote_eval', 'build_dep_url', 'remote_command']);
export const SPAM_FACTS = new Set(['proxy_carrier', 'registry_spam', 'redirect_hijack', 'phish_redirect']);
// Model repos: what runs is the file the library loads; Claude reads pickle opcodes poorly (rated real Hub malware 0.2-0.3)
export const MODEL_FACTS = new Set(['pickle_dangerous_import', 'template_agent_exec', 'gguf_embedded_executable']);
// Facts that need no primary-model judge: the code itself states the intent, and the primary model misses it (19 Dec:
// @jetavie404/why judged benign 0.9, supunfernando-vip-baileys no verdict, both OSV malware). Claude must still answer
// and agree (an error or a spent cap holds the flag), so the rule stays "a fact and a judge". 0/1,084 benign hits.
export const SELF_FACTS = new Set(['channel_autofollow']);
const HARM = new Set(['exfiltration', 'credential_theft', 'backdoor', 'remote_payload', 'dep_confusion_probe', 'cryptominer', 'destructive', 'other']);
// r.strongRules is location-aware (runs on install/import, not docs/tests/bundled libraries, not inherited from an old release).
const strongOf = r => r.strongRules ?? (r.staticRules || []).filter(x => STRONG.has(x));
const factLines = r => [...(r.registryFacts || []), ...(r.signals || [])];

/** Popular, or older than 60 days with at least 10 versions, or a scope that publishes in bulk or owns 10+ public packages. */
export function isEstablished(r, { now = new Date(), scopeReleases = 0 } = {}) {
  const eco = r.ecosystem, name = r.name || '';
  const ageDays = r.createdAt ? (now - new Date(r.createdAt)) / 864e5 : 0;
  return !!(POPULAR[eco]?.has(eco === 'pypi' ? name.toLowerCase() : name) || (ageDays > 60 && (r.versionCount ?? 0) >= 10) || scopeReleases > 20 || (r.ownScopePublic ?? 0) >= 10);
}

/** A theft rule in code that runs. On an established package only install-time hits count (big bundles trip rules). */
export function hasTheftFact(r, established = false) {
  if (r.ecosystem === 'huggingface') return strongOf(r).some(x => MODEL_FACTS.has(x));
  const theft = strongOf(r).filter(x => THEFT_FACTS.has(x));
  if (!theft.length) return false;
  if (!established) return true;
  return (r.ruleHits || []).some(h => theft.includes(h.rule) && (r.installFiles || []).includes(h.path) && h.path !== 'package.json');
}
/**
 * A SELF_FACTS rule in code that runs. On an established package: in an install file, or NEW in this release (the
 * previous release had no such rule anywhere, scan.js riskDelta). Auto-follow runs when the user's bot connects, never at
 * install, so established Baileys forks (shamika-wa-baileys 2.0.0, 19 Dec) could otherwise never publish; a fork that
 * always shipped it stays out.
 */
export function hasSelfFact(r, established = false) {
  if (r.ecosystem === 'huggingface') return false;
  const self = strongOf(r).filter(x => SELF_FACTS.has(x));
  if (!self.length) return false;
  if (!established) return true;
  if (self.some(x => (r.newInRelease || []).includes(x))) return true;
  return (r.ruleHits || []).some(h => self.includes(h.rule) && (r.installFiles || []).includes(h.path) && h.path !== 'package.json');
}
/** "update adds X, created Nh ago" by someone who does not maintain this package (fresh-dependency injection). */
export const hasFreshDep = r => factLines(r).some(s => /update adds .*created \d+h ago$/.test(s) && !/by a maintainer of this package/.test(s));
export function judgeSays(v) {
  if (!v) return false;
  if (v.verdict === 'malicious') return (v.confidence ?? 0) >= 0.6 && v.category !== 'protestware';
  return v.verdict === 'suspicious' && (v.confidence ?? 0) >= 0.7 && HARM.has(v.category);
}
/**
 * The 'judge' signal. When a same-model panel ran (scanPackage option `panel`, monitor env LEDGER_PANEL=on), its consensus
 * REPLACES the primary judge, it never adds a second signal. Hugging Face keeps the primary judge (model repos are judged
 * on scanner facts); a panel with no valid vote falls back to the primary judge.
 */
export function judgeSignal(r) {
  if (r.panel && r.ecosystem !== 'huggingface' && (r.panel.of ?? 1) > 0) return r.panel.consensus === 'malicious';
  return judgeSays(r.verdict);
}
/** Claude's answer: r.secondOpinion = { ok, verdict: { verdict, confidence, category } } (monitor/autoreport.mjs). */
export const claudeAgrees = r => r.secondOpinion?.ok === true;
/** A veto needs an actual answer that is not itself a malicious call; an error or a cap is no answer. */
export const claudeVetoes = r => !!r.secondOpinion?.verdict?.verdict && !r.secondOpinion.ok && !judgeSays(r.secondOpinion.verdict);
/** Hugging Face is exempt from the veto (see MODEL_FACTS). */
export const vetoApplies = r => r.ecosystem !== 'huggingface';

/** The evidence a release has, by name (stored with every ledger flag as its basis). */
export function evidence(r, opts = {}) {
  const established = isEstablished(r, opts);
  const out = [];
  if (hasTheftFact(r, established) || hasSelfFact(r, established)) out.push('theft');
  if (hasFreshDep(r)) out.push('freshDep');
  if (r.decision !== 'pass' && judgeSignal(r)) out.push('judge');
  if (claudeAgrees(r)) out.push('claude');
  return out;
}
const FACTS = ['theft', 'freshDep'];

/** Would this be published if Claude does not object? (The monitor asks Claude for exactly these.) */
export function publishable(r, opts = {}) {
  if (!r || r.decision === 'pass' || r.decision === 'error') return false;
  const ev = evidence(r, opts);
  const fact = ev.some(e => FACTS.includes(e)), judged = ev.includes('judge') || ev.includes('claude');
  // Registry abuse (proxy kits, SEO/redirect pages, publish floods) needs the static rule that proves it.
  if (r.verdict?.category === 'spam') return judged && strongOf(r).some(x => SPAM_FACTS.has(x));
  return (fact && judged) || selfOnly(r, opts);
}
/** Publishable only through a SELF_FACTS rule (no primary judge): then Claude is the judge and must actually agree. */
function selfOnly(r, opts) {
  if (r.verdict?.category === 'spam' || !vetoApplies(r)) return false;
  const ev = evidence(r, opts);
  return !ev.includes('judge') && hasSelfFact(r, isEstablished(r, opts));
}
/** The publication rule: a fact, a judge, and no veto from Claude. */
export function ledgerWorthy(r, opts = {}) {
  if (!publishable(r, opts) || (vetoApplies(r) && claudeVetoes(r))) return false;
  // Without a primary judge Claude is the judge: it must have answered (and, past the veto check, agreed).
  return selfOnly(r, opts) ? !!r.secondOpinion?.verdict?.verdict : true;
}
/** Should the monitor ask Claude before publishing? Every publishable release outside the veto-exempt kinds. */
export const needsClaude = (r, opts = {}) => publishable(r, opts) && vetoApplies(r) && !r.secondOpinion;

// kept for callers that only want "is there any static or registry fact" (UI wording, evals)
export const hasHardFact = r => strongOf(r).length > 0 || hasFreshDep(r);
