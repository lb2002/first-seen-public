// Invariants of the publication gate (docs/DECISIONS.md): a fact, a judge, and no veto from Claude.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ledgerWorthy, needsClaude, evidence, hasTheftFact } from '../../src/engine/verdict/gate.js';
import { networkDecision, isProvisional } from '../../src/engine/network/feed.js';

const now = new Date('2026-12-18T08:00:00Z');
const fresh = { ecosystem: 'npm', name: 'new-pkg', createdAt: '2026-12-18T06:00:00Z', versionCount: 1 };
const old = { ecosystem: 'npm', name: 'old-pkg', createdAt: '2026-03-01T00:00:00Z', versionCount: 80 };
const MAL = { verdict: 'malicious', confidence: 0.92, category: 'exfiltration' };
const SUSP = { verdict: 'suspicious', confidence: 0.8, category: 'remote_payload' };
const YES = { ok: true, verdict: { verdict: 'malicious', confidence: 0.9, category: 'exfiltration' } };
const NO = { ok: false, verdict: { verdict: 'benign', confidence: 0.7, category: 'none' } };
const W = (r, o = {}) => ledgerWorthy(r, { now, ...o });

// Every single signal (or soft fact) alone, and every soft fact plus one judge, as seen in the 17/18 Dec false alarms.
const SOFT = {
  unreadableDep: { registryFacts: ['loads @motionplus/core, which nobody can read on the public registry (package.json:1)'] },
  jsrDep: { signals: ['update adds @jsr/std__uuid, which is not on the registry'] },
  ownFreshDep: { signals: ['update adds pkg-mlw-2, created 0h ago by a maintainer of this package'] },
  obfuscation: { strongRules: ['obfuscator_names'] },
  downloadExec: { strongRules: ['download_exec'] },
  pipeToShell: { strongRules: ['pipe_to_shell'] },
  hookGlobalInstall: { strongRules: ['hook_global_install'] },
};

test('I1: no single signal publishes, whatever the package', () => {
  for (const base of [fresh, old]) {
    assert.equal(W({ ...base, decision: 'block', verdict: MAL }), false, 'judge alone');
    assert.equal(W({ ...base, decision: 'warn', verdict: SUSP }), false, 'suspicious judge alone');
    assert.equal(W({ ...base, decision: 'warn', secondOpinion: YES }), false, 'second judge alone');
    assert.equal(W({ ...base, decision: 'block', strongRules: ['hook_exfil'] }), false, 'theft rule without any judge');
    assert.equal(W({ ...base, decision: 'warn', signals: ['update adds evil-dep, created 3h ago'] }), false, 'fresh dep without any judge');
  }
});

test('I2: soft facts never count, alone or with one judge (17/18 Dec live FP classes)', () => {
  for (const [what, soft] of Object.entries(SOFT)) {
    assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, ...soft }), false, `${what} + judge`);
    assert.equal(W({ ...fresh, decision: 'warn', verdict: SUSP, ...soft }), false, `${what} + suspicious judge`);
    assert.deepEqual(evidence({ ...fresh, decision: 'block', verdict: MAL, ...soft }, { now }), ['judge'], what);
  }
});

test('I3: a fact plus a judge publishes (the confirmed live finds); two judges alone or a veto do not', () => {
  assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, strongRules: ['hook_exfil', 'hardcoded_channel'] }), true, 'pyhrev: theft + judge');
  assert.equal(W({ ...fresh, ecosystem: 'crates', decision: 'block', verdict: { ...MAL, category: 'dep_confusion_probe' }, strongRules: ['dns_beacon'] }), true, 'numkeys: beacon + judge');
  assert.equal(W({ ...fresh, decision: 'warn', verdict: SUSP, signals: ['update adds evil-dep, created 3h ago'] }), true, 'fresh dep by a stranger + judge');
  assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, secondOpinion: YES }), false, 'two judges without a fact (cloudex-cli, 17 Dec)');
  assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, strongRules: ['hook_exfil'], secondOpinion: NO }), false, 'Claude answered no: veto');
  assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, strongRules: ['hook_exfil'], secondOpinion: { ok: false, why: 'second model HTTP 429' } }), true, 'no answer is no veto');
  assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, strongRules: ['hook_exfil'], secondOpinion: { ok: false, verdict: { verdict: 'malicious', confidence: 0.65, category: 'exfiltration' } } }), true, 'Claude below its own bar but still calling it malicious: no veto');
});

test('I4: established packages need a fact in install-time code; two judges are not enough', () => {
  assert.equal(W({ ...old, decision: 'block', verdict: MAL, secondOpinion: YES }), false);
  assert.equal(W({ ...old, decision: 'block', verdict: MAL, strongRules: ['eval_decoded'], ruleHits: [{ rule: 'eval_decoded', path: 'dist/bundle.js' }], installFiles: ['package.json'] }), false, 'deep in a bundle');
  assert.equal(W({ ...old, decision: 'block', verdict: MAL, strongRules: ['eval_decoded'], ruleHits: [{ rule: 'eval_decoded', path: 'install.js' }], installFiles: ['package.json', 'install.js'] }), true, 'in the install script');
  assert.equal(W({ ...fresh, name: 'storybook', decision: 'block', verdict: MAL, secondOpinion: YES }), false, 'popular');
  assert.equal(W({ ...fresh, name: '@bulk/x', decision: 'block', verdict: MAL, secondOpinion: YES }, { scopeReleases: 40 }), false, 'bulk scope');
});

test('I5: ecosystem kinds that need their own proof', () => {
  const hf = { ...fresh, ecosystem: 'huggingface', name: 'u/m', decision: 'block', verdict: MAL };
  assert.equal(W({ ...hf, secondOpinion: YES }), false, 'model without the pickle finding');
  assert.equal(W({ ...hf, strongRules: ['pickle_dangerous_import'] }), true);
  assert.equal(W({ ...hf, strongRules: ['pickle_dangerous_import'], secondOpinion: NO }), true, 'Claude reads pickles poorly: no veto for models');
  const spam = { ...fresh, decision: 'block', verdict: { verdict: 'malicious', confidence: 0.9, category: 'spam' } };
  assert.equal(W({ ...spam, secondOpinion: YES }), false, 'spam without its rule');
  assert.equal(W({ ...spam, strongRules: ['proxy_carrier'] }), true);
  assert.equal(W({ ...fresh, decision: 'warn', verdict: { verdict: 'malicious', confidence: 0.9, category: 'protestware' }, secondOpinion: YES }), false, 'protestware is not a judge signal');
  assert.equal(W({ ...fresh, decision: 'warn', verdict: { verdict: 'suspicious', confidence: 0.9, category: 'none' }, strongRules: ['hook_exfil'] }), false, 'suspicious without a harm category');
});

test('the monitor asks Claude for every publishable release (not for models), once', () => {
  assert.equal(needsClaude({ ...fresh, decision: 'block', verdict: MAL, strongRules: ['hook_exfil'] }, { now }), true);
  assert.equal(needsClaude({ ...fresh, decision: 'block', verdict: MAL }, { now }), false, 'nothing to publish');
  assert.equal(needsClaude({ ...fresh, decision: 'block', verdict: MAL, strongRules: ['hook_exfil'], secondOpinion: NO }, { now }), false, 'already answered');
  assert.equal(needsClaude({ ...fresh, ecosystem: 'huggingface', decision: 'block', verdict: MAL, strongRules: ['pickle_dangerous_import'] }, { now }), false);
});

test('theft facts: obfuscation and download/exec are not theft', () => {
  assert.equal(hasTheftFact({ strongRules: ['hook_exfil', 'network_call'] }), true);
  assert.equal(hasTheftFact({ strongRules: ['obfuscator_names'] }), false);
  assert.equal(hasTheftFact({ strongRules: ['obfuscator_names', 'hardcoded_channel'] }), true);
  assert.equal(hasTheftFact({ strongRules: ['download_exec'] }), false);
});

test('network: two-signal flags block provisionally, older flags warn, confirmed or reported block', () => {
  assert.equal(networkDecision({ kind: 'flag', basis: ['theft', 'judge'] }), 'block');
  assert.equal(isProvisional({ kind: 'flag', basis: ['theft', 'judge'] }), true);
  assert.equal(networkDecision({ kind: 'flag' }), 'warn');
  assert.equal(networkDecision({ kind: 'flag', basis: ['judge'] }), 'warn');
  assert.equal(networkDecision({ kind: 'flag', basis: ['judge', 'claude'] }), 'warn', 'two judges without a fact');
  assert.equal(networkDecision({ kind: 'flag', reported: 'https://github.com/ossf/malicious-packages/pull/1' }), 'block');
  assert.equal(isProvisional({ kind: 'flag', reported: 'x', basis: ['theft', 'judge'] }), false);
  assert.equal(networkDecision({ kind: 'revealed' }), 'block');
});

test('report gate: an unreadable or unregistered dependency alone never files a public report', async () => {
  const { staticGate } = await import('../../monitor/autoreport.mjs');
  assert.equal(staticGate({ installFiles: ['package.json'], signals: ['loads @acme/internal, which nobody can read on the public registry (package.json:1)'], verdict: { evidence: [] } }).ok, false);
  assert.equal(staticGate({ installFiles: ['package.json'], signals: ['update adds @x/y, which is not on the registry'], verdict: { evidence: [] } }).ok, false);
  assert.equal(staticGate({ installFiles: ['package.json'], registryFacts: ['update adds evil-dep, created 3h ago'], verdict: { evidence: [] } }).ok, true);
});

test('every surface says the same thing about a network hit', async () => {
  const { netHeadline } = await import('../../src/engine/index.js');
  assert.match(netHeadline({ kind: 'flag', basis: ['theft', 'judge'] }), /Provisionally blocked .*theft \+ judge.*released when retracted/);
  assert.match(netHeadline({ kind: 'flag' }), /not confirmed yet/);
  assert.match(netHeadline({ kind: 'flag', reported: 'x' }), /reported to OpenSSF/);
  assert.match(netHeadline({ kind: 'revealed', osv_ids: ['MAL-1'] }), /confirmed MAL-1/);
  assert.equal(netHeadline(null), null);
});

test('a provisional block nobody confirms decays to a warning after 7 days', () => {
  const at = '2026-12-01T00:00:00Z', d = n => Date.parse(at) + n * 864e5;
  assert.equal(networkDecision({ kind: 'flag', at, basis: ['theft', 'judge'] }, d(6)), 'block');
  assert.equal(networkDecision({ kind: 'flag', at, basis: ['theft', 'judge'] }, d(8)), 'warn');
  assert.equal(networkDecision({ kind: 'flag', at, basis: ['theft', 'judge'], reported: 'x' }, d(30)), 'block');
  assert.equal(networkDecision({ kind: 'revealed', at }, d(30)), 'block');
});

test('every theft fact is a STRONG rule (only those reach strongRules)', async () => {
  const { THEFT_FACTS } = await import('../../src/engine/verdict/gate.js');
  const { STRONG } = await import('../../src/engine/triage/content.js');
  for (const f of THEFT_FACTS) assert.ok(STRONG.has(f), f);
});

test('a panel replaces the primary judge, never adds a signal (LEDGER_PANEL)', () => {
  const theft = { ...fresh, decision: 'block', verdict: MAL, strongRules: ['exfil_service'] }; // Claude is only asked once publishable (needsClaude)
  assert.equal(W(theft), true, 'no panel: primary judge counts');
  assert.equal(W({ ...theft, panel: { consensus: 'split', of: 3 } }), false, 'panel split overrides a malicious primary');
  assert.equal(W({ ...theft, panel: { consensus: 'benign', of: 3 } }), false, 'panel benign overrides a malicious primary');
  assert.equal(W({ ...theft, verdict: { verdict: 'benign', confidence: 0.6, category: 'none' }, panel: { consensus: 'malicious', of: 3 } }), true, 'panel malicious is the judge signal');
  assert.equal(W({ ...theft, panel: { consensus: 'none', of: 0 } }), true, 'a panel with no valid vote falls back to the primary judge');
  // the panel alone (no fact) never publishes
  assert.equal(W({ ...fresh, decision: 'block', verdict: MAL, secondOpinion: YES, panel: { consensus: 'malicious', of: 3 } }), false);
  // Hugging Face keeps the primary judge
  const hf = { ecosystem: 'huggingface', name: 'a/b', decision: 'block', verdict: MAL, strongRules: ['pickle_dangerous_import'] };
  assert.equal(W({ ...hf, panel: { consensus: 'benign', of: 3 } }), true);
});

test('I7: a SELF_FACTS rule (channel_autofollow) needs Claude as its judge, never publishes on the rule alone', () => {
  const BEN = { verdict: 'benign', confidence: 0.9, category: 'none' };
  const why = { ...fresh, name: '@jetavie404/why', decision: 'warn', verdict: BEN, strongRules: ['hardcoded_channel', 'channel_autofollow'] };
  // 19 Dec: local model said benign 0.9 (why 0.0.2) or nothing (supunfernando-vip-baileys 0.0.11)
  assert.equal(needsClaude(why, { now }), true, 'Claude is asked');
  assert.equal(W(why), false, 'no answer yet: held');
  assert.equal(W({ ...why, secondOpinion: YES }), true, 'Claude agrees: published');
  assert.equal(W({ ...why, secondOpinion: NO }), false, 'Claude vetoes: held');
  assert.equal(W({ ...why, secondOpinion: { ok: false, why: 'second model failed: timeout' } }), false, 'Claude error: held (no judge at all)');
  assert.equal(W({ ...why, verdict: undefined, secondOpinion: YES }), true, 'no local verdict, Claude agrees');
  assert.equal(W({ ...why, decision: 'pass', secondOpinion: YES }), false, 'pass never publishes');
  // established package: only an install-time hit counts, like every theft fact
  const est = { ...old, decision: 'warn', verdict: BEN, strongRules: ['channel_autofollow'], ruleHits: [{ rule: 'channel_autofollow', path: 'lib/index.js' }], installFiles: [] };
  assert.equal(needsClaude(est, { now }), false, 'established, not in install code: not asked');
  assert.equal(W({ ...est, secondOpinion: YES }), false);
  // established fork whose release ADDS auto-follow (shamika-wa-baileys 2.0.0, 19 Dec): the hit runs on connect, not install
  const added = { ...est, newInRelease: ['channel_autofollow'] };
  assert.equal(needsClaude(added, { now }), true, 'new in this release: asked');
  assert.equal(W({ ...added, secondOpinion: YES }), true, 'new in this release + Claude agrees: published');
  assert.equal(W({ ...added, secondOpinion: NO }), false, 'Claude vetoes: held');
  assert.equal(W({ ...est, newInRelease: ['hardcoded_channel'], secondOpinion: YES }), false, 'another rule new in this release does not lift the self fact');
  const shamika = { ...added, decision: 'block', verdict: MAL }; // local judge malicious 0.9, basis was [judge] only
  assert.deepEqual(evidence(shamika, { now }), ['theft', 'judge']);
  assert.equal(needsClaude(shamika, { now }), true);
  assert.equal(W({ ...shamika, secondOpinion: NO }), false, 'veto still applies');
  assert.equal(W({ ...shamika, secondOpinion: { ok: false, why: 'cap' } }), true, 'fact + judge: an error is no veto (same as every theft fact)');
  // other theft facts keep needing the primary judge (Claude agreeing alone is not enough there)
  assert.equal(W({ ...fresh, decision: 'warn', verdict: BEN, strongRules: ['hardcoded_channel'], secondOpinion: YES }), true, 'unchanged: theft + claude already counted as fact + judge');
  assert.equal(needsClaude({ ...fresh, decision: 'warn', verdict: BEN, strongRules: ['hardcoded_channel'] }, { now }), false, 'unchanged: other theft facts without a judge are not sent to Claude');
});
