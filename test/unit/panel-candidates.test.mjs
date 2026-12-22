// LEDGER_PANEL cost control (18 Dec 23:01-23:54Z live run: GPU queue 9 -> 60): the monitor runs the panel only on
// ledger candidates and stores its votes with flag and watch rows.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { panelWorthy } from '../../src/engine/scan.js';
import { panelSummary } from '../../monitor/panel-opts.mjs';

const mal = { verdict: 'malicious', confidence: 0.9 }, sus = { verdict: 'suspicious', confidence: 0.6 }, ben = { verdict: 'benign', confidence: 0.9 };
const theft = { strongRules: ['secret_send'], ruleHits: [], installFiles: [] };
const fresh = { strongRules: [], registryFacts: ['update adds evil-dep, created 3h ago'] };
const none = { strongRules: ['name_spoof'], registryFacts: [] };

test('candidates only: non-benign verdict + a fact, never Hugging Face', () => {
  assert.equal(panelWorthy(theft, mal, 'npm', true), true);
  assert.equal(panelWorthy(fresh, sus, 'npm', true), true);
  assert.equal(panelWorthy(none, mal, 'npm', true), false, 'no theft fact / fresh dep: the ledger cannot publish it anyway');
  assert.equal(panelWorthy(theft, ben, 'npm', true), false);
  assert.equal(panelWorthy({ strongRules: ['pickle_dangerous_import'] }, mal, 'huggingface', true), false, 'gate ignores the panel on HF');
});

test('default keeps the old wider rule (eval scripts)', () => {
  assert.equal(panelWorthy(none, mal, 'npm'), true);
  assert.equal(panelWorthy(none, ben, 'npm'), true);
  assert.equal(panelWorthy({ strongRules: [], registryFacts: [] }, ben, 'npm'), false);
});

test('panelSummary keeps consensus, decider and one short entry per vote', () => {
  const s = panelSummary({ consensus: 'malicious', decidedBy: 'investigator', votes: [{ lens: 'primary', verdict: 'malicious', confidence: 0.9 }, { lens: 'skeptic', ok: false }, { judge: 'investigator', verdict: 'malicious', confidence: 0.8 }] });
  assert.deepEqual(s, { consensus: 'malicious', decidedBy: 'investigator', votes: ['primary:malicious@0.9', 'skeptic:error', 'investigator:malicious@0.8'] });
  assert.equal(panelSummary(null), undefined);
});
