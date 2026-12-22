// LEDGER_PANEL=on: a same-model panel (skeptic + capabilities lens, investigator on splits) replaces the primary judge in the
// ledger gate (gate.js judgeSignal). Extra local calls only on ledger candidates: non-benign first verdict + a fact, not HF
// (PANEL_ALL=on: every non-benign verdict, the 18 Dec 23:01Z setting that slowed the GPU queue). Default off.
// Shared by the monitor and its scan threads (scan-worker.mjs), which build the options around their own chat function.
export const LEDGER_PANEL = process.env.LEDGER_PANEL === 'on';
const PANEL_MODEL = process.env.PANEL_MODEL || undefined;
export const panelOpts = c => LEDGER_PANEL ? { panel: [{ id: 'skeptic', lens: 'skeptic', chat: c, model: PANEL_MODEL, local: true }, { id: 'capabilities', lens: 'capabilities', chat: c, model: PANEL_MODEL, local: true }], primaryLocal: true, panelOnlyCandidates: process.env.PANEL_ALL !== 'on', investigate: { chat: c, model: PANEL_MODEL, local: true, maxSteps: 6 } } : {};
/** Compact panel record for flag/watch rows: consensus, who decided, one 'lens:verdict@conf' per vote. */
export const panelSummary = p => p ? { consensus: p.consensus, ...(p.decidedBy ? { decidedBy: p.decidedBy } : {}), votes: (p.votes || []).map(v => `${v.lens || v.judge}:${v.ok === false ? 'error' : v.verdict}${v.confidence != null ? '@' + v.confidence : ''}`) } : undefined;
