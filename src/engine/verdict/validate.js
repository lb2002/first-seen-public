// Code, not another model, checks the model's claims: every citation must point at lines it was really shown.
export function validateVerdict(v, bundle) {
  const problems = [];
  if (!v || !['malicious', 'suspicious', 'benign'].includes(v.verdict)) return { ok: false, problems: ['no verdict'] };
  const valid = [];
  for (const e of v.evidence || []) {
    const ex = bundle.excerpts.find(x => x.id === e.excerpt_id);
    const last = ex ? ex.firstLine + ex.lines.length - 1 : 0;
    if (!ex) { problems.push(`cites unknown excerpt ${e.excerpt_id}`); continue; }
    if (e.line_start < ex.firstLine || e.line_end > last || e.line_start > e.line_end) { problems.push(`cites lines ${e.line_start}-${e.line_end} outside ${e.excerpt_id} (${ex.firstLine}-${last})`); continue; }
    const at = { ...e, path: ex.path, kind: ex.kind, lines: ex.lines.slice(e.line_start - ex.firstLine, e.line_end - ex.firstLine + 1) };
    // Manifest excerpts show selected fields: report the line number in the real file when the line is found there.
    const real = ex.realLines?.[e.line_start - ex.firstLine];
    if (real) { at.excerpt_line = e.line_start; at.line_end = real + (e.line_end - e.line_start); at.line_start = real; }
    valid.push(at);
  }
  let verdict = v.verdict;
  // A malicious verdict needs at least one valid citation outside the manifest.
  if (verdict === 'malicious' && !valid.some(e => e.kind !== 'manifest')) { problems.push('malicious verdict without code evidence: downgraded to suspicious'); verdict = 'suspicious'; }
  return { ok: true, verdict, confidence: v.confidence, category: v.category, trigger: v.trigger, evidence: valid, iocs: v.iocs || [], injection: !!v.injection_attempt_observed, summary: v.summary, problems };
}
