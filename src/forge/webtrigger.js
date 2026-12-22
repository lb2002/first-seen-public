// Secret-protected HTTP endpoint: scan (for evals and demo), ingest (monitor findings with Bitcoin proofs), findings, retract.
import { kvs } from '@forge/kvs';
import { timingSafeEqual, createHash } from 'node:crypto';
import { scan, findings, recordFinding, getSettings, findingKey, retractFindings } from './runtime.js';
import { scanPackage } from '../engine/index.js';
import { judge, FAST_MODEL, STRONG_MODEL } from '../engine/verdict/judge.js';
import { chat, slim } from './runtime.js';
import { ping, linkPr, updatePrItem } from './link.js';
import { publicCheck } from './public.js';

const json = (statusCode, body) => ({ statusCode, headers: { 'Content-Type': ['application/json'] }, body: JSON.stringify(body) });

const digest = v => createHash('sha256').update(String(v)).digest();
export const sameSecret = (given, secret) => !!secret && !!given && timingSafeEqual(digest(given), digest(secret));

export async function run(req) {
  const settings = await getSettings();
  // Public, keyless, GET-only package check (see public.js); everything else needs a key.
  const q = Object.fromEntries(Object.entries(req.queryParameters || {}).map(([k, v]) => [k, Array.isArray(v) ? v[0] : v]));
  if (q.op === 'check' && (req.method || 'GET').toUpperCase() === 'GET') return publicCheck(q, { settings });
  const secret = settings.apiSecret;
  // Header only (a ?key= in the URL ends up in proxy and browser logs) and a constant-time compare (security review 19 Dec).
  const given = req.headers?.['x-first-seen-key']?.[0] || '';
  const isAdmin = sameSecret(given, secret);
  const isBitbucket = sameSecret(given, settings.linkSecret);
  if (!isAdmin && !isBitbucket) return json(401, { error: 'set an API key on the First Seen admin page and send it as x-first-seen-key' });
  let body = {};
  try { body = req.body ? JSON.parse(req.body) : {}; } catch { return json(400, { error: 'invalid JSON' }); }
  const op = body.op || req.queryParameters?.op?.[0] || 'findings';
  // The Bitbucket connection code may only report pull request results and read the merge check settings.
  if (op === 'ping') return json(200, await ping(body));
  if (op === 'link-pr') { const r = await linkPr(body); return json(r.error ? 400 : 200, r); }
  if (op === 'pr-item') { const r = await updatePrItem(body); return json(r.error ? 400 : 200, r); }
  if (!isAdmin) return json(403, { error: 'the Bitbucket connection code only allows ping, link-pr and pr-item' });
  if (op === 'scan') {
    const opts = { chat, evalMode: !!body.evalMode, skipOsv: !!body.skipOsv, forceJudge: !!body.forceJudge, ...(body.evalMode && /^fs-v\d+$/.test(body.promptVersion || '') ? { promptVersion: body.promptVersion } : {}) };
    const r = body.nocache ? slim(await scanPackage(body.item, opts)) : await scan(body.item);
    return json(200, r);
  }
  if (op === 'chat') {
    // Cloud overflow for the live monitor (admin key only): one judge-shaped model call when its GPU queue is long. Only the
    // judge models, tool-call requests, bounded size; the site's daily and hourly model caps in runtime.js chat apply.
    const q = body.req || {};
    const ok = [FAST_MODEL, STRONG_MODEL].includes(q.model) && Array.isArray(q.messages) && q.messages.length <= 6
      && q.messages.every(m => m && typeof m.role === 'string' && typeof m.content === 'string') && JSON.stringify(q).length <= 80000;
    if (!ok) return json(400, { error: 'req must be a judge call: model, messages[{role, content}], tools; at most 80 kB' });
    const req2 = { model: q.model, messages: q.messages, ...(Array.isArray(q.tools) ? { tools: q.tools.slice(0, 2) } : {}), ...(q.tool_choice ? { tool_choice: q.tool_choice } : {}), max_completion_tokens: Math.min(Number(q.max_completion_tokens) || 1200, 2400) };
    try { return json(200, { response: await chat(req2, { background: true }) }); } catch (e) { return json(503, { error: String(e.message || e).slice(0, 200) }); }
  }
  if (op === 'judge') {
    // Held-out evals: the evidence bundle is built offline from an archived sample (most removed malware is no longer on any
    // registry), Claude judges it here exactly as scan.js would: Haiku first, Sonnet for anything not clearly benign.
    const b = body.bundle;
    const okBundle = b && Array.isArray(b.header) && Array.isArray(b.excerpts) && b.header.every(x => typeof x === 'string')
      && b.excerpts.every(e => e && typeof e.id === 'string' && typeof e.path === 'string' && Array.isArray(e.lines) && e.lines.every(l => typeof l === 'string'))
      && JSON.stringify(b).length <= 40000;
    if (!okBundle) return json(400, { error: 'bundle must be {header: string[], excerpts: [{id, path, firstLine, lines: string[]}]} and at most 40 kB' });
    const promptVersion = /^fs-v\d+$/.test(body.promptVersion || '') ? body.promptVersion : undefined;
    const t0 = Date.now();
    try {
      const bg = r => chat(r, { background: true });
      let v = await judge(b, bg, { model: FAST_MODEL, promptVersion });
      if (v.ok && (v.verdict !== 'benign' || (v.confidence ?? 1) < 0.6 || body.installFact)) {
        const strong = await judge(b, bg, { model: STRONG_MODEL, promptVersion }).catch(() => null);
        if (strong?.ok) v = strong;
      }
      return json(200, { verdict: v, ms: Date.now() - t0 });
    } catch (e) { return json(503, { error: String(e.message || e).slice(0, 200) }); }
  }
  if (op === 'ingest') {
    // Findings from the First Seen live monitor; proof = sha256 commitment + OpenTimestamps receipt reference.
    const out = [];
    for (const f of (body.findings || []).slice(0, 50)) {
      const rec = await recordFinding({ ecosystem: f.ecosystem, name: f.name, version: f.version, scannedAt: f.firstSeenAt, decision: f.decision || 'block', headline: f.headline, verdict: { category: f.category } }, { kind: 'live-monitor' });
      if (f.confirmed && Array.isArray(f.confirmed.ids)) rec.confirmed = { ids: f.confirmed.ids.slice(0, 5).map(String), published: f.confirmed.published || null, leadHours: f.confirmed.leadHours ?? null, ownReport: !!f.confirmed.ownReport, reportedBeforeOsv: !!f.confirmed.reportedBeforeOsv, ...(f.confirmed.source === 'hub_takedown' ? { source: 'hub_takedown' } : {}) };
      rec.proof = f.proof || rec.proof; rec.firstSeenAt = f.firstSeenAt < rec.firstSeenAt ? f.firstSeenAt : rec.firstSeenAt;
      await kvs.set(findingKey(rec.ecosystem, rec.name, rec.version), rec); out.push(rec.name);
    }
    return json(200, { ingested: out.length });
  }
  if (op === 'refresh-findings') {
    // Re-check stored findings whose facts came from the pre-#54 takedown check ('Removed by npm security team'),
    // or the ones named in body.match (regex on "<eco>:<name>"). Up to 20 per call; known malware needs no AI call.
    let re = null; try { re = body.match ? new RegExp(body.match) : null; } catch (e) { return json(400, { error: e.message }); }
    const todo = (await findings(500)).filter(f => re ? re.test(`${f.ecosystem}:${f.name}`) : (f.removedByRegistry || /^Removed by npm/.test(f.headline || ''))).slice(0, 20);
    const out = [];
    for (const f of todo) {
      try {
        const r = await scan({ ecosystem: f.ecosystem, name: f.name, version: f.version }, { force: true });
        // scan() records only non-pass results: a clean re-check withdraws the stale finding (kept for audit).
        // Only for stale takedown facts, and only when the pass is a real answer (no judge needed, or the judge said benign),
        // never when the daily AI cap left a routed release unjudged.
        const clean = r.decision === 'pass' && !r.allowListed && (!r.judged || r.verdict?.verdict === 'benign') && (f.removedByRegistry || /^Removed by npm/.test(f.headline || ''));
        if (clean) await retractFindings(`^${`${f.ecosystem}:${f.name}`.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}$`, 're-checked: pass (stale takedown fact)', { version: f.version });
        out.push({ item: `${f.ecosystem}:${f.name}@${f.version}`, decision: r.decision, headline: r.headline, retracted: clean });
      }
      catch (e) { out.push({ item: `${f.ecosystem}:${f.name}@${f.version}`, error: String(e.message || e).slice(0, 120) }); }
    }
    return json(200, { refreshed: out.length, items: out });
  }
  if (op === 'findings') return json(200, await findings(Number(body.limit) || 50, { includeRetracted: !!body.includeRetracted }));
  if (op === 'retract') {
    // body.match = regex on "<eco>:<name>" (same as monitor --retract), optional body.version, body.why, body.undo.
    if (typeof body.match !== 'string' || !body.match) return json(400, { error: 'retract needs match (regex on eco:name)' });
    let hit;
    try { hit = await retractFindings(body.match, body.why, { version: body.version || null, undo: !!body.undo }); } catch (e) { return json(400, { error: e.message }); }
    return json(200, { [body.undo ? 'restored' : 'retracted']: hit.length, items: hit });
  }
  return json(400, { error: `unknown op ${op}` });
}
