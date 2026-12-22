import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Box, Stack, Inline, Text, Strong, Heading, Button, Textfield, Select, SectionMessage, Code, Link, Spinner, Checkbox, Label } from '@forge/react';
import { invoke, rovo } from '@forge/bridge';
import { Badge, nextStep, publicNote, limitNote, LoadError, HELP_URL, Faq } from './decision.jsx';

const ECOS = [{ label: 'npm', value: 'npm' }, { label: 'PyPI', value: 'pypi' }, { label: 'crates.io', value: 'crates' }, { label: 'RubyGems', value: 'rubygems' }, { label: 'Open VSX', value: 'openvsx' }, { label: 'Hugging Face', value: 'huggingface' }];

function Evidence({ items }) {
  if (!items?.length) return null;
  return <Stack space="space.050">{items.map((e, i) => (
    <Box key={i}><Text size="small"><Strong>{e.path}:{e.from}</Strong> {e.why}</Text>{e.lines?.length ? <Code>{e.lines.slice(0, 6).join('\n')}</Code> : null}</Box>
  ))}</Stack>;
}

const CARD = { borderColor: 'color.border', borderStyle: 'solid', borderWidth: 'border.width', borderRadius: 'border.radius', padding: 'space.150' };
const SEV = { block: 0, warn: 1, error: 2, pending: 3, pass: 4 };

/** One line on top: the worst result over all linked pull requests and what to do about it. */
function Summary({ prs }) {
  const n = d => prs.filter(p => p.decision === d).length;
  const worst = [...prs].sort((a, b) => (SEV[a.decision] ?? 2) - (SEV[b.decision] ?? 2))[0]?.decision || 'pass';
  const parts = [['block', 'blocked'], ['warn', 'with a warning'], ['pending', 'still checking'], ['error', 'check failed'], ['pass', 'passed']].filter(([d]) => n(d)).map(([d, w]) => `${n(d)} ${w}`).join(', ');
  const title = worst === 'block' ? 'Malware in a linked pull request' : worst === 'warn' ? 'Review before you merge' : worst === 'pending' ? 'Still checking' : worst === 'error' ? 'A check could not finish' : 'All linked pull requests passed';
  const text = worst === 'block' ? 'Do not merge the blocked pull request. Remove the package; if it was already installed somewhere, rotate the secrets that machine can reach.'
    : worst === 'warn' ? 'Read the cited lines before you merge. A warning never blocks.' : worst === 'pending' ? 'The deep check finishes in the background; reload the issue in a minute.' : worst === 'error' ? 'Nothing was blocked. The check runs again on the next push.' : 'No malicious behaviour found in the new dependencies.';
  return <SectionMessage appearance={worst === 'block' ? 'error' : worst === 'warn' ? 'warning' : worst === 'pass' ? 'success' : 'information'} title={title}>
    <Stack space="space.050"><Text>{`${prs.length} pull request${prs.length === 1 ? '' : 's'} checked: ${parts}.`}</Text><Text>{text}</Text></Stack>
  </SectionMessage>;
}

// Blocked pull requests first, then warnings, failures, checking, passes; newest first within each (sort is stable). The
// banner says "Malware in a linked pull request", so the blocked one must be the first card, not the latest test push.
const RISK = { block: 0, warn: 1, error: 2, pending: 3, pass: 4 };
const byRisk = prs => [...prs].sort((a, b) => (RISK[a.decision] ?? 2) - (RISK[b.decision] ?? 2));

/** One linked pull request: result, the packages that need attention, evidence for the first one. */
function PrCard({ pr, before }) {
  const [more, setMore] = useState(false);
  const bad = pr.items.filter(i => i.decision !== 'pass' && i.decision !== 'pending');
  const shown = more ? bad : bad.slice(0, 3);
  const pending = pr.items.filter(i => i.decision === 'pending').length;
  return <Box xcss={CARD}><Stack space="space.100">
    <Inline space="space.100" alignBlock="center"><Badge d={pr.decision} /><Link href={pr.url} openNewTab>{pr.title}</Link></Inline>
    {shown.map((i, k) => {
      const label = `${i.ecosystem ? `${i.ecosystem}:` : ''}${i.name}${i.version ? `@${i.version}` : ''}`;
      // Design review 19 Dec: one lozenge per line is enough (the PR's already says Block when it is the only bad package),
      // and a package an earlier card already explained gets one line, not the same code again.
      const repeat = before?.has(label);
      return <Stack key={k} space="space.050">
        <Inline space="space.100" alignBlock="center">{bad.length > 1 || i.decision !== pr.decision ? <Badge d={i.decision} /> : null}<Text><Strong>{label}</Strong>{repeat ? ': same finding as above' : ''}</Text></Inline>
        {!repeat && i.headline ? <Text size="small">{i.headline}</Text> : null}
        {!repeat && i.advisory && !(i.advisory.includes('reading the code') && !i.evidence?.length) && !(i.advisory.startsWith('Public advisory') && /MAL-|GHSA-|RUSTSEC-|PYSEC-/.test(i.headline || '')) ? <Text size="small"><Strong>{i.advisory}</Strong></Text> : null}
        {k === 0 && !repeat ? <Evidence items={i.evidence} /> : null}
      </Stack>;
    })}
    {bad.length > 3 && !more ? <Button appearance="link" spacing="none" onClick={() => setMore(true)}>{`Show ${bad.length - 3} more`}</Button> : null}
    {pending ? <Inline space="space.100" alignBlock="center"><Badge d="pending" /><Text size="small">{`${pending} package${pending === 1 ? '' : 's'}: deep check still running in the background. Reload the issue in a minute to see the result.`}</Text></Inline> : null}
    {!bad.length && !pending ? <Text size="small">{(pr.total || pr.items.length) === 1 ? '1 dependency change, passed.' : `${pr.total || pr.items.length} dependency changes, all passed.`}</Text> : null}
  </Stack></Box>;
}

function Result({ r }) {
  const note = publicNote(r), limit = limitNote(r);
  return <Stack space="space.100">
    <Inline space="space.100" alignBlock="center"><Badge d={r.decision} /><Text weight="bold">{r.ecosystem}:{r.name}@{r.version || r.requested || 'latest'}</Text></Inline>
    <Text>{r.headline || (r.error ? `The check failed: ${r.error}.` : r.decision === 'pass' ? 'No malicious behaviour found in the code.' : '')}</Text>
    {note ? <Text size="small">{note}</Text> : null}
    {limit ? <Text size="small">{limit}</Text> : null}
    <Evidence items={r.verdict?.evidence?.slice(0, 3)} />
    <SectionMessage appearance={r.decision === 'block' ? 'error' : r.decision === 'warn' ? 'warning' : r.decision === 'pass' ? 'success' : 'information'} title="Next step"><Text>{nextStep(r)}</Text></SectionMessage>
  </Stack>;
}

function App() {
  const [data, setData] = useState(null);
  const [eco, setEco] = useState({ label: 'npm', value: 'npm' });
  const [name, setName] = useState('');
  const [ver, setVer] = useState('');
  const [busy, setBusy] = useState(false);
  const [blind, setBlind] = useState(false);
  const [result, setResult] = useState(null);
  const [rovoOn, setRovoOn] = useState(null); // null = unknown yet, false = no Rovo chat on this site (free developer sites)
  const [rovoErr, setRovoErr] = useState(false);
  const load = () => { setData(null); invoke('getIssue').then(setData).catch(() => setData({ failed: true })); };
  useEffect(() => { load(); rovo.isEnabled().then(x => setRovoOn(!!x)).catch(() => setRovoOn(null)); }, []);
  const check = async (o = {}) => {
    // Accept what people paste: "npm:left-pad@1.3.0", "left-pad@1.3.0", "requests==2.32.3".
    let e = o.eco || eco.value, n = (o.name ?? name).trim(), v = (o.ver ?? ver).trim();
    const pre = /^([a-z]+):(.+)$/i.exec(n); if (pre && ECOS.some(x => x.value === pre[1].toLowerCase())) { e = pre[1].toLowerCase(); n = pre[2]; }
    const eq = n.indexOf('=='), at = n.lastIndexOf('@');
    if (eq > 0) { v = v || n.slice(eq + 2); n = n.slice(0, eq); } else if (at > 0) { v = v || n.slice(at + 1); n = n.slice(0, at); }
    setBusy(true); setResult(null);
    try { setResult(await invoke('checkPackage', { ecosystem: e, name: n, version: v, blind: o.blind ?? blind })); }
    catch (err) { setResult({ ecosystem: e, name: n, version: v, decision: 'error', error: String(err?.message || err).slice(0, 200) }); }
    setBusy(false);
  };
  const tryReal = () => { setEco(ECOS[0]); setName('f0-errors'); setVer('3.1.0'); check({ eco: 'npm', name: 'f0-errors', ver: '3.1.0' }); };
  const ask = () => rovo.open({ type: 'forge', agentName: 'First Seen', agentKey: 'first-seen-agent', prompt: data?.issueKey ? `Summarise the supply-chain risk of the pull requests linked to ${data.issueKey} and what we should do.` : 'What has First Seen blocked recently?' }).catch(() => setRovoErr(true));
  // The check form shows at once; only the pull request list waits for its resolver call (~1.5 s on Forge).
  return <Stack space="space.200">
    {!data ? <Inline space="space.100"><Spinner size="small" /><Text size="small">Loading pull request results…</Text></Inline> : data.failed ? <LoadError what="the pull request results" retry={load} /> : data.prs?.length ? <Stack space="space.150">
      <Summary prs={data.prs} />
      {byRisk(data.prs).map((pr, n, all) => <PrCard key={pr.url} pr={pr} before={new Set(all.slice(0, n).flatMap(p => p.items.filter(i => i.decision !== 'pass' && i.decision !== 'pending').slice(0, 3).map(i => `${i.ecosystem ? `${i.ecosystem}:` : ''}${i.name}${i.version ? `@${i.version}` : ''}`)))} />)}
    </Stack> : <SectionMessage appearance="information" title="No pull requests checked for this issue yet"><Text>Pull requests with {data.issueKey || 'the issue key'} in the branch name or title appear here with their result. Until then, check a package below.</Text></SectionMessage>}
    <Heading size="xsmall">Check a package before you add it</Heading>
    <Inline space="space.100" alignBlock="end">
      <Box xcss={{ width: '130px' }}><Stack space="space.025"><Label labelFor="fs-eco">Registry</Label><Select inputId="fs-eco" options={ECOS} value={eco} onChange={setEco} /></Stack></Box>
      <Stack space="space.025"><Label labelFor="fs-name">Package</Label><Textfield id="fs-name" placeholder="e.g. left-pad or npm:left-pad@1.3.0" value={name} onChange={e => setName(e.target.value)} /></Stack>
      <Box xcss={{ width: '110px' }}><Stack space="space.025"><Label labelFor="fs-ver">Version</Label><Textfield id="fs-ver" placeholder="latest" value={ver} onChange={e => setVer(e.target.value)} /></Stack></Box>
      <Button appearance="primary" isDisabled={!name || busy} onClick={() => check()}>Check</Button>
    </Inline>
     <Checkbox label="Blind check: ignore advisories and judge the code alone" isChecked={blind} onChange={e => setBlind(e.target.checked)} />
    {!result && !busy ? <Inline space="space.100" alignBlock="center"><Button appearance="link" spacing="none" onClick={tryReal}>Try a real malicious package</Button><Text size="small">npm f0-errors 3.1.0 sends host data to an attacker at install time</Text></Inline> : null}
    {busy ? <Inline space="space.100"><Spinner size="small" /><Text>Reading the package code. New packages take up to 20 seconds.</Text></Inline> : null}
    {result ? <Result r={result} /> : null}
    {rovoOn === false || rovoErr
      ? <Text size="small">The First Seen Rovo agent needs Rovo chat, which this site does not have (free developer sites have none). Everything the agent checks also works in the box above, and on any machine with <Link href="https://www.npmjs.com/package/first-seen" openNewTab>npx first-seen</Link>.</Text>
      : <Button appearance="subtle" onClick={ask}>Ask the First Seen agent</Button>}
    <Heading size="xsmall">Questions</Heading>
    <Faq />
  </Stack>;
}

ForgeReconciler.render(<React.StrictMode><App /></React.StrictMode>);
