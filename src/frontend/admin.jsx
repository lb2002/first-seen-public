import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Box, Stack, Inline, Text, Strong, Heading, Lozenge, Button, TextArea, Textfield, RadioGroup, DynamicTable, SectionMessage, Code, Spinner, Link, Tabs, TabList, Tab, TabPanel, Label } from '@forge/react';
import { invoke } from '@forge/bridge';
import { Badge, nextStep, limitNote, LoadError, HELP_URL, Faq } from './decision.jsx';

// Signed install link of First Seen for Bitbucket (Developer console > Distribution; regenerating it there invalidates this one).
const BITBUCKET_INSTALL = 'https://developer.atlassian.com/console/install/7ea712b8-3475-4b74-9913-e279b1eb5fa7?signature=AYABeHBif0DCp1fza4fkQRXEKsQAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBhg4moM5vmYEz6Z%2F4Qo%2FJZAAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDI%2Bmd8X1LDNIhVmZvgIBEIA7bwqkB%2BHb7QeyXPP0GSi%2F2aAi54mTRNbniLN0VqKmdR7fNhWVj6qLE9dTBvOPsl4VXv3dZ7mutECCj6QAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgFVjA%2F1MoMXYB9sTiCq7LknAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMKnx%2BQ%2B3CfOt3ekXqAgEQgDtx52OsN66C6lnAzOzLi%2BKQJVfqCoYO%2FTvLXOn9TuYv4wcpppofYrs6LrifIA5hVJHVUKi9fnQev0UCjgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAdQBccczRCPHZFrW%2Bii5JvMAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwrdYP7%2BjC4lL3YfUQCARCAO%2F1Cu4N2Cwf1Dq4FkjuE%2FH48LqlQ5KjskynjLlHpYnHLM3aWbeT4mh%2FDvWegbjftfHpS0UT3dlbaDg9pAgAAAAAMAAAQAAAAAAAAAAAAAAAAAHzBftrdCoqRj5phcvaIvvD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADI7mE8HDvAlzoZfgyRs98AinW4EYn3aMBKgjCzjw1ZWHh72t3vJeqZLVt%2BNAxFZr30tb5pJxDrv%2FncWHMr73W5C05M%3D&product=bitbucket';
// Head starts under an hour are shown in minutes so a small lead never reads like a big one.
// A lead of 0 or less means the advisory came first (the feed rounds to 0.1 h): never show it as a positive head start.
const lead = h => (h == null ? '' : h < 0 ? 'none' : h === 0 ? '~0' : h < 1 ? `${Math.max(1, Math.round(h * 60))} min` : `${h} h`);
const fmt = t => (t ? new Date(t).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '');

const ago = t => { const m = Math.round((Date.now() - Date.parse(t)) / 60e3); return m < 1 ? 'just now' : m < 120 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`; };
const CARD = { borderColor: 'color.border', borderStyle: 'solid', borderWidth: 'border.width', borderRadius: 'border.radius', padding: 'space.200' };

/** One number with a label. Fixed width and height so a row of cards lines up; keep labels to two short lines. */
const Stat = ({ value, label }) => <Box xcss={{ ...CARD, width: '190px', height: '108px' }}><Stack space="space.050"><Heading size="large">{typeof value === 'number' ? value.toLocaleString('en-US') : String(value)}</Heading><Text size="small">{label}</Text></Stack></Box>;

/** A setup step: done, to do, or optional. */
const Step = ({ done, optional, children }) => <Inline space="space.100" alignBlock="start"><Text>{done ? '\u2705' : optional ? '\u25ab\ufe0f' : '\u2b1c'}</Text><Stack space="space.025">{children}</Stack></Inline>;

// One line per dependency, in plain words: what works now and what First Seen does when it does not.
function Status({ h }) {
  if (!h) return <Inline space="space.100" alignBlock="center"><Spinner size="small" /><Text size="small">Checking status…</Text></Inline>;
  if (h.failed) return <Text size="small">{'\u2754'} The status check did not answer. Checks still run; reload the page to see the service status.</Text>;
  const ok = x => x?.ok;
  const age = h.feedUpdated ? Math.round((Date.now() - Date.parse(h.feedUpdated)) / 60e3) : null;
  const rows = [
    [ok(h.npm), ok(h.npm) ? `Package registries reachable (npm ${h.npm.ms} ms)` : `npm registry not reachable (${h.npm?.status}). Checks report "Check failed" without blocking and run again on the next push.`],
    [ok(h.osv), ok(h.osv) ? 'Advisory database (OSV) reachable' : `OSV not reachable (${h.osv?.status}). The code is still judged; results are checked again after 15 minutes.`],
    [age != null && age < 180, age != null ? `Live monitor feed updated ${age < 1 ? 'just now' : age < 120 ? `${age} min ago` : `${Math.round(age / 60)} h ago`}` : 'Live monitor feed not reachable. Local checks still work.'],
    [h.aiLeft > 0 && h.aiHourLeft > 0, h.aiLeft > 0 && h.aiHourLeft > 0 ? `AI review available: ${h.aiLeft} of ${h.aiCap} model calls left today, ${h.aiHourLeft}% of this hour's budget` : `AI budget used up (${h.aiLeft > 0 ? 'this hour' : 'today'}). Checks use the static rules and are re-checked when the budget is back.`],
  ];
  const allOk = rows.every(r => r[0]);
  // All fine: one quiet line. Anything degraded: a warning that says what still works.
  if (allOk) return <Text size="small">{'\u2705'} All services reachable: registries, OSV, live monitor feed ({age < 1 ? 'just now' : `${age} min ago`}), AI review ({h.aiLeft} of {h.aiCap} calls left today).</Text>;
  return <SectionMessage appearance="warning" title="Running with limits">
    <Stack space="space.050">{rows.map(([good, text], i) => <Text key={i} size="small">{good ? '\u2705' : '\u26a0\ufe0f'} {text}</Text>)}</Stack>
  </SectionMessage>;
}

function App() {
  const [s, setS] = useState(null);
  const [allow, setAllow] = useState('');
  const [list, setList] = useState(null);
  const [newKey, setNewKey] = useState(null);
  const [net, setNet] = useState(undefined);
  const [conn, setConn] = useState(null);
  const [health, setHealth] = useState(null);
  const [showSetup, setShowSetup] = useState(false);
  // Every call has a fallback, so a slow or failing resolver never leaves a spinner running forever.
  const loadSettings = () => { setS(null); invoke('getSettings').then(x => { setS(x); setAllow(x.allow.join('\n')); }).catch(() => setS({ failed: true })); };
  const loadFindings = () => { setList(null); invoke('getFindings').then(setList).catch(() => setList(false)); };
  const loadConn = () => { setConn(null); invoke('getConnection').then(c => setConn(c?.error ? { failed: true } : c)).catch(() => setConn({ failed: true })); };
  useEffect(() => { loadSettings(); loadFindings(); invoke('getNetwork').then(setNet).catch(() => setNet(null)); loadConn(); invoke('getHealth').then(setHealth).catch(() => setHealth({ failed: true })); }, []);
  const [err, setErr] = useState(null);
  const [saved, setSaved] = useState(null);
  const [demo, setDemo] = useState(null);
  const tryDemo = async () => { setDemo('busy'); try { setDemo(await invoke('tryDemo')); } catch (e) { setDemo({ ecosystem: 'npm', name: 'f0-errors', version: '3.1.0', decision: 'error', error: 'Forge did not answer in time. Try again in a minute.' }); } };
  const save = async (extra = {}) => { setErr(null); let x; try { x = await invoke('setSettings', { mode: s.mode, allow: allow.split('\n'), autoTicketProject: s.autoTicketProject, publicCheck: s.publicCheck, ...extra }); } catch (e) { setErr('Not saved: Forge did not answer. Try again.'); return; } if (x?.error) { setErr(`Not saved: ${x.error}`); return; } setS(x); setAllow(x.allow.join('\n')); if (x.newKey) setNewKey(x.newKey); setSaved(new Date()); };
  const allowOne = async (f, undo = false) => {
    setErr(null); let r; try { r = await invoke('allowFinding', { ecosystem: f.ecosystem, name: f.name, version: f.version, undo }); } catch (e) { setErr(`Could not ${undo ? 'undo' : 'allow'} ${f.name}@${f.version}: Forge did not answer. Try again.`); return; }
    if (r?.error) { setErr(r.error); return; }
    if (r.allow) { setS(prev => (prev && !prev.failed ? { ...prev, allow: r.allow } : prev)); setAllow(r.allow.join('\n')); setList((list || []).map(x => x === f ? { ...x, allowed: !undo } : x)); }
  };
  // No early return: the page frame, status and tabs show at once; only the Settings tab waits for its data.
  const confirmed = (list || []).filter(f => f.confirmed?.leadHours > 0);
  // True median (mean of the two middle values for an even count), like the feed's.
  const median = (() => { const s = confirmed.map(f => f.confirmed.leadHours).sort((a, b) => a - b), n = s.length; return !n ? null : n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2; })();
  // Distinct pull requests that got a Block (the Block results counter also counts issue checks, Rovo and demo runs).
  const prBlocked = new Set((list || []).filter(f => f.decision === 'block' && !f.allowed).flatMap(f => (f.contexts || []).filter(c => c.kind === 'bitbucket-pr' && c.pr).map(c => c.pr))).size;
  const count = d => (list || []).filter(f => f.decision === d && !f.allowed).length;
  // The merge check has run once a pull request result arrived (new key) or a finding came from a pull request (older installs).
  const prFinding = (list || []).filter(f => (f.contexts || []).some(c => c.kind === 'bitbucket-pr' || c.pr)).sort((a, b) => String(b.firstSeenAt).localeCompare(String(a.firstSeenAt)))[0];
  const linked = !!conn?.linkedAt, ran = !!(conn?.lastPr || prFinding);
  const lastRun = conn?.lastPr || (prFinding ? { at: prFinding.firstSeenAt } : null);
  const setupDone = linked && ran;
  const stepsLeft = [linked, ran].filter(x => !x).length;
  const demoBox = <Box xcss={CARD}><Stack space="space.100">
    <Inline space="space.100" alignBlock="center" spread="space-between">
      <Stack space="space.025"><Text weight="bold">See a real block</Text><Text size="small">Checks npm f0-errors 3.1.0, a real malicious package, exactly the way the merge check would.</Text></Stack>
      <Button appearance="primary" isDisabled={demo === 'busy'} onClick={tryDemo}>{demo === 'busy' ? 'Reading the code…' : 'Run it'}</Button>
    </Inline>
    {demo && demo !== 'busy' ? <Stack space="space.050"><Inline space="space.100" alignBlock="center"><Badge d={demo.decision} /><Text weight="bold">{`${demo.ecosystem}:${demo.name}@${demo.version || ''}`}</Text></Inline><Text>{demo.headline || demo.error || ''}</Text>
      {(demo.verdict?.evidence || []).slice(0, 3).map((e, i) => <Text key={i} size="small"><Strong>{`${e.path}:${e.from}`}</Strong> {e.why}</Text>)}
      {limitNote(demo) ? <Text size="small">{limitNote(demo)}</Text> : null}
      <Text size="small">{`Next step: ${nextStep(demo)}`}</Text></Stack> : null}
  </Stack></Box>;
  const setupSteps = <Stack space="space.100">
    <Step done><Text>First Seen for Jira is installed: issue panel, Rovo agent, MCP server and this page.</Text></Step>
    <Step done={linked}>{linked ? <Text>Bitbucket connected {ago(conn.linkedAt)}{conn.linkedFrom ? ` (workspace ${conn.linkedFrom})` : ''}.</Text>
      : <Text><Link href={BITBUCKET_INSTALL} openNewTab>Install First Seen for Bitbucket</Link> in a team workspace, then paste the connection code from the Settings tab into Bitbucket: Workspace settings &gt; First Seen.</Text>}</Step>
    <Step done={ran}>{ran ? <Text>The merge check runs: {conn?.lastPr ? 'last pull request checked' : 'last finding from a pull request'} {ago(lastRun.at)}{conn?.lastPr?.title ? ` (${conn.lastPr.title})` : ''}.</Text>
      : <Text>Turn on the merge check in Bitbucket: Repository settings &gt; Workflow &gt; Custom merge checks &gt; Add check &gt; "First Seen dependency check", Branch "All branches" (works on free Bitbucket; on Premium also once for every repository under Workspace settings &gt; Custom merge checks). This step ticks itself after the first pull request.</Text>}</Step>
    <Step optional><Text>To lock the merge button (Premium; the free trial is enough): tick Required on the check, and add Workflow &gt; Branch restrictions for your main branch with "Prevent a merge with unresolved merge checks". Both together lock it.</Text></Step>
    <Step done={!!s?.autoTicketProject} optional><Text>Optional: a Jira project for tickets about blocked pull requests{s?.autoTicketProject ? ` (${s.autoTicketProject})` : ' (Settings tab)'}.</Text></Step>
  </Stack>;
  return <Stack space="space.300">
    <Stack space="space.100">
      <Text>First Seen reads the code of every new dependency in your pull requests (npm, PyPI, crates.io, RubyGems, Open VSX, MCP servers, GitHub Actions) and blocks malware, usually before any public advisory exists. Hugging Face models can be checked on any issue (First Seen panel) and in Rovo. <Link href={HELP_URL} openNewTab>Help</Link></Text>
      <Status h={health} />
      {err ? <SectionMessage appearance="error"><Text>{err}</Text></SectionMessage> : null}
    </Stack>
    <Tabs id="first-seen-admin">
      <TabList>
        <Tab>Overview</Tab>
        <Tab>{list ? `Findings (${list.length})` : 'Findings'}</Tab>
        <Tab>Settings</Tab>
        <Tab>Live network</Tab>
        <Tab>Help</Tab>
      </TabList>
      <TabPanel><Box paddingBlock="space.200" xcss={{ width: '100%' }}><Stack space="space.250">
        <Inline space="space.200" shouldWrap>
          <Stat value={list ? prBlocked : list === false ? '–' : '…'} label="pull requests blocked" />
          <Stat value={list ? count('block') : list === false ? '–' : '…'} label="Block results (all checks, incl. demo)" />
          <Stat value={list ? count('warn') : list === false ? '–' : '…'} label="warnings to review" />
          <Stat value={list ? confirmed.length : list === false ? '–' : '…'} label="confirmed later by a public advisory" />
          <Stat value={median != null ? lead(median) : '–'} label="median head start before the advisory" />
        </Inline>
        {conn === null || list === null ? <Inline space="space.100" alignBlock="center"><Spinner size="small" /><Text size="small">Checking setup…</Text></Inline> : setupDone && !showSetup
          ? <Inline space="space.100" alignBlock="center"><Lozenge appearance="success">Setup complete</Lozenge><Text size="small">Jira and Bitbucket are connected and the merge check runs.</Text><Button appearance="subtle" spacing="compact" onClick={() => setShowSetup(true)}>Show steps</Button></Inline>
          : <SectionMessage appearance={setupDone ? 'success' : 'information'} title={setupDone ? 'Setup complete' : `Setup: ${stepsLeft} step${stepsLeft === 1 ? '' : 's'} left`}>{setupSteps}</SectionMessage>}
        {demoBox}
        <Text size="small">Then try it for real: open a pull request whose branch name contains an issue key and add a dependency, or use "Check a package" on any Jira issue.</Text>
      </Stack></Box></TabPanel>
      <TabPanel><Box paddingBlock="space.200" xcss={{ width: '100%' }}><Stack space="space.150">
        <Text size="small">Every Block or Warn from pull requests, the issue panel, Rovo and coding agents. A false positive? "Allow this version" lets exactly that version pass on the next merge attempt; a later hijacked release is still checked.</Text>
        {list === false ? <LoadError what="the findings" retry={loadFindings} /> : !list ? <Spinner /> : <DynamicTable
          head={{ cells: [{ key: 'p', content: 'Package' }, { key: 'd', content: 'Result' }, { key: 'h', content: 'Why' }, { key: 'f', content: 'First seen' }, { key: 'o', content: 'Public advisory' }, { key: 'a', content: '' }] }}
          rows={list.map(f => ({ key: `${f.ecosystem}:${f.name}@${f.version}`, cells: [
            { key: 'p', content: <Text weight="bold">{`${f.ecosystem}:${f.name}@${f.version}`}</Text> },
            { key: 'd', content: <Badge d={f.decision} /> },
            { key: 'h', content: f.headline || '' },
            { key: 'f', content: `${fmt(f.firstSeenAt)}${f.proof?.ots ? ' \u20bf' : ''}` },
            { key: 'o', content: f.confirmed ? (f.confirmed.source === 'hub_takedown' || !(f.confirmed.ids || []).length ? 'Hugging Face takedown' : f.confirmed.leadHours == null ? `${f.confirmed.ids.join(', ')} (date-only advisory)` : `${f.confirmed.ids.join(', ')} (${f.confirmed.leadHours > 0 ? `${lead(f.confirmed.leadHours)} later` : f.confirmed.leadHours === 0 ? 'about the same time' : 'published first'})`) : f.known?.length ? 'already known' : 'none yet' },
            { key: 'a', content: f.allowed ? <Inline space="space.050" alignBlock="center"><Lozenge appearance="success">Allowed</Lozenge><Button appearance="subtle" spacing="compact" onClick={() => allowOne(f, true)}>Undo</Button></Inline>
              : f.decision !== 'pass' && f.version && !f.known?.length && !f.confirmed ? <Button spacing="compact" onClick={() => allowOne(f)}>Allow this version</Button> : '' },
          ] }))}
          rowsPerPage={20} emptyView={<Text>Nothing flagged on this site yet. Run "See a real block" on the Overview tab to see one.</Text>} />}
      </Stack></Box></TabPanel>
      <TabPanel><Box paddingBlock="space.200" xcss={{ width: '100%' }}>{!s ? <Spinner /> : s.failed ? <LoadError what="the First Seen settings" retry={loadSettings} /> : <Stack space="space.300">
        <Stack space="space.100">
          <Heading size="small" id="fs-mode">Merge check mode</Heading>
          <RadioGroup aria-labelledby="fs-mode" name="mode" value={s.mode} onChange={e => { setS({ ...s, mode: e.target.value }); save({ mode: e.target.value }); }} options={[{ label: 'Block the merge on malware', value: 'block' }, { label: 'Only warn with a PR comment', value: 'warn' }]} />
          <Text size="small">Saved as soon as you pick it; the merge check uses it on its next run.</Text>
        </Stack>
        <Stack space="space.100">
          <Heading size="small">Connect Bitbucket</Heading>
          <Text size="small">Install First Seen for Bitbucket, open Workspace settings &gt; First Seen and paste this code. Results then show on the Jira issue (key in the branch name or PR title), in Findings and in the Rovo agent, and the mode and allow list here apply to the merge check.</Text>
          {conn?.failed ? <LoadError what="the connection code" retry={loadConn} /> : conn ? <Stack space="space.100"><Code>{conn.code}</Code>
            <Inline space="space.100" alignBlock="center">{linked ? <Lozenge appearance="success">{`Connected ${ago(conn.linkedAt)}`}</Lozenge> : <Lozenge>Not connected yet</Lozenge>}
              {linked ? null : <Link href={BITBUCKET_INSTALL} openNewTab>Install First Seen for Bitbucket</Link>}
              <Button appearance="subtle" spacing="compact" onClick={async () => setConn(await invoke('rotateConnection'))}>New code (disconnects the old one)</Button></Inline></Stack> : <Spinner />}
        </Stack>
        <Stack space="space.100">
          <Heading size="small">Jira project for tickets</Heading>
          <Text size="small">When the merge check blocks a pull request that names no issue, First Seen opens one ticket here with the evidence, labelled first-seen, so Jira Automation can route it. The Rovo agent and coding agents also file here when nobody names a project. Leave empty to turn off.</Text>
          <Label labelFor="fs-ticket-project">Project key</Label>
          <Inline space="space.100" alignBlock="center"><Box xcss={{ width: '160px' }}><Textfield id="fs-ticket-project" defaultValue={s.autoTicketProject || ''} placeholder="SEC" onChange={e => setS({ ...s, autoTicketProject: e.target.value })} /></Box><Button onClick={() => save()}>Save</Button></Inline>
        </Stack>
        <Stack space="space.100">
          <Heading size="small">Allow list</Heading>
          <Text size="small">For false positives. npm:name@1.2.3 or pypi:name==1.2.3 allows one version (what "Allow this version" writes). npm:internal-tool allows every version.</Text>
          <Label labelFor="fs-allow">Allowed packages, one per line</Label>
          <TextArea id="fs-allow" placeholder="npm:left-pad@1.3.0" value={allow} onChange={e => setAllow(e.target.value)} />
          <Inline space="space.100" alignBlock="center"><Button appearance="primary" onClick={() => save()}>Save allow list</Button>{saved ? <Lozenge appearance="success">{`Saved ${saved.toISOString().slice(11, 16)} UTC`}</Lozenge> : null}</Inline>
        </Stack>
        <Stack space="space.100">
          <Heading size="small" id="fs-public">Public package check</Heading>
          <Text size="small">Lets anyone check one package version through this site's web trigger (GET ?op=check&amp;eco=npm&amp;name=…&amp;version=…), without a key. At most 2,000 checks and 25 AI reviews per day; the rest use the free tiers only.</Text>
          <RadioGroup aria-labelledby="fs-public" name="publicCheck" value={s.publicCheck ? 'on' : 'off'} onChange={e => { setS({ ...s, publicCheck: e.target.value === 'on' }); save({ publicCheck: e.target.value === 'on' }); }} options={[{ label: 'Off', value: 'off' }, { label: 'On (with daily limits)', value: 'on' }]} />
        </Stack>
        <Stack space="space.100">
          <Heading size="small">AI budget and API key</Heading>
          <Text size="small">AI budget today: {String(s.aiLeft ?? '?')} of {String(s.aiCap ?? 400)} model calls left for the whole site (merge check, Jira, Rovo, public check). Past the cap, checks use the static tiers only. The API key is only needed for scripts that call the web trigger.</Text>
          <Inline space="space.100"><Button onClick={() => save({ rotateKey: true })}>{s.hasApiKey ? 'Rotate API key' : 'Create API key'}</Button></Inline>
          {newKey ? <SectionMessage appearance="warning"><Text>New API key for the web trigger (shown once):</Text><Code>{newKey}</Code></SectionMessage> : null}
        </Stack>
      </Stack>}</Box></TabPanel>
      <TabPanel><Box paddingBlock="space.200" xcss={{ width: '100%' }}>
        {net === undefined ? <Spinner /> : !net ? <Text>Network feed not reachable right now. Local checks still work.</Text> : <Stack space="space.200">
          <Text size="small">The First Seen live monitor reads new releases on six registries. What it flags is blocked or warned in every installation, before anyone else has published it.</Text>
          <Inline space="space.200" shouldWrap>
            <Stat value={net.stats?.scanned ?? 0} label={`releases read since ${String(net.stats?.since || '').slice(0, 10)}`} />
            <Stat value={net.stats?.flagged ?? 0} label="flagged as malware" />
            <Stat value={net.stats?.confirmed ?? 0} label="confirmed by a public advisory" />
            <Stat value={net.stats?.medianLeadHoursPublic != null ? lead(net.stats.medianLeadHoursPublic) : '–'} label="median head start before the public advisory" />
            {net.stats?.medianLeadHours != null ? <Stat value={lead(net.stats.medianLeadHours)} label="median head start before OpenSSF analysis" /> : null}
          </Inline>
          <Text size="small">{net.open} flags are not public yet. They are shared as hashes, so nobody is named before confirmation. A flag backed by a hard code fact and a judge verdict blocks provisionally in every installation; if no advisory or public report confirms it within 7 days it drops to a warning. Other open flags only warn. New flags are timestamped (RFC 3161, then Bitcoin) when they are made.</Text>
          {net.revealed?.length ? <DynamicTable head={{ cells: [{ key: 'p', content: 'Package' }, { key: 'f', content: 'Flagged' }, { key: 'o', content: 'Public advisory' }, { key: 'l', content: 'Head start (public / analysis)' }] }}
            rows={net.revealed.map(r => ({ key: `${r.ecosystem}:${r.name}@${r.version}`, cells: [
              { key: 'p', content: `${r.ecosystem}:${r.name}@${r.version}` }, { key: 'f', content: fmt(r.flagged_at) },
              { key: 'o', content: r.confirmed_by && !(r.osv_ids || []).length ? r.confirmed_by : `${(r.osv_ids || []).join(', ')} ${fmt(r.earliest_public)}` },
              { key: 'l', content: r.lead_hours == null && r.lead_hours_public == null ? 'date-only advisory' : (() => { const txt = `${r.lead_hours_public != null ? lead(r.lead_hours_public) : '–'} / ${r.lead_hours != null ? lead(r.lead_hours) : '–'}`; return r.batch ? <Link href={`https://github.com/lb2002/first-seen-ledger/blob/main/${r.batch}`} openNewTab>{txt}</Link> : txt; })() }] }))} rowsPerPage={10} /> : null}
        </Stack>}
      </Box></TabPanel>
      <TabPanel><Box paddingBlock="space.200" xcss={{ width: '100%' }}><Stack space="space.150">
        <Faq />
      </Stack></Box></TabPanel>
    </Tabs>
  </Stack>;
}

ForgeReconciler.render(<React.StrictMode><App /></React.StrictMode>);
