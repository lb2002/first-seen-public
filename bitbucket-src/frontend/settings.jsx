import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Box, Link, Stack, Inline, Text, Strong, Heading, Button, Textfield, TextArea, RadioGroup, SectionMessage, Spinner, Lozenge, Label } from '@forge/react';
import { invoke } from '@forge/bridge';

const WORD = { block: 'Block', warn: 'Warn', pass: 'Pass', pending: 'Checking', error: 'Check failed' };
const LOOK = { block: 'removed', warn: 'moved', pass: 'success', pending: 'inprogress', error: 'default' };
// The merge check message without its 'First Seen: Block' prefix and 'Next step' tail (the PR comment has those).
const reason = m => String(m || '').replace(/^First Seen: (Block|Warn|Pass|Checking|Check failed)\.? ?/, '').replace(/ Next step:.*$/, '').slice(0, 300);
const CARD = { borderColor: 'color.border', borderStyle: 'solid', borderWidth: 'border.width', borderRadius: 'border.radius', padding: 'space.200' };
const HELP_URL = 'https://github.com/lb2002/first-seen-public/blob/main/docs/HELP.md';
const JIRA_INSTALL = 'https://developer.atlassian.com/console/install/40876ed7-60aa-4523-b5e8-397bf15fd809?signature=AYABeFd4uvzpOtXTve5fFoKjddkAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBlTijy%2F3EwsWVvsLwzrNB%2FgAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDLNYRnQAbD%2B%2Fx%2B2dMgIBEIA7rjzYxLRwcmCJE6eFL3qOlHuNSqeLeC9viHhV8SBnfeZzc3c7yAdY4Lcce6N5VIQaVOAZtYNTdVojkDcAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgH4hIOGsKIeHTp72TmTiJhzAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMseqT96KXPI7vAPq7AgEQgDt2pVJFTtwbwW%2FnyRLnlKnWERaTiYJLhDvYoqDEn16Y6AGQwiEzRJbIKUngTuCIDlgr8vljDljGm3ao%2BQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAc8G0CFmN%2FFvsXvdJeLigZkAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAztFolamSoQEu3gWb4CARCAO3X3JSMnaMNMmfCsLy%2F4T0xlhsAYkkUa1KixJvKHXfontJsEWZSBJWMF26m0Q%2BZl9VqXpv2KXat4BOE6AgAAAAAMAAAQAAAAAAAAAAAAAAAAADwYonh5EUG6WZ3WUAvoKo3%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJbEp6jWjgmp4GyxIgrASo1XRuEzSrGdW4ZJj1wOi1ChKnMR0w7I3lFiovO1sSEoxkVhZ%2BR4qul4%2FCTlS%2B1mDk2XRA%3D&product=jira';

function App() {
  const [s, setS] = useState(null);
  const [code, setCode] = useState('');
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [allow, setAllow] = useState('');
  const [saved, setSaved] = useState(false);
  const [ws, setWs] = useState(null); // workspace uuid, for a direct link to its Custom merge checks page
  const [demo, setDemo] = useState(null);
  const tryDemo = async () => { setDemo('busy'); try { setDemo(await invoke('tryDemo')); } catch (e) { setDemo({ decision: 'error', label: 'npm:f0-errors@3.1.0', headline: 'Forge did not answer in time. Try again in a minute.', evidence: [] }); } };
  // A failing resolver shows a retry, never a spinner that runs forever.
  const load = () => { setS(null); invoke('getState').then(x => { setS(x); setWs(x.workspace || null); setAllow((x.allow || []).join('\n')); }).catch(() => setS({ failed: true })); };
  useEffect(() => { load(); }, []);
  // Returns true when the change was saved.
  const act = async (name, payload) => {
    setBusy(true); setErr(null); let r;
    try { r = await invoke(name, payload); } catch (e) { r = { error: 'Not saved: Forge did not answer. Try again.' }; }
    setBusy(false);
    if (r.error) { setErr(r.error); return false; }
    setS(r); setCode(''); return true;
  };
  // Static parts render at once; only the parts that need stored state wait for getState (a cold Forge function can take seconds).
  const loading = !s, failed = !!s?.failed;
  const st = s && !failed ? s : { recent: [], allow: [] };
  const wait = <Inline space="space.100" alignBlock="center"><Spinner size="small" /><Text size="small">Loading…</Text></Inline>;
  return <Stack space="space.300">
    <Text>The First Seen merge check reads the code of every new npm, PyPI, crates.io, RubyGems, Open VSX, MCP server and GitHub Actions dependency in a pull request and blocks malware, usually before any public advisory exists. <Link href={HELP_URL} openNewTab>Help</Link></Text>
    {loading ? null : failed ? <Inline space="space.100" alignBlock="center"><Text size="small">Could not load the saved settings and recent checks. Forge or the network did not answer.</Text><Button appearance="link" spacing="none" onClick={load}>Try again</Button></Inline> : st.recent?.length ? <Inline space="space.100" alignBlock="center"><Lozenge appearance="success">Merge check is running</Lozenge><Text size="small">{`Last pull request checked ${String(st.recent[0].at).slice(0, 16).replace('T', ' ')} UTC.`}</Text></Inline>
      : <SectionMessage appearance="information" title="Turn on the merge check">
        <Stack space="space.050">
          <Text>1. In each repository: Repository settings &gt; Workflow &gt; Custom merge checks, next to First Seen for Bitbucket press Add check &gt; "First Seen dependency check", Branch "All branches", Save. Works on free Bitbucket.</Text>
          <Text>2. On Premium, once for every repository instead: {ws ? <Link href={`https://bitbucket.org/${encodeURIComponent(ws)}/workspace/settings/merge-checks`} openNewTab>Workspace settings &gt; Custom merge checks</Link> : 'Workspace settings > Custom merge checks'} (greyed out on free).</Text>
          <Text>3. Optional, to lock the merge button (Premium only; the trial is enough; on free a failed check does not stop the merge): tick Required, and add Workflow &gt; Branch restrictions for your main branch with "Prevent a merge with unresolved merge checks".</Text>
        </Stack>
      </SectionMessage>}
    <Box xcss={CARD}><Stack space="space.100">
      <Inline space="space.100" alignBlock="center" spread="space-between">
        <Stack space="space.025"><Text weight="bold">See a real block</Text><Text size="small">Runs the merge check on a package.json that adds npm f0-errors 3.1.0, a real malicious package.</Text></Stack>
        <Button appearance="primary" isDisabled={demo === 'busy'} onClick={tryDemo}>{demo === 'busy' ? 'Reading the code…' : 'Run it'}</Button>
      </Inline>
      {demo && demo !== 'busy' ? <Stack space="space.050">
        <Inline space="space.100" alignBlock="center"><Lozenge appearance={LOOK[demo.decision] || 'default'} isBold>{WORD[demo.decision] || demo.decision}</Lozenge><Text weight="bold">{demo.label}</Text></Inline>
        <Text>{demo.headline}</Text>
        {demo.incomplete === 'ai' ? <Text size="small">The AI review was not available (daily AI budget used up, or the model did not answer), so this result comes from the code rules alone.</Text> : null}
        {(demo.evidence || []).map((e, k) => <Text key={k} size="small"><Strong>{`${e.path}:${e.from}`}</Strong> {e.why}</Text>)}
      </Stack> : null}
    </Stack></Box>
    <Heading size="small">Recent pull request checks</Heading>
    {loading ? wait : st.recent?.length ? <Stack space="space.100">{st.recent.map(r => <Box key={`${r.repo}#${r.pr}`} xcss={{ ...CARD, padding: 'space.150' }}><Stack space="space.050">
      <Inline space="space.100" alignBlock="center">
        <Lozenge appearance={LOOK[r.decision] || 'default'} isBold maxWidth="none">{WORD[r.decision] || r.decision}</Lozenge>
        {r.url ? <Link href={r.url} openNewTab>{`${r.repo} #${r.pr}`}</Link> : <Text>{`${r.repo} #${r.pr}`}</Text>}
        <Text size="small">{`${String(r.at).slice(0, 16).replace('T', ' ')} UTC`}</Text>
      </Inline>
      <Text size="small">{reason(r.message)}</Text>
    </Stack></Box>)}</Stack>
      : <SectionMessage appearance="information"><Text>No pull request checked yet. Open or update a pull request that changes package.json, a lockfile, requirements.txt or a workflow. If it does not appear here within a minute, the check is not enabled in that repository: Repository settings &gt; Workflow &gt; Custom merge checks &gt; Add check &gt; "First Seen dependency check".</Text></SectionMessage>}
    <Heading size="small">Jira connection</Heading>
    {loading ? wait : failed ? <Text size="small">Not loaded (see above).</Text> : st.connected ? <Stack space="space.100">
      <Inline space="space.100" alignBlock="center"><Lozenge appearance="success" isBold>Connected</Lozenge><Text>since {String(st.connectedAt).slice(0, 16).replace('T', ' ')} UTC</Text></Inline>
      <Text>Pull request results appear on the Jira issue whose key is in the branch name or PR title, in the admin page findings and in the Rovo agent. The mode and allow list below come from the Jira admin page.</Text>
      {st.worker ? <Text size="small">Background checks: {String(st.worker.count)} done, last {String(st.worker.at).slice(0, 16).replace('T', ' ')} UTC ({st.worker.pkg}: {st.worker.decision || '?'}, sent to Jira: {st.worker.jira})</Text> : null}
      <Button appearance="subtle" isDisabled={busy} onClick={() => act('disconnect')}>Disconnect</Button>
    </Stack> : <Stack space="space.100">
      <Text>Optional: shows pull request results on Jira issues, in the Rovo agent and on one admin page. <Link href={JIRA_INSTALL} openNewTab>Install First Seen for Jira</Link>, open Settings &gt; Apps &gt; First Seen, copy the code under "Connect Bitbucket" and paste it here.</Text>
      <Label labelFor="fs-code">Connection code from Jira</Label>
      <Inline space="space.100" alignBlock="end">
        <Textfield id="fs-code" placeholder="fs1.…" value={code} onChange={e => setCode(e.target.value)} />
        <Button appearance="primary" isDisabled={!code || busy} onClick={() => act('connect', { code })}>Connect</Button>
      </Inline>
    </Stack>}
    {err ? <SectionMessage appearance="error"><Text>{err}</Text></SectionMessage> : null}
    <Heading size="small" id="fs-mode">Merge check mode</Heading>
    {st.connected ? <Text>{`Mode: ${st.mode === 'warn' ? 'Only warn with a PR comment' : 'Block the merge on malware'}. Change it in Jira: Settings > Apps > First Seen > Settings.`}</Text> : <RadioGroup aria-labelledby="fs-mode" name="mode" value={st.mode} isDisabled={loading || failed || st.connected || busy} onChange={e => act('setMode', { mode: e.target.value })} options={[{ label: 'Block the merge on malware', value: 'block' }, { label: 'Only warn with a PR comment', value: 'warn' }]} />}
    <Text size="small">Locking the merge button needs Premium (the trial is enough): the check set to Required plus a branch restriction with "Prevent a merge with unresolved merge checks". On other plans First Seen still runs, comments and shows a failed check.</Text>
    <Heading size="small">Allow list</Heading>
    {loading ? wait : failed ? <Text size="small">Not loaded (see above).</Text> : st.connected ? <Text size="small">{st.allow?.length ? `From Jira: ${st.allow.join(', ')}` : 'Empty. Manage it on the First Seen admin page in Jira (one click per finding).'}</Text> : <Stack space="space.100">
      <Text size="small">For false positives. One per line: npm:name@1.2.3 or pypi:name==1.2.3 allows one version (recommended: a later hijacked release is still checked), npm:name allows every version.</Text>
      <Label labelFor="fs-allow">Allowed packages, one per line</Label>
      <TextArea id="fs-allow" placeholder="npm:left-pad@1.3.0" value={allow} onChange={e => { setAllow(e.target.value); setSaved(false); }} />
      <Inline space="space.100" alignBlock="center"><Button isDisabled={busy} onClick={async () => { if (await act('setAllow', { allow: allow.split('\n') })) setSaved(true); }}>Save allow list</Button>{saved ? <Lozenge appearance="success">Saved</Lozenge> : null}</Inline>
      {saved && st.ignoredCount ? <SectionMessage appearance="warning"><Text>{`${st.ignoredCount} line${st.ignoredCount === 1 ? ' was' : 's were'} not saved because ${st.ignoredCount === 1 ? 'it is' : 'they are'} not a package entry: ${(st.ignored || []).join(', ')}. Use npm:name@1.2.3 or pypi:name==1.2.3.`}</Text></SectionMessage> : null}
    </Stack>}
  </Stack>;
}

ForgeReconciler.render(<React.StrictMode><App /></React.StrictMode>);
