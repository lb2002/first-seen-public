// One vocabulary and one color per decision for every First Seen view (issue panel, admin page; the PR comment and
// Rovo use the same words: Block, Warn, Pass).
import React, { useState } from 'react';
import { Lozenge, Stack, Text, Button, Link, Box } from '@forge/react';

// Customer help page: what each result means, how to allow a false positive, outages, limits.
export const HELP_URL = 'https://github.com/lb2002/first-seen-public/blob/main/docs/HELP.md';
export const TONE = { block: 'removed', warn: 'moved', pass: 'success', pending: 'inprogress', error: 'default' };
export const WORD = { block: 'Block', warn: 'Warn', pass: 'Pass', pending: 'Checking', error: 'Check failed' };
export const Badge = ({ d }) => <Lozenge appearance={TONE[d] || 'default'} isBold={d === 'block'}>{WORD[d] || String(d || '')}</Lozenge>;

/** The one next step for a single package result. */
export function nextStep(r) {
  if (!r) return '';
  if (r.missingPackage) return `Check the spelling. If ${r.name || 'it'} is your own internal package, make sure your installer only reads it from your private registry: anyone can publish this name on the public registry and an installer could pick that up (dependency confusion).`;
  if (r.missingVersion) return `Check the version in your manifest.${r.missingVersion.latest ? ` The latest release is ${r.missingVersion.latest}; check that one before you add it.` : ''}`;
  if (r.decision === 'block') return 'Do not install it. Remove it from the manifest and lockfile; if it was already installed somewhere, rotate the secrets that machine can reach.';
  if (r.decision === 'warn') return 'Read the cited lines before you add it. If this is a false positive, a Jira admin allows this exact version on the First Seen admin page.';
  if (r.decision === 'pass') return 'Nothing malicious found in this version. Pin exactly this version.';
  if (r.decision === 'pending') return 'The deep check is still running. Check again in a minute; the result is cached.';
  if (r.decision === 'error') return 'Nothing was decided. Try again in a minute.';
  return '';
}

/** Where the finding stands publicly, in one short sentence. */
export function publicNote(r) {
  if (r.blind) return 'Blind check: advisories and the First Seen network were ignored; this verdict comes from the code alone.';
  if (r.missingVersion) return 'Nothing to analyse: this exact version is not on the registry.';
  if (r.missingPackage) return 'Nothing to analyse: no package with this name is on the public registry.';
  if (r.known?.length) return `Already public: ${r.known.map(k => k.id).join(', ')}.`;
  if (r.removedByRegistry) return 'Already removed by the registry.';
  if (r.network?.reported && (r.decision === 'block' || r.decision === 'warn')) return `Not in any public advisory yet. The First Seen live monitor flagged it and reported it publicly (${r.network.reported}).`;
  if (r.network && r.decision === 'block') return 'Not in any public advisory yet. Provisionally blocked by the First Seen live monitor: a hard code fact and a judge agree. Released if the flag is withdrawn; a warning after 7 days without confirmation.';
  if (r.network && r.decision === 'warn') return 'Not in any public advisory yet. The First Seen live monitor flagged this version; nobody has confirmed it yet.';
  if (r.decision === 'block' || r.decision === 'warn') return 'Not in any public advisory yet. First Seen found it by reading the code.';
  return '';
}

/** When part of the check was missing (AI budget, OSV, archive): what that means, in one sentence. */
export function limitNote(r) {
  if (!r?.incomplete) return '';
  if (r.incomplete === 'ai') return 'The AI review was not available (daily AI budget used up, or the model did not answer), so this result comes from the code rules alone. It is checked again with AI after 15 minutes.';
  if (r.incomplete === 'osv') return 'The advisory database (OSV) did not answer, so known advisories were not checked; the code was still read. Checked again after 15 minutes.';
  if (r.incomplete === 'archive') return 'The package archive could not be downloaded, so the code was not read. Checked again after 15 minutes.';
  return 'Part of the check did not finish. Checked again after 15 minutes.';
}

/** A resolver call that failed: plain words and a retry button instead of a spinner that never stops. */
export const LoadError = ({ what, retry }) => <Stack space="space.050">
  <Text size="small">{`Could not load ${what}. Forge or the network did not answer.`}</Text>
  {retry ? <Button appearance="link" spacing="none" onClick={retry}>Try again</Button> : null}
</Stack>;

// In-app answers to the questions customers ask first. Same facts as docs/HELP.md and SECURITY.md.
export const FAQ = [
  ['Why was this blocked?', 'First Seen read the package code and found something malicious, such as stealing secrets, running a downloaded payload or opening a backdoor, or the version is listed as malware in a public advisory. The result quotes the exact lines. On Bitbucket the merge button locks where the First Seen check is set to Required and a branch restriction turns on "Prevent a merge with unresolved merge checks" (Premium; the free trial is enough). Otherwise the check fails and the pull request gets a comment. A version with no public advisory can also be blocked provisionally by the First Seen live monitor for up to 7 days.'],
  ['What does Warn mean?', 'Something is unusual but not clearly malicious: a risky install hook, a version the registry does not have, or a release the First Seen live monitor flagged that no public advisory confirms yet. A warning never blocks a merge. Read the cited lines before you merge.'],
  ['How do I allow a version?', 'A Jira admin opens Settings > Apps > First Seen > Findings and clicks "Allow this version", or adds it to the Allow list on the Settings tab, for example npm:left-pad@1.3.0 or pypi:requests==2.32.3. Only that exact version is allowed. Press Merge or push again and the check re-runs.'],
  ['Why does it say Checking or Check failed?', 'Checking: a big change is still being read in the background; the result is stored within about a minute; reload the issue to see it. Check failed: a registry or service did not answer for one package. That package does not block, and it is checked again on the next push. Only if the whole merge check cannot finish (or a pull request is too big to list), block mode holds the merge until a retry works.'],
  ['What data leaves my site?', 'Only package names and versions, sent to the public registries and OSV, and the app downloads the public package archives to read them. Your source code, issues and user data stay in Atlassian. Results and settings are stored in Forge storage on your site. AI checks use Atlassian Forge LLM and only see the public package code.'],
];

export function Faq() {
  const [open, setOpen] = useState(-1);
  return <Stack space="space.050">
    {FAQ.map(([q, a], i) => <Box key={i}>
      <Button appearance="link" spacing="none" onClick={() => setOpen(open === i ? -1 : i)}>{`${open === i ? '\u25be' : '\u25b8'} ${q}`}</Button>
      {open === i ? <Box paddingInlineStart="space.200" paddingBlockStart="space.050"><Text size="small">{a}</Text></Box> : null}
    </Box>)}
    <Text size="small"><Link href={HELP_URL} openNewTab>Full help page</Link></Text>
  </Stack>;
}
