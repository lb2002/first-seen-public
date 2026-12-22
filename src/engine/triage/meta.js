// Stage 0: registry metadata only (ported from Gatekeeper's meta.py).
import { typosquatTarget, POPULAR, popularKey, vsxImpersonation } from './typosquat.js';

const SYSTEM_COMMANDS = new Set(['npm', 'npx', 'node', 'git', 'sh', 'bash', 'cmd', 'powershell', 'pwsh', 'curl', 'wget', 'python', 'pip', 'sudo', 'ls', 'cd', 'yarn', 'pnpm']);
const H = 3600e3;

export function scoreMeta(info, now = new Date(), opts = {}) {
  const s = { score: 0, reasons: [] };
  const add = (p, r) => { s.score += p; s.reasons.push(r); };
  const popular = POPULAR[info.ecosystem]?.has(popularKey(info.ecosystem, info.name));
  if (info.installScripts?.length) add(3, `install hook: ${info.installScripts.join(',')}`);
  if (info.gypfile) add(2, 'native build hook (gypfile)');
  if (popular && info.installHookAdded) add(6, 'install hook newly added to a popular package');
  if (popular && info.previousVersion) {
    if (info.publisher && info.previousPublisher && info.publisher !== info.previousPublisher) add(3, `publisher changed ${info.previousPublisher} -> ${info.publisher}`);
    if (info.previousMaintainers?.length && info.maintainers?.some(m => !info.previousMaintainers.includes(m))) add(3, 'new maintainer on a popular package');
  }
  if (info.createdAt && now - info.createdAt <= 72 * H) add(1, 'package created in the last 72h');
  if (info.reRegistered) add(4, `name was deleted and registered again: ${info.reRegistered.count} older release(s) since ${String(info.reRegistered.since).slice(0, 10)} are gone (last ${info.reRegistered.last})`);
  const t = typosquatTarget(info.name, info.ecosystem);
  // A name that has been in use for a year with 20+ releases is a project of its own (cline vs clone), not a typosquat.
  const settled = (info.versionCount ?? 0) >= 20 && info.createdAt && now - info.createdAt > 365 * 24 * H;
  if (t && !settled) add(3, `name resembles popular package '${t}'`);
  const shadow = (info.bin || []).filter(b => SYSTEM_COMMANDS.has(b));
  if (shadow.length) add(3, `bin shadows system command: ${shadow.join(',')}`);
  if (!info.hasRepository) add(1, 'no repository link');
  // 99.x / 9999.x on a package with few versions; calendar versions (2026.14.0) and long-lived majors (svelte 110.x) are not the pattern
  const major = Number(/^(\d+)\./.exec(info.version || '')?.[1] ?? 0);
  if (major >= 99 && !(major >= 2000 && major <= 2099) && (info.versionCount ?? 1) <= 5) add(4, 'very high version number (dependency-confusion pattern)');
  if (info.takenDown && !opts.evalMode) add(9, info.takenDownBy ? `${info.takenDownBy} disabled this repository` : 'npm replaced this package with a security holder');
  if (info.ecosystem === 'pypi' && info.sdistOnly) add(1, 'source-only release (setup.py runs at install)');
  if (info.ecosystem === 'huggingface') {
    if (info.remoteCode) add(2, 'model runs its own Python code (trust_remote_code / auto_map)');
    if (info.pickleFiles?.length && !info.safetensors) add(2, `weights only as pickle (${info.pickleFiles.length} file(s)), no safetensors`);
    if (info.gated && info.pickleFiles?.length) add(1, 'gated model: pickle weights need an account and were not checked');
  }
  if (info.ecosystem === 'openvsx' && info.verified === false) add(1, 'publisher namespace not verified on Open VSX');
  const imp = info.ecosystem === 'openvsx' && !t ? vsxImpersonation(info.name, info.displayName) : null;
  if (imp) add(4, `extension borrows the name of ${imp}`);
  if (info.ecosystem === 'openvsx' && info.cloneOf) add(4, /repository forked\)$/.test(info.cloneOf)
    ? `carries the name of ${info.cloneOf.replace(/, repository forked\)$/, ')')} and links a fork of its source repository, published by another namespace (copy of a popular extension)`
    : `links the source repository of ${info.cloneOf} (or of its publisher) but is published by another namespace (copy of a popular extension)`);
  // a release after 2+ years of silence (SleeperGem hijacks: Dendreo 1.1.3 after 2020, fastlane plugin 0.3.2 after 2019)
  if (info.ecosystem === 'rubygems' && (info.dormantDays ?? 0) >= 730) add(2, `first release after ${Math.floor(info.dormantDays / 365)} years without one (dormant gem revived)`);
  if ((info.ecosystem === 'crates' || info.ecosystem === 'rubygems') && info.yanked) add(1, 'version was yanked by its publisher');
  return s;
}
