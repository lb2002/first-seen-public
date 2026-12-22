// GitHub Actions `uses:` references: third-party code that runs with repository secrets.
// Known compromised releases (public incidents). Tags were repointed to malicious commits.
export const KNOWN_BAD = [
  { ref: /^tj-actions\/changed-files@/, why: 'tj-actions/changed-files tags were repointed to a secret-dumping commit (CVE-2025-30066)' },
  { ref: /^reviewdog\/action-setup@v1$/, why: 'reviewdog/action-setup v1 was compromised (CVE-2025-30154)' },
  { ref: /^tj-actions\/eslint-changed-files@/, why: 'depends on the compromised tj-actions/changed-files' },
];
const TRUSTED_OWNERS = new Set(['actions', 'github', 'docker', 'aws-actions', 'azure', 'google-github-actions', 'hashicorp']);
const POPULAR_OWNERS = ['actions', 'docker', 'github', 'azure', 'hashicorp', 'peaceiris', 'softprops', 'codecov', 'aws-actions', 'pnpm', 'astral-sh', 'pypa'];

function lev(a, b) { const d = Array.from({ length: a.length + 1 }, (_, i) => [i]); for (let j = 1; j <= b.length; j++) d[0][j] = j; for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[a.length][b.length]; }

export function actionRefs(text) {
  const out = [];
  const lines = (text || '').split('\n');
  lines.forEach((line, i) => {
    const m = /^\s*-?\s*uses:\s*['"]?([^'"\s#]+)['"]?/.exec(line);
    if (!m || m[1].startsWith('./') || m[1].startsWith('docker://')) return;
    const ref = m[1]; const [repo, version = ''] = ref.split('@'); const owner = repo.split('/')[0];
    const issues = [];
    for (const k of KNOWN_BAD) if (k.ref.test(ref)) issues.push({ severity: 'block', why: k.why });
    const pinned = /^[0-9a-f]{40}$/.test(version);
    if (!pinned && !TRUSTED_OWNERS.has(owner)) issues.push({ severity: 'warn', why: 'third-party action pinned to a movable tag, not a commit SHA' });
    const near = POPULAR_OWNERS.find(o => o !== owner && lev(o, owner) === 1);
    if (near) issues.push({ severity: 'block', why: `owner "${owner}" looks like "${near}"` });
    out.push({ ref, line: i + 1, pinned, issues });
  });
  return out;
}
