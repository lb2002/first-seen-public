#!/usr/bin/env python3
"""Fetch and unpack the malware samples listed in test/backtest/malicious-cases.json (DataDog
malicious-software-packages-dataset) for scripts/backtest.mjs. Nothing is executed: archives are only unpacked.

  python3 -I scripts/datadog-extract.py test/backtest/malicious-cases.json WORKDIR [--per N]
  -> WORKDIR/dd (sparse git clone), WORKDIR/x/<eco>/<id>/ (files), WORKDIR/cases.json (cases with dir)
"""
import io, json, os, random, re, subprocess, sys, tarfile, zipfile, collections

cases_file, work = sys.argv[1], os.path.abspath(sys.argv[2])
per = int(sys.argv[sys.argv.index('--per') + 1]) if '--per' in sys.argv else None
cases = json.load(open(cases_file))
if per:  # same stratification idea as backtest.mjs --per: a fixed-seed sample per ecosystem/kind
    random.seed(42); g = collections.defaultdict(list)
    for c in cases: g[(c['ecosystem'], c['kind'])].append(c)
    cases = [c for k in sorted(g) for c in random.sample(g[k], min(per, len(g[k])))]
os.makedirs(work, exist_ok=True)
dd = os.path.join(work, 'dd')
if not os.path.isdir(dd):
    subprocess.run(['git', 'clone', '-q', '--depth', '1', '--filter=blob:none', '--sparse',
                    'https://github.com/DataDog/malicious-software-packages-dataset.git', dd], check=True)
paths = ['/samples/' + c['sample'] for c in cases]
subprocess.run(['git', '-C', dd, 'sparse-checkout', 'set', '--no-cone', *paths], check=True)

LIMIT = 64_000_000  # same as backtest.mjs loadDir: large single-file payloads (amazon-q: 21 MB) must survive
ARCH = ('.zip', '.whl', '.tar.gz', '.tgz')
def entries(z):
    out = {}
    for i in z.infolist():
        if i.is_dir() or (i.file_size > LIMIT and not i.filename.endswith(ARCH)): continue
        try: out[i.filename] = z.read(i, pwd=b'infected')
        except Exception: pass
    for k, v in list(out.items()):  # nested archives (some PyPI samples are a zip around the sdist/wheel)
        try:
            if k.endswith(('.tar.gz', '.tgz')):
                t = tarfile.open(fileobj=io.BytesIO(v))
                for m in t.getmembers():
                    if m.isfile() and m.size < LIMIT: out[k + '!/' + m.name] = t.extractfile(m).read()
                del out[k]
            elif k.endswith(('.whl', '.zip')):
                zz = zipfile.ZipFile(io.BytesIO(v))
                for i in zz.infolist():
                    if not i.is_dir() and i.file_size < LIMIT: out[k + '!/' + i.filename] = zz.read(i)
                del out[k]
        except Exception: pass
    return {undouble(k): v for k, v in out.items()}
def undouble(k):
    """Newer DataDog zips store every file under a directory named after its own path
    (tmp/x/pkg/pkg/core.py/pkg/core.py, ~24% of the 2025/26 PyPI samples). Unpacked as is, no file sits where Python would
    import it from, so __init__/install-time rules never fire (a measurement artifact, not a detection miss)."""
    parts = k.split('/')
    for n in range(len(parts) // 2, 0, -1):
        if parts[-n:] == parts[-2 * n:-n]: return '/'.join(parts[:-n])
    return k
def norm(x): return re.sub(r'[-_.]+', '-', str(x or '')).lower()
def root_of(eco, ents, name='', version=''):
    """Pick the package's own root. Some samples hold a whole temp tree (cloud-datasets 9.9.9: 2,355 entries with a
    repo copy above cloud_datasets-9.9.9/), so the shallowest manifest is not always the package: prefer the dir named
    <name>-<version>, then one whose manifest names the package, then sdist roots (PKG-INFO + setup.py/pyproject)."""
    keys = list(ents)
    want = norm(name.split('/')[-1]) + '-' + norm(version)
    def dirname_hit(r): return norm(r.rstrip('/').rsplit('/', 1)[-1].split('!/')[-1]) == want
    if eco == 'npm':
        c = [k[:-len('package.json')] for k in keys if k.endswith('package.json') and 'node_modules' not in k and (k == 'package.json' or k.endswith('/package.json'))]
        def score(r):
            try: m = json.loads(ents[r + 'package.json'])
            except Exception: m = {}
            return (-(m.get('name') == name) * 2 - (m.get('version') == version), r.count('/'))
        return sorted(c, key=score)[0] if c else ''
    if eco == 'pypi':
        rs = {}
        for k in keys:
            b = os.path.basename(k)
            if '.dist-info/' in k:
                pre = k[:k.index('.dist-info/')]; r = pre.rsplit('/', 1)[0] + '/' if '/' in pre else ''
                rs.setdefault(r, set()).add('dist-info:' + norm(pre.rsplit('/', 1)[-1]))
            elif b in ('setup.py', 'PKG-INFO', 'pyproject.toml', 'setup.cfg'): rs.setdefault(k[:-len(b)], set()).add(b)
        def score(r):
            f = rs[r]
            own_wheel = any(x.startswith('dist-info:' + norm(name.split('/')[-1]) + '-') for x in f)
            sdist = 'PKG-INFO' in f and ('setup.py' in f or 'pyproject.toml' in f)
            return (-(dirname_hit(r) * 4 + own_wheel * 3 + sdist * 2), r.count('/'))
        return sorted(rs, key=score)[0] if rs else ''
    return ''
out = []
for n, c in enumerate(cases):
    src = os.path.join(dd, 'samples', c['sample'])
    eco_dir = {'openvsx': 'ide_extensions'}.get(c['ecosystem'], c['ecosystem'])
    base = os.path.join(work, 'x', eco_dir, f'{n:04d}')
    try:
        ents = entries(zipfile.ZipFile(src))
        root = root_of(c['ecosystem'], ents, c.get('name', ''), c.get('version', ''))
        cnt = 0
        for k, v in ents.items():
            if root and not k.startswith(root): continue
            rel = os.path.normpath(k[len(root):]).lstrip('/')
            if not rel or rel.startswith('..'): continue
            p = os.path.join(base, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, 'wb').write(v); cnt += 1
        out.append({**c, 'dir': base, 'files': cnt})
    except Exception as e:
        print('skip', c['sample'], e, file=sys.stderr)
json.dump(out, open(os.path.join(work, 'cases.json'), 'w'))
print(len(out), 'cases ->', os.path.join(work, 'cases.json'))
