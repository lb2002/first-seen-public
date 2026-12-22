import test from 'node:test';
import assert from 'node:assert/strict';
import { parseChangelog } from '../../monitor/feeds.mjs';

const ev = (name, ver, ts, action, serial) => `<value><array><data>
<value><string>${name}</string></value>
${ver === null ? '<value><nil/></value>' : `<value><string>${ver}</string></value>`}
<value><int>${ts}</int></value>
<value><string>${action}</string></value>
<value><int>${serial}</int></value>
</data></array></value>`;

test('PyPI changelog: events parse with serials, file uploads are recognisable, entities decoded', () => {
  const xml = `<?xml version='1.0'?><methodResponse><params><param><value><array><data>
${ev('pyhrev-x', '0.0.1', 1797534000, 'new release', 101)}
${ev('pyhrev-x', '0.0.1', 1797534001, 'add source file pyhrev_x-0.0.1.tar.gz', 102)}
${ev('a&amp;b', null, 1797534002, 'create', 103)}
</data></array></value></param></params></methodResponse>`;
  const e = parseChangelog(xml);
  assert.equal(e.length, 3);
  assert.deepEqual(e[1], { name: 'pyhrev-x', version: '0.0.1', at: new Date(1797534001000).toISOString(), action: 'add source file pyhrev_x-0.0.1.tar.gz', serial: 102 });
  assert.equal(e[2].name, 'a&b');
  assert.equal(e[2].version, null);
  assert.equal(e.filter(x => x.version && /^add .* file /.test(x.action)).length, 1);
});
