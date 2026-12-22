import test from 'node:test';
import assert from 'node:assert/strict';
import { NameIndex, lev } from '../../monitor/neighbors.mjs';

test('campaign siblings: near names of known malware are found, unrelated and identical names are not', () => {
  const ix = new NameIndex();
  for (const n of ['trondec', 'tronsev', 'pyhrev99', 'Some_Pkg']) ix.add('pypi', n);
  ix.add('npm', 'velnori');
  assert.equal(ix.neighbor('pypi', 'tronspec'), 'trondec');
  assert.equal(ix.neighbor('pypi', 'pyhrev100'), 'pyhrev99');
  assert.equal(ix.neighbor('pypi', 'some-pkgs'), 'some-pkg', 'PyPI names normalised');
  assert.equal(ix.neighbor('pypi', 'trondec'), null, 'same name is not a sibling');
  assert.equal(ix.neighbor('pypi', 'requests'), null);
  assert.equal(ix.neighbor('npm', 'velnor'), 'velnori');
  assert.equal(ix.neighbor('npm', 'vel'), null, 'too short');
  assert.equal(ix.neighbor('pypi', 'pyhrev200'), 'pyhrev99', 'numbered campaign: other number, same stem');
  ix.add('rubygems', 'lambfetchx548811');
  assert.equal(ix.neighbor('rubygems', 'lambfetchx550961'), 'lambfetchx548811');
  assert.equal(ix.neighbor('pypi', 'pyhrev'), null, 'bare stem is not a numbered sibling');
  assert.equal(lev('kitten', 'sitting', 3), 3);
});
