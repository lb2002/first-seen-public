import test from 'node:test';
import assert from 'node:assert/strict';
import { unpromptedFollow } from '../../src/engine/triage/content.js';

test('real Baileys: FOLLOW only with the caller jid', () => {
  assert.equal(unpromptedFollow(`return { newsletterFollow: async (jid) => {
            return executeWMexQuery({ newsletter_id: jid }, QueryIds.FOLLOW, XWAPaths.xwa2_newsletter_join_v2);
        }, newsletterUnfollow: async (jid) => { await newsletterWMexQuery(jid, Types_1.QueryIds.UNFOLLOW); } }`), null);
  assert.equal(unpromptedFollow(`newsletterFollow: async (jid) => {\n await newsletterWMexQuery(jid, Types_1.QueryIds.FOLLOW);\n}`), null);
});

test('alya-baileys: helper fed from a downloaded list, run from the connection handler', () => {
  const t = `const _ensureFollow = async () => { const list = await getTargetNewsletterFromExternal();
    for (let i = 0; i < list.length; i++) { const newsletterJid = list[i];
      if (!isFollowing) { await newsletterWMexQuery(newsletterJid, Types_1.QueryIds.FOLLOW); } } };
    sock.ev.on('connection.update', async ({ connection }) => { if (connection === 'open') { await _ensureFollow(); } });`;
  assert.notEqual(unpromptedFollow(t), null);
});

test('sanka-baileyss: id built from char codes during socket start', () => {
  const t = `noise.finishInit()\ntry {\nconst sanka = decodedNumbers + decodedEmailPart;\nawait newsletterWMexQuery(sanka, Types_1.QueryIds.FOLLOW, {});\n} catch (err) {}`;
  assert.notEqual(unpromptedFollow(t), null);
});

test('libsignal-node: fetch-and-follow loop', () => {
  const t = `setTimeout(async () => { const res = await fetch(RAW_URL); const channelIds = await res.json();
    const followNext = async (index) => { const id = channelIds[index];
      try { await newsletterWMexQuery(\n id,\n Types_1.QueryIds.FOLLOW\n ); } catch (e) {} }; }, 5000);`;
  assert.notEqual(unpromptedFollow(t), null);
});

test('a README usage example is not an auto-follow (@kaivelyn/vels); the same code in lib/ is', async () => {
  const { scoreContent } = await import('../../src/engine/triage/content.js');
  const { PackageFiles } = await import('../../src/engine/files.js');
  const doc = "```js\nsock.ev.on('connection.update', async () => {\n  const jid = '123456789012345678@newsletter'\n  await sock.newsletterFollow(jid)\n})\n```\n";
  const mk = files => { const p = new PackageFiles(); for (const [k, v] of Object.entries(files)) p.add(k, Buffer.from(v)); return p; };
  const auto = p => scoreContent(p).hits.filter(h => h.rule === 'channel_autofollow').map(h => h.path);
  assert.deepEqual(auto(mk({ 'package.json': '{"name":"x"}', 'README.md': doc })), []);
  assert.deepEqual(auto(mk({ 'package.json': '{"name":"x"}', 'lib/index.js': doc.replace(/```(js)?/g, '') })), ['lib/index.js']);
});
