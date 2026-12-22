import { parentPort, workerData } from 'node:worker_threads';
let n = 0; const chats = new Map();
parentPort.on('message', async m => {
  if (m.type === 'chatResult') { chats.get(m.id)?.(m.error ? 'ERR:' + m.error : m.value); return; }
  if (m.type !== 'scan') return;
  if (m.args.name === 'crash') process.exit(3);
  n++;
  if (m.args.name === 'hot') parentPort.postMessage({ type: 'hot', job: m.job });
  let answer = null;
  if (m.hasChat) answer = await new Promise(r => { const id = m.job * 1000; chats.set(id, r); parentPort.postMessage({ type: 'chat', job: m.job, id, req: { q: m.args.name } }); });
  await new Promise(r => setTimeout(r, Number(m.args.delay) || 0));
  parentPort.postMessage({ type: 'done', job: m.job, result: { name: m.args.name, nth: n, answer, threads: workerData.threads, now: m.opts.now } });
});
