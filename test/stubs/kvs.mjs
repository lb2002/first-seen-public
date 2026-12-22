import { state } from './state.mjs';
export const WhereConditions = { beginsWith: p => k => k.startsWith(p) };
// Same key rule as Forge KVS, so tests catch keys that production rejects.
const KEY = /^(?!\s+$)[a-zA-Z0-9:._\s\-#]+$/;
const check = k => { if (!KEY.test(k)) throw new Error(`Forge KVS rejects key: ${k}`); };
export const kvs = {
  get: async k => (check(k), structuredClone(state.kv.get(k))),
  set: async (k, v) => { check(k); const s = JSON.stringify(v); if (s.length > 240000) throw new Error(`kvs value too large: ${k} ${s.length}`); state.kv.set(k, JSON.parse(s)); },
  delete: async k => state.kv.delete(k),
  query() {
    let cond = () => true, lim = 100, cur = 0;
    const q = { where: (_f, c) => (cond = c, q), limit: n => (lim = n, q), cursor: c => (cur = Number(c || 0), q),
      getMany: async () => { const all = [...state.kv.entries()].filter(([k]) => cond(k)).map(([key, value]) => ({ key, value })); const page = all.slice(cur, cur + lim); return { results: page, nextCursor: cur + lim < all.length ? String(cur + lim) : undefined }; } };
    return q;
  },
};
