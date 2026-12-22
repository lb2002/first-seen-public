// Maps @forge/* imports to in-memory stubs so the Forge handlers run under plain Node.
const map = { '@forge/api': 'api.mjs', '@forge/llm': 'llm.mjs', '@forge/kvs': 'kvs.mjs', '@forge/events': 'events.mjs', '@forge/resolver': 'resolver.mjs' };
export async function resolve(spec, ctx, next) {
  if (map[spec]) return { url: new URL(map[spec], import.meta.url).href, shortCircuit: true };
  return next(spec, ctx);
}
