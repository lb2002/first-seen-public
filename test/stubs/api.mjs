import { state } from './state.mjs';
// Like @forge/api: a value in the path part may not contain '/', '..', '?' or '#' (throws), query values are encoded.
class Route { constructor(v) { this.value = v; } toString() { return this.value; } }
export function route(strings, ...vals) {
  let q = false;
  return new Route(strings.reduce((a, s, i) => {
    a += s; if (s.includes('?')) q = true;
    if (i >= vals.length) return a;
    const v = vals[i] instanceof Route ? vals[i].value : String(vals[i]);
    if (!q && !(vals[i] instanceof Route) && /\.\.|[/\\?#]/.test(v)) throw new Error('Disallowing path manipulation attempt.');
    return a + (q ? encodeURIComponent(v) : v);
  }, ''));
}
export const assumeTrustedRoute = v => new Route(String(v));
export const routeFromAbsolute = u => { const x = new URL(u); return new Route(x.pathname + x.search); };
// Calls to a Forge web trigger URL are routed to state.webtrigger (the other First Seen app), the rest go to the network.
export const fetch = (url, init) => (state.fetch ? state.fetch(url, init) : state.webtrigger && /\.hello\.atlassian-dev\.net\//.test(String(url)) ? state.webtrigger(url, init) : globalThis.fetch(url, init));
export const webTrigger = { getUrl: async key => `https://40876ed7-60aa-4523-b5e8-397bf15fd809.hello.atlassian-dev.net/x1/${key}-token` };
const client = who => ({
  requestBitbucket: async (path, init) => { path = String(path); state.calls.push(['bb', path, init?.method || 'GET']); return state.bitbucket(path, init); },
  requestJira: async (path, init) => { path = String(path); state.calls.push(['jira', path, init?.method || 'GET']);
    // The test user is a Jira admin unless a test answers the permission check itself (state.jiraPerms = true).
    if (/\/mypermissions/.test(path) && !state.jiraPerms) return new Response(JSON.stringify({ permissions: { ADMINISTER: { havePermission: true } } }));
    return state.jira(path, init); },
});
export default { asApp: () => client('app'), asUser: () => client('user'), fetch, webTrigger };
