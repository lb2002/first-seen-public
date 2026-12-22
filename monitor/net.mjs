// Registry traffic of the monitor (main thread and scan threads) through one keep-alive undici Agent.
// 18 Dec: ~500-740 'fetch failed' per hour, all UND_ERR_CONNECT_TIMEOUT / ETIMEDOUT to Fastly hosts (pypi.org, crates.io,
// registry.npmjs.org). The box's uplink drops SYNs (TCPSynRetrans 794; ~1 in 15-20 connects took 2.5-10 s) and undici's
// default 10 s connect timeout turned the slow ones into failures. Longer-lived sockets mean fewer new connects; a 25 s
// connect timeout rides out two SYN retransmits. NET_AGENT=0 keeps Node's default fetch.
import { Agent, fetch as undiciFetch } from 'undici';
import { setFetch } from '../src/engine/registry/http.js';

export function useKeepAliveAgent(env = process.env) {
  if (env.NET_AGENT === '0') return null;
  const agent = new Agent({
    connect: { timeout: Number(env.NET_CONNECT_TIMEOUT_MS) || 25000 },
    keepAliveTimeout: 30e3, keepAliveMaxTimeout: 120e3,
    connections: Number(env.NET_CONNECTIONS_PER_HOST) || 32,
  });
  setFetch((url, init = {}) => undiciFetch(url, { ...init, dispatcher: agent }));
  return agent;
}
