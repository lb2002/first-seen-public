import { state } from './state.mjs';
export async function chat(req) { state.calls.push(['llm', req.model]); return state.chat(req); }
