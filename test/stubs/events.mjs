import { state } from './state.mjs';
export class Queue { constructor({ key }) { this.key = key; } async push(ev) { state.queue.push(ev); } }
