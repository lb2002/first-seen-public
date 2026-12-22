// Queue consumer: finishes deep checks that did not fit into a merge check or Rovo action time budget.
import { scan } from './runtime.js';

export async function run(event) {
  const { item, context } = event.body || event.payload || {};
  if (!item?.name) return;
  await scan({ ...item, context });
}
