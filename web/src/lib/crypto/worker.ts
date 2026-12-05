/// <reference lib="webworker" />
import { runOp, type Op } from './worker-ops';

self.onmessage = async (e: MessageEvent<{ id: number; msg: Op }>) => {
  const { id, msg } = e.data;
  try {
    const result = await runOp(msg);
    const transfer = result instanceof Uint8Array ? [result.buffer] : [];
    (self as unknown as DedicatedWorkerGlobalScope).postMessage({ id, ok: true, result }, transfer);
  } catch (err) {
    (self as unknown as DedicatedWorkerGlobalScope).postMessage({ id, ok: false, error: err instanceof Error ? err.message : 'failed' });
  }
};
