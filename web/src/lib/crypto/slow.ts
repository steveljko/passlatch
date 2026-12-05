// Runs worker-ops in a Web Worker so the UI never freezes. Outside a
// browser (unit tests) it runs them inline.
import { scriptURL } from '../trusted';
import type { Op, OpResult } from './worker-ops';
import workerUrl from './worker.ts?worker&url';

let worker: Worker | null = null;
let seq = 0;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();

function getWorker(): Worker {
  if (!worker) {
    worker = new Worker(scriptURL(workerUrl) as unknown as string, { type: 'module', name: 'passlatch-crypto' });
    worker.onmessage = (e: MessageEvent<{ id: number; ok: boolean; result?: unknown; error?: string }>) => {
      const p = pending.get(e.data.id);
      if (!p) return;
      pending.delete(e.data.id);
      if (e.data.ok) p.resolve(e.data.result);
      else p.reject(new Error(e.data.error));
    };
  }
  return worker;
}

export async function slow<K extends Op['op']>(msg: Extract<Op, { op: K }>): Promise<OpResult[K]> {
  if (typeof window === 'undefined' || typeof Worker === 'undefined') {
    const { runOp } = await import('./worker-ops');
    return (await runOp(msg)) as OpResult[K];
  }
  const id = ++seq;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    getWorker().postMessage({ id, msg });
  });
}
