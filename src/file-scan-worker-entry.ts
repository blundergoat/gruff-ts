// Runs the per-file analysis loop inside a worker after its bootstrap registers tsx.
//
// Index-only replies ask the main thread to retry interrupted scans or results that could not cross the message port.
// A retry lets the main thread finish the file or produce the same diagnostic a serial scan would report.
import { workerData } from "node:worker_threads";
import { workerFileScanMessage } from "./analyser.ts";
import type { FileScanMessage, FileScanWorkerData } from "./file-scan-workers.ts";

const { files, config, shared, port } = workerData as FileScanWorkerData;

/**
 * Send one file's result to the main thread and wake it.
 *
 * @param message - the file's index, with its scan unless the main thread must scan it again
 * @returns Nothing. The message is queued on the worker's port, then counted in the shared slot the main thread waits on.
 */
function post(message: FileScanMessage): void {
  try {
    port.postMessage(message);
  } catch {
    // A result that cannot be structured-cloned still needs an acknowledgement so the caller can retry without waiting for the timeout.
    port.postMessage({ index: message.index });
  }
  Atomics.add(shared, 1, 1);
  Atomics.notify(shared, 1);
}

for (let index = Atomics.add(shared, 0, 1); index < files.length; index = Atomics.add(shared, 0, 1)) {
  const file = files[index];
  post(file === undefined ? { index } : workerFileScanMessage(index, file, config));
}
port.close();
