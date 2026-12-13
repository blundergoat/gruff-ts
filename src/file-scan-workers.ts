// Shares per-file analysis between Node worker threads and the main thread while keeping `analyse` synchronous.
//
// A shared counter gives each file to one thread. The main thread drains worker messages between its own scans.
// When every file is claimed, it waits for replies up to the idle timeout. The caller merges results in input order and retries missing scans.
import { availableParallelism } from "node:os";
import { MessageChannel, receiveMessageOnPort, Worker, type MessagePort } from "node:worker_threads";
import type { FileScan } from "./analyser.ts";
import type { SourceFile } from "./discovery.ts";
import type { Config } from "./types.ts";

// Each worker loads its own tsx hooks, analyser and TypeScript library, about 135 to 160 MB on a large scan, so the cap
// bounds the added memory. On typeorm a sixth worker added that much memory without making the scan faster.
const MAX_FILE_SCAN_WORKERS = 5;

// Smaller scans stay on the main thread. A worker loads tsx and the analyser for 0.3 to 0.5 s before its first file, so folders of a
// few dozen files finished sooner without workers; 200 sits just below 205, the smallest measured folder of ordinary-sized
// files that finished sooner with them.
const MIN_FILES_FOR_WORKERS = 200;

// A worker's usable stack, about 320 KB, is a third of the main thread's, so a file nested deeply enough to come near
// the main thread's limit stops in the worker and the main thread scans it again.
const WORKER_STACK_SIZE_MB = 0.5;

// A worker that dies after claiming a file never sends its result, and the main thread cannot see the exit while it waits.
// After this long without a result, the main thread scans every unfinished file itself.
const WORKER_IDLE_TIMEOUT_MS = 30_000;

const WORKER_ENTRY = new URL("./file-scan-worker-bootstrap.mjs", import.meta.url);

/** What each worker receives when it starts; every field crosses the thread boundary by structured clone or transfer. */
export interface FileScanWorkerData {
  files: SourceFile[];
  config: Config;
  // Slot 0 holds the next file index to claim, and slot 1 counts the messages workers have posted.
  shared: Int32Array;
  port: MessagePort;
}

/** One worker message: a file's scan, or only its index when the main thread must scan that file itself. */
export interface FileScanMessage {
  index: number;
  scan?: FileScan;
}

/** Test-only replacement for the worker policy, the worker entry module and the idle timeout. */
export interface FileScanWorkerOverride {
  // Bypasses the production size and CPU thresholds for tests. Zero forces a serial scan.
  count: number;
  entry?: URL;
  idleTimeoutMs?: number;
  // False leaves every file to the workers, so a test knows which thread scanned each one.
  mainThreadScans?: boolean;
}

let workerOverride: FileScanWorkerOverride | undefined;
let startedWorkers = 0;

/**
 * Choose how many worker threads scan a run's files: the CPUs available to the process, at most five.
 * One file, a scan below the size where workers pay off, or a single available CPU keeps the main thread.
 *
 * @param fileCount - number of discovered files the run scans
 * @returns The worker count, or 0 when the main thread scans every file.
 */
export function fileScanWorkerCount(fileCount: number): number {
  if (fileCount < 2) {
    return 0;
  }
  if (workerOverride !== undefined) {
    return Math.min(workerOverride.count, fileCount);
  }
  const workers = fileCount < MIN_FILES_FOR_WORKERS ? 0 : Math.min(MAX_FILE_SCAN_WORKERS, availableParallelism());
  return workers > 1 ? workers : 0;
}

/**
 * Replace the worker policy for tests, so a small fixture can run with an exact worker count, entry module or timeout, or with workers alone.
 *
 * @param override - the replacement settings, or undefined to restore the policy
 * @returns Nothing. Later scans in this process use the new settings.
 */
export function overrideFileScanWorkers(override: FileScanWorkerOverride | undefined): void {
  workerOverride = override;
}

/**
 * Count the worker threads this process has started, so tests can check that a scan used none.
 *
 * @returns Workers started since the process began.
 */
export function startedFileScanWorkerCount(): number {
  return startedWorkers;
}

/**
 * Scan files on worker threads and on the main thread, blocking until every file has a result or the workers fall silent.
 * A file is missing from the result when its worker stopped on an error, could not send the scan, or did not answer in time.
 * When the system refuses another thread, the scan goes on with the workers already started, or on the main thread alone.
 *
 * @param files - discovered inputs in input order
 * @param config - the run's configuration, cloned into each worker
 * @param scanOnMain - scans a file claimed by the main thread while the worker pool is active
 * @returns Results by input index. The caller scans any missing entry, or scans all files itself when the array is empty.
 */
export function scanFilesWithWorkers(files: SourceFile[], config: Config, scanOnMain: (file: SourceFile) => FileScan): (FileScan | undefined)[] {
  const workerCount = fileScanWorkerCount(files.length);
  if (workerCount === 0) {
    return [];
  }
  const shared = new Int32Array(new SharedArrayBuffer(2 * Int32Array.BYTES_PER_ELEMENT));
  const workers: { worker: Worker; port: MessagePort }[] = [];
  try {
    while (workers.length < workerCount) {
      workers.push(startWorker(files, config, shared));
    }
  } catch {
    // A process at its thread limit cannot start another worker; the main thread scans whatever the started workers do not claim.
  }
  const scansByIndex: (FileScan | undefined)[] = [];
  let pendingFileCount = files.length;
  while (pendingFileCount > 0) {
    // Sample before draining so a later post invalidates the expected count and wakes the wait, even if the notification has already happened.
    const postedMessageCount = Atomics.load(shared, 1);
    for (const { port } of workers) {
      for (let received = receiveMessageOnPort(port); received; received = receiveMessageOnPort(port)) {
        const message = received.message as FileScanMessage;
        // An index-only reply counts as answered. Its missing scan is retried by the caller after the pool closes.
        scansByIndex[message.index] = message.scan;
        pendingFileCount -= 1;
      }
    }
    const index = workerOverride?.mainThreadScans === false ? files.length : Atomics.add(shared, 0, 1);
    const file = files[index];
    if (file !== undefined) {
      scansByIndex[index] = scanOnMain(file);
      pendingFileCount -= 1;
    } else if (pendingFileCount > 0 && Atomics.wait(shared, 1, postedMessageCount, workerOverride?.idleTimeoutMs ?? WORKER_IDLE_TIMEOUT_MS) === "timed-out") {
      // A worker can exit after claiming a file. Return its missing scan for the caller to retry synchronously.
      break;
    }
  }
  // Workers still loading, or holding a file the main thread stopped waiting for, have nothing left to contribute.
  for (const { port, worker } of workers) {
    port.close();
    void worker.terminate();
  }
  return scansByIndex;
}

/**
 * Start one worker on its own message channel.
 *
 * @param files - discovered inputs every worker claims from
 * @param config - the run's configuration
 * @param shared - the claim counter and posted-message counter all workers share
 * @returns The worker and the main thread's end of its channel.
 */
function startWorker(files: SourceFile[], config: Config, shared: Int32Array): { worker: Worker; port: MessagePort } {
  const { port1: mainPort, port2: workerPort } = new MessageChannel();
  const workerData: FileScanWorkerData = { files, config, shared, port: workerPort };
  const worker = new Worker(workerOverride?.entry ?? WORKER_ENTRY, {
    workerData,
    transferList: [workerPort],
    resourceLimits: { stackSizeMb: WORKER_STACK_SIZE_MB },
  });
  startedWorkers += 1;
  // A worker that fails to load claims no file, and one that dies after claiming a file leaves it to the idle timeout;
  // either way the main thread scans those files, so the error needs no report.
  worker.on("error", () => undefined);
  // The main thread collects every result before returning, so a worker never needs to keep the process alive.
  worker.unref();
  return { worker, port: mainPort };
}
