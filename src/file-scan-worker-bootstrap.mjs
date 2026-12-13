// Loads the TypeScript worker entry from a JavaScript bootstrap that Node can start directly.
//
// The main thread's tsx hooks do not cover worker imports, and Node does not strip types from files under node_modules.
// Register tsx in this worker before importing the entry, so scans from an installed package can use the pool.
import { register } from "tsx/esm/api";

register();
await import("./file-scan-worker-entry.ts");
