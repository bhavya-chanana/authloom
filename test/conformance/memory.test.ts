import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { runAdapterConformance } from "./adapter-conformance.js";

runAdapterConformance("memory", async () => ({ adapter: memoryAdapter(), cleanup: async () => {} }));
