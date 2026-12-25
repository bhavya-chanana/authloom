import { describe, expect, it, vi } from "vitest";
import type { Authloom } from "../../src/index.js";

// Loaded through a computed URL: see auth-server.ts.
const load = (file: string) => import(/* @vite-ignore */ new URL(`../../examples/auth-server/src/${file}.ts`, import.meta.url).href);
const { cleanUpDaily } = (await load("cleanup")) as { cleanUpDaily(auth: Authloom): () => void };

describe("auth-server: expired sessions", () => {
  it("are deleted at the start and once a day, and a failure does not end the server", async () => {
    vi.useFakeTimers();
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const deleteExpiredSessions = vi.fn().mockRejectedValueOnce(new Error("db down")).mockResolvedValue(3);
    try {
      const stop = cleanUpDaily({ adapter: { deleteExpiredSessions } } as unknown as Authloom);
      await vi.advanceTimersByTimeAsync(0);
      expect(deleteExpiredSessions).toHaveBeenCalledTimes(1);
      expect(error).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(2 * 86_400_000);
      expect(deleteExpiredSessions).toHaveBeenCalledTimes(3);
      stop();
      await vi.advanceTimersByTimeAsync(2 * 86_400_000);
      expect(deleteExpiredSessions).toHaveBeenCalledTimes(3);
    } finally {
      error.mockRestore();
      vi.useRealTimers();
    }
  });
});
