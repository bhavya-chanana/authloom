import type { Authloom } from "authloom";

const DAY_MS = 24 * 3600 * 1000;

/** authloom never deletes expired sessions by itself, and every userinfo call can read all of a user's. Returns a stop function. */
export function cleanUpDaily(auth: Authloom): () => void {
  const run = async () => {
    try {
      await auth.adapter.deleteExpiredSessions(new Date());
    } catch (e) {
      console.error("[auth-server] could not delete expired sessions:", e instanceof Error ? e.message : "unknown error");
    }
  };
  void run();
  const timer = setInterval(() => void run(), DAY_MS);
  timer.unref();
  return () => clearInterval(timer);
}
