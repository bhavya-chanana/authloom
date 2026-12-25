import { createApp } from "./app.js";
import { bindTotpSecrets } from "./bind-totp.js";
import { cleanUpDaily } from "./cleanup.js";
import { loadConfig } from "./config.js";
import { createServices } from "./services.js";

const [command, ...args] = process.argv.slice(2);
// A mistyped command must not start a second server.
if (command !== undefined && command !== "bind-totp-secrets") throw new Error("Usage: server.js [bind-totp-secrets [--dry-run]]");
const config = loadConfig();

if (command === "bind-totp-secrets") {
  // A one-off next to the running server: no listener, and no Redis (it checks no rate limits).
  const services = await createServices({ ...config, redisUrl: null });
  const { result, exitCode } = await bindTotpSecrets(services.auth, args);
  await services.close();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`, () => process.exit(exitCode));
} else {
  const services = await createServices(config);
  const app = createApp(config, services);
  const stopCleanUp = cleanUpDaily(services.auth);

  const server = app.listen(config.port, () => {
    console.log(`[auth-server] ${config.company} listening on port ${config.port}`);
    console.log(`[auth-server] issuer ${config.issuer}  (discovery: ${config.issuer}/.well-known/openid-configuration)`);
  });

  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
      stopCleanUp();
      server.close(() => void services.close().finally(() => process.exit(0)));
    });
  }
}
