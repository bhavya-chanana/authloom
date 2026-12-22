import { createApp } from "./app.js";
import { bindTotpSecrets } from "./bind-totp.js";
import { loadConfig } from "./config.js";
import { createServices } from "./services.js";

const config = loadConfig();
const [command, ...args] = process.argv.slice(2);

if (command === "bind-totp-secrets") {
  // A one-off next to the running server: no listener, and no Redis (it checks no rate limits).
  const services = await createServices({ ...config, redisUrl: null });
  const { result, exitCode } = await bindTotpSecrets(services.auth, args);
  await services.close();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`, () => process.exit(exitCode));
} else {
  const services = await createServices(config);
  const app = createApp(config, services);

  const server = app.listen(config.port, () => {
    console.log(`[auth-server] ${config.company} listening on port ${config.port}`);
    console.log(`[auth-server] issuer ${config.issuer}  (discovery: ${config.issuer}/.well-known/openid-configuration)`);
  });

  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => server.close(() => void services.close().finally(() => process.exit(0))));
  }
}
