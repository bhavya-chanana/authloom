import { expect, it } from "vitest";
import { createAuthloom } from "../../src/index.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { DEMO_EMAIL, DEMO_PASSWORD, ORG_ADMIN_PASSWORD, ORGS } from "../../examples/auth-server/src/demo.js";

it("the passwords the seed script and the docs use satisfy the password policy", async () => {
  const auth = createAuthloom({ adapter: memoryAdapter() });
  const accounts = [[DEMO_EMAIL, DEMO_PASSWORD], ...ORGS.map((o) => [o.admin, ORG_ADMIN_PASSWORD])] as [string, string][];
  for (const [email, password] of accounts) expect(await auth.signUp({ email, password })).toMatchObject({ user: { email } });
});
