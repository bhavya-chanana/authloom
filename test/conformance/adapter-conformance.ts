import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AdapterConflictError, type DatabaseAdapter } from "../../src/adapter.js";
import { defaultTenantSettings } from "../../src/settings.js";
import type {
  Account,
  ApiKey,
  AuthorizationCode,
  Consent,
  Invitation,
  MfaFactor,
  OAuthClient,
  Passkey,
  RecoveryCode,
  RefreshToken,
  Role,
  Session,
  SsoConnection,
  Tenant,
  TenantDomain,
  User,
  UserRole,
  VerificationToken,
} from "../../src/types.js";

const id = (): string => randomUUID();
const at = (ms: number): Date => new Date(1_700_000_000_000 + ms);

const mkTenant = (o: Partial<Tenant> = {}): Tenant => ({
  id: `t-${id()}`,
  name: "Tenant",
  metadata: {},
  settings: defaultTenantSettings(),
  createdAt: at(0),
  updatedAt: at(0),
  ...o,
});
const mkUser = (tenantId: string, o: Partial<User> = {}): User => ({
  id: id(),
  tenantId,
  email: `${id()}@example.com`,
  emailVerifiedAt: null,
  passwordHash: null,
  name: null,
  image: null,
  metadata: {},
  mfaEnabled: false,
  failedSignIns: 0,
  signInLockedAt: null,
  disabledAt: null,
  externalId: null,
  createdAt: at(0),
  updatedAt: at(0),
  ...o,
});
const mkAccount = (u: User, o: Partial<Account> = {}): Account => ({
  id: id(),
  userId: u.id,
  tenantId: u.tenantId,
  provider: "google",
  providerAccountId: id(),
  accessToken: null,
  refreshToken: null,
  expiresAt: null,
  scope: null,
  createdAt: at(0),
  ...o,
});
const mkSession = (u: User, o: Partial<Session> = {}): Session => ({
  id: id(),
  userId: u.id,
  tenantId: u.tenantId,
  tokenHash: id(),
  amr: ["pwd"],
  expiresAt: at(100_000),
  lastUsedAt: at(0),
  ip: null,
  userAgent: null,
  createdAt: at(0),
  ...o,
});
const mkRefresh = (u: User, o: Partial<RefreshToken> = {}): RefreshToken => ({
  id: id(),
  userId: u.id,
  tenantId: u.tenantId,
  clientId: null,
  scope: null,
  amr: ["pwd"],
  authTime: null,
  familyCreatedAt: null,
  sessionId: null,
  familyId: id(),
  tokenHash: id(),
  parentId: null,
  expiresAt: at(100_000),
  usedAt: null,
  revokedAt: null,
  createdAt: at(0),
  ...o,
});
const mkVerification = (tenantId: string, identifier: string, o: Partial<VerificationToken> = {}): VerificationToken => ({
  id: id(),
  tenantId,
  identifier,
  type: "email_verification",
  tokenHash: id(),
  data: null,
  expiresAt: at(100_000),
  createdAt: at(0),
  ...o,
});
const mkRole = (tenantId: string, o: Partial<Role> = {}): Role => ({
  id: id(),
  tenantId,
  name: `role-${id()}`,
  description: null,
  createdAt: at(0),
  ...o,
});
const mkAssign = (userId: string, roleId: string, scope: string | null = null, o: Partial<UserRole> = {}): UserRole => ({
  userId,
  roleId,
  scope,
  createdAt: at(0),
  ...o,
});
const mkFactor = (userId: string, o: Partial<MfaFactor> = {}): MfaFactor => ({
  id: id(),
  userId,
  type: "totp",
  secret: "enc:secret",
  label: null,
  confirmedAt: null,
  lastUsedStep: null,
  createdAt: at(0),
  ...o,
});
const mkRecovery = (userId: string, o: Partial<RecoveryCode> = {}): RecoveryCode => ({
  id: id(),
  userId,
  codeHash: id(),
  usedAt: null,
  createdAt: at(0),
  ...o,
});
const mkPasskey = (u: User, o: Partial<Passkey> = {}): Passkey => ({
  id: `pk-${id()}`,
  userId: u.id,
  tenantId: u.tenantId,
  publicKey: "cHVibGlj",
  counter: 0,
  transports: ["internal"],
  deviceType: "multiDevice",
  backedUp: true,
  name: null,
  createdAt: at(0),
  lastUsedAt: null,
  ...o,
});
const mkClient = (tenantId: string, o: Partial<OAuthClient> = {}): OAuthClient => ({
  id: `c-${id()}`,
  tenantId,
  name: "App",
  secretHash: null,
  redirectUris: ["https://app.example/cb"],
  postLogoutRedirectUris: [],
  grantTypes: ["authorization_code", "refresh_token"],
  scopes: ["openid", "profile"],
  tokenEndpointAuthMethod: "none",
  firstParty: false,
  metadata: {},
  createdAt: at(0),
  updatedAt: at(0),
  ...o,
});
const mkCode = (u: User, clientId: string, o: Partial<AuthorizationCode> = {}): AuthorizationCode => ({
  codeHash: id(),
  clientId,
  userId: u.id,
  tenantId: u.tenantId,
  redirectUri: "https://app.example/cb",
  scope: "openid profile",
  codeChallenge: "challenge",
  codeChallengeMethod: "S256",
  nonce: null,
  authTime: at(0),
  amr: ["pwd"],
  sessionId: null,
  expiresAt: at(60_000),
  usedAt: null,
  familyId: null,
  createdAt: at(0),
  ...o,
});
const mkApiKey = (tenantId: string, o: Partial<ApiKey> = {}): ApiKey => ({
  id: id(),
  tenantId,
  userId: null,
  name: "key",
  publicId: id().replace(/-/g, "").slice(0, 12),
  secretHash: "a".repeat(64),
  scopes: [],
  expiresAt: null,
  lastUsedAt: null,
  revokedAt: null,
  createdAt: at(0),
  ...o,
});
const mkInvitation = (tenantId: string, o: Partial<Invitation> = {}): Invitation => ({
  id: id(),
  tenantId,
  email: `${id()}@example.com`,
  roles: [],
  invitedBy: null,
  tokenHash: id(),
  expiresAt: at(100_000),
  acceptedAt: null,
  acceptedUserId: null,
  revokedAt: null,
  createdAt: at(0),
  ...o,
});
const mkDomain = (tenantId: string, o: Partial<TenantDomain> = {}): TenantDomain => ({
  id: id(),
  tenantId,
  domain: `${id()}.example.com`,
  verificationToken: id(),
  verifiedAt: null,
  createdAt: at(0),
  ...o,
});
const mkSso = (tenantId: string, o: Partial<SsoConnection> = {}): SsoConnection => ({
  id: id(),
  tenantId,
  type: "oidc",
  name: "Okta",
  issuer: "https://idp.example.com",
  clientId: "client-1",
  clientSecret: "v1.ciphertext",
  scopes: ["openid", "email", "profile"],
  tokenEndpointAuthMethod: "client_secret_basic",
  enabled: true,
  createdAt: at(0),
  updatedAt: at(0),
  ...o,
});
const mkConsent = (userId: string, clientId: string, o: Partial<Consent> = {}): Consent => ({
  userId,
  clientId,
  scopes: ["openid"],
  createdAt: at(0),
  updatedAt: at(0),
  ...o,
});

async function expectConflict(p: Promise<unknown>, field?: string): Promise<void> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(AdapterConflictError);
  if (field) expect((err as AdapterConflictError).field).toBe(field);
}

export function runAdapterConformance(
  name: string,
  setup: () => Promise<{ adapter: DatabaseAdapter; cleanup: () => Promise<void> }>,
): void {
  describe(`adapter conformance: ${name}`, () => {
    let a: DatabaseAdapter;
    let cleanup: () => Promise<void>;
    let t: Tenant;

    beforeEach(async () => {
      ({ adapter: a, cleanup } = await setup());
      t = await a.createTenant(mkTenant());
    });
    afterEach(async () => {
      await cleanup();
    });

    const user = async (o: Partial<User> = {}, tenant: Tenant = t): Promise<User> => a.createUser(mkUser(tenant.id, o));
    const client = async (o: Partial<OAuthClient> = {}, tenant: Tenant = t): Promise<OAuthClient> =>
      a.createClient(mkClient(tenant.id, o));

    describe("tenants", () => {
      it("round-trips every field", async () => {
        const x = mkTenant({ name: "Acme", metadata: { a: 1, b: [true, null, "x"], c: { d: "e" } }, createdAt: at(1), updatedAt: at(2) });
        expect(await a.createTenant(x)).toEqual(x);
        expect(await a.getTenant(x.id)).toEqual(x);
        expect((await a.getTenant(x.id))!.createdAt).toBeInstanceOf(Date);
      });
      it("returns null for missing and conflicts on duplicate id", async () => {
        expect(await a.getTenant("nope")).toBeNull();
        await expectConflict(a.createTenant(mkTenant({ id: t.id })), "id");
      });
      it("lists in createdAt, id order", async () => {
        const t2 = await a.createTenant(mkTenant({ id: "bbb", createdAt: at(-10) }));
        const t3 = await a.createTenant(mkTenant({ id: "aaa", createdAt: at(-10) }));
        expect((await a.listTenants()).map((x) => x.id)).toEqual([t3.id, t2.id, t.id]);
      });
      it("updates name, metadata and updatedAt; missing is a no-op", async () => {
        const got = await a.updateTenant(t.id, { name: "New", metadata: { k: "v" }, updatedAt: at(50) });
        expect(got).toMatchObject({ name: "New", metadata: { k: "v" } });
        expect(got!.updatedAt.getTime()).toBe(at(50).getTime());
        expect(await a.updateTenant(t.id, {})).toMatchObject({ name: "New" });
        expect(await a.updateTenant("nope", { name: "x" })).toBeNull();
      });
      it("returns copies", async () => {
        const x = mkTenant({ metadata: { k: "v" } });
        const created = await a.createTenant(x);
        created.metadata.k = "mutated";
        x.metadata.k = "mutated-input";
        expect((await a.getTenant(x.id))!.metadata).toEqual({ k: "v" });
      });
      it("delete cascades to everything in the tenant and leaves other tenants alone", async () => {
        const other = await a.createTenant(mkTenant());
        const ou = await user({}, other);
        const u = await user();
        await a.createAccount(mkAccount(u));
        const s = await a.createSession(mkSession(u));
        const r = await a.createRefreshToken(mkRefresh(u));
        const v = await a.createVerificationToken(mkVerification(t.id, u.id));
        const role = await a.createRole(mkRole(t.id));
        await a.addPermissionToRole(role.id, "x:y");
        await a.assignRole(mkAssign(u.id, role.id));
        const f = await a.createMfaFactor(mkFactor(u.id));
        await a.replaceRecoveryCodes(u.id, [mkRecovery(u.id)]);
        const p = await a.createPasskey(mkPasskey(u));
        const c = await client();
        const code = await a.createAuthorizationCode(mkCode(u, c.id));
        await a.upsertConsent(mkConsent(u.id, c.id));

        await a.deleteTenant(t.id);

        expect(await a.getTenant(t.id)).toBeNull();
        expect(await a.getUserById(u.id)).toBeNull();
        expect(await a.getUserByEmail(t.id, u.email)).toBeNull();
        expect(await a.listAccountsByUser(u.id)).toEqual([]);
        expect(await a.getSessionByTokenHash(s.tokenHash)).toBeNull();
        expect(await a.getRefreshTokenByHash(r.tokenHash)).toBeNull();
        expect(await a.getVerificationToken(v.tokenHash, v.type)).toBeNull();
        expect(await a.getRoleById(role.id)).toBeNull();
        expect(await a.listRolePermissions(role.id)).toEqual([]);
        expect(await a.listUserRoles(u.id)).toEqual([]);
        expect(await a.getMfaFactor(f.id)).toBeNull();
        expect(await a.listRecoveryCodes(u.id)).toEqual([]);
        expect(await a.getPasskey(p.id)).toBeNull();
        expect(await a.getClient(c.id)).toBeNull();
        expect(await a.getAuthorizationCode(code.codeHash)).toBeNull();
        expect(await a.getConsent(u.id, c.id)).toBeNull();
        expect(await a.listClients(t.id)).toEqual([]);
        expect(await a.listRoles(t.id)).toEqual([]);

        expect(await a.getUserById(ou.id)).not.toBeNull();
        expect(await a.getTenant(other.id)).not.toBeNull();
      });
      it("delete of a missing tenant is a no-op", async () => {
        await a.deleteTenant("nope");
      });
    });

    describe("users", () => {
      it("round-trips every field", async () => {
        const u = mkUser(t.id, {
          emailVerifiedAt: at(5),
          passwordHash: "$argon2id$x",
          name: "Ann",
          image: "http://i/x.png",
          metadata: { a: 1, b: [true, null, "x"], c: { d: "e" } },
          mfaEnabled: true,
          failedSignIns: 4,
          signInLockedAt: at(7),
          disabledAt: at(9),
          createdAt: at(1),
          updatedAt: at(2),
        });
        expect(await a.createUser(u)).toEqual(u);
        for (const got of [await a.getUserById(u.id), await a.getUserByEmail(t.id, u.email)]) {
          expect(got).toEqual(u);
          expect(got!.createdAt).toBeInstanceOf(Date);
          expect(got!.createdAt.getTime()).toBe(at(1).getTime());
        }
      });
      it("incrementFailedSignIns is atomic: 20 parallel calls yield 1..20 once each; missing user gives 0", async () => {
        const u = await user();
        const got = await Promise.all(Array.from({ length: 20 }, () => a.incrementFailedSignIns(u.id)));
        expect([...got].sort((x, y) => x - y)).toEqual(Array.from({ length: 20 }, (_, i) => i + 1));
        expect((await a.getUserById(u.id))!.failedSignIns).toBe(20);
        await a.updateUser(u.id, { failedSignIns: 0, signInLockedAt: at(3) });
        expect(await a.getUserById(u.id)).toMatchObject({ failedSignIns: 0, signInLockedAt: at(3) });
        await a.updateUser(u.id, { signInLockedAt: null });
        expect((await a.getUserById(u.id))!.signInLockedAt).toBeNull();
        expect(await a.incrementFailedSignIns("missing")).toBe(0);
      });
      it("preserves null fields and defaults", async () => {
        const u = await user();
        const got = (await a.getUserById(u.id))!;
        expect(got.emailVerifiedAt).toBeNull();
        expect(got.passwordHash).toBeNull();
        expect(got.name).toBeNull();
        expect(got.image).toBeNull();
        expect(got.disabledAt).toBeNull();
        expect(got.mfaEnabled).toBe(false);
        expect(got.metadata).toEqual({});
      });
      it("returns null for missing", async () => {
        expect(await a.getUserById(id())).toBeNull();
        expect(await a.getUserByEmail(t.id, "nobody@example.com")).toBeNull();
      });
      it("returns copies", async () => {
        const u = mkUser(t.id, { metadata: { k: "v" } });
        const created = await a.createUser(u);
        created.metadata.k = "mutated";
        created.name = "mutated";
        u.metadata.k = "mutated-input";
        const got = (await a.getUserById(u.id))!;
        expect(got.metadata).toEqual({ k: "v" });
        expect(got.name).toBeNull();
        got.metadata.k = "again";
        expect((await a.getUserById(u.id))!.metadata).toEqual({ k: "v" });
      });
      it("allows the same email in two tenants, rejects a duplicate within one", async () => {
        const t2 = await a.createTenant(mkTenant());
        const first = await user({ email: "same@example.com" });
        const second = await user({ email: "same@example.com" }, t2);
        expect(first.id).not.toBe(second.id);
        await expectConflict(a.createUser(mkUser(t.id, { email: "same@example.com" })), "email");
        await expectConflict(a.createUser(mkUser(t2.id, { email: "same@example.com" })), "email");
      });
      it("getUserByEmail is isolated per tenant", async () => {
        const t2 = await a.createTenant(mkTenant());
        const u = await user({ email: "iso@example.com" });
        expect((await a.getUserByEmail(t.id, "iso@example.com"))!.id).toBe(u.id);
        expect(await a.getUserByEmail(t2.id, "iso@example.com")).toBeNull();
      });
      it("conflicts on duplicate id", async () => {
        const u = await user();
        await expectConflict(a.createUser(mkUser(t.id, { id: u.id })), "id");
      });
      it("updates only the patched fields", async () => {
        const u = await user({ name: "A", image: "i" });
        const got = await a.updateUser(u.id, {
          name: "B",
          emailVerifiedAt: at(7),
          passwordHash: "h",
          mfaEnabled: true,
          metadata: { x: 1 },
          updatedAt: at(8),
        });
        expect(got).toMatchObject({ name: "B", image: "i", passwordHash: "h", mfaEnabled: true, metadata: { x: 1 }, email: u.email, tenantId: t.id });
        expect(got!.emailVerifiedAt!.getTime()).toBe(at(7).getTime());
        const cleared = await a.updateUser(u.id, { name: null, disabledAt: at(9) });
        expect(cleared!.name).toBeNull();
        expect(cleared!.disabledAt!.getTime()).toBe(at(9).getTime());
        expect(await a.updateUser(u.id, {})).toMatchObject({ name: null });
      });
      it("rejects an update that duplicates an email in the tenant", async () => {
        const u1 = await user();
        const u2 = await user();
        await expectConflict(a.updateUser(u2.id, { email: u1.email }), "email");
      });
      it("update/delete of missing ids are no-ops", async () => {
        expect(await a.updateUser(id(), { name: "x" })).toBeNull();
        await a.deleteUser(id());
      });
      it("lists users of a tenant with keyset pagination", async () => {
        const t2 = await a.createTenant(mkTenant());
        const created: User[] = [];
        for (let i = 0; i < 5; i++) created.push(await user({ createdAt: at(i) }));
        await user({}, t2);
        const ids = created.map((u) => u.id).sort();
        expect((await a.listUsers(t.id)).map((u) => u.id)).toEqual(ids);
        const page1 = await a.listUsers(t.id, { limit: 2 });
        expect(page1.map((u) => u.id)).toEqual(ids.slice(0, 2));
        const page2 = await a.listUsers(t.id, { limit: 2, after: page1[1]!.id });
        expect(page2.map((u) => u.id)).toEqual(ids.slice(2, 4));
        const page3 = await a.listUsers(t.id, { limit: 2, after: page2[1]!.id });
        expect(page3.map((u) => u.id)).toEqual(ids.slice(4));
        expect(await a.listUsers(t.id, { after: ids[4]! })).toEqual([]);
        expect(await a.listUsers("nope")).toEqual([]);
      });
      it("delete cascades to every user-owned record", async () => {
        const u = await user();
        const keep = await user();
        const c = await client();
        await a.createAccount(mkAccount(u));
        const s = await a.createSession(mkSession(u));
        const r = await a.createRefreshToken(mkRefresh(u, { clientId: c.id }));
        const role = await a.createRole(mkRole(t.id));
        await a.assignRole(mkAssign(u.id, role.id));
        await a.assignRole(mkAssign(keep.id, role.id));
        const f = await a.createMfaFactor(mkFactor(u.id));
        await a.replaceRecoveryCodes(u.id, [mkRecovery(u.id)]);
        const p = await a.createPasskey(mkPasskey(u));
        const code = await a.createAuthorizationCode(mkCode(u, c.id));
        await a.upsertConsent(mkConsent(u.id, c.id));
        const ka = await a.createAccount(mkAccount(keep));

        await a.deleteUser(u.id);

        expect(await a.getUserById(u.id)).toBeNull();
        expect(await a.listAccountsByUser(u.id)).toEqual([]);
        expect(await a.getSessionByTokenHash(s.tokenHash)).toBeNull();
        expect(await a.getRefreshTokenByHash(r.tokenHash)).toBeNull();
        expect(await a.listUserRoles(u.id)).toEqual([]);
        expect(await a.getMfaFactor(f.id)).toBeNull();
        expect(await a.listRecoveryCodes(u.id)).toEqual([]);
        expect(await a.getPasskey(p.id)).toBeNull();
        expect(await a.getAuthorizationCode(code.codeHash)).toBeNull();
        expect(await a.listConsentsByUser(u.id)).toEqual([]);
        // untouched
        expect(await a.getRoleById(role.id)).not.toBeNull();
        expect(await a.listUserRoles(keep.id)).toHaveLength(1);
        expect(await a.listAccountsByUser(keep.id)).toEqual([ka]);
        expect(await a.getClient(c.id)).not.toBeNull();
      });
    });

    describe("accounts", () => {
      it("round-trips and looks up per tenant", async () => {
        const u = await user();
        const acc = mkAccount(u, { accessToken: "at", refreshToken: "rt", expiresAt: at(77), scope: "a b", createdAt: at(3) });
        expect(await a.createAccount(acc)).toEqual(acc);
        expect(await a.getAccount(t.id, acc.provider, acc.providerAccountId)).toEqual(acc);
        expect(await a.listAccountsByUser(u.id)).toEqual([acc]);
        expect(await a.getAccount(t.id, "github", acc.providerAccountId)).toBeNull();
      });
      it("is unique per (tenant, provider, providerAccountId) but allowed across tenants", async () => {
        const t2 = await a.createTenant(mkTenant());
        const u = await user();
        const u2 = await user({}, t2);
        const acc = await a.createAccount(mkAccount(u, { providerAccountId: "shared" }));
        await expectConflict(a.createAccount(mkAccount(u, { providerAccountId: "shared" })), "providerAccountId");
        const acc2 = await a.createAccount(mkAccount(u2, { providerAccountId: "shared" }));
        expect((await a.getAccount(t.id, "google", "shared"))!.id).toBe(acc.id);
        expect((await a.getAccount(t2.id, "google", "shared"))!.id).toBe(acc2.id);
      });
      it("conflicts on duplicate id", async () => {
        const u = await user();
        const acc = await a.createAccount(mkAccount(u));
        await expectConflict(a.createAccount(mkAccount(u, { id: acc.id })), "id");
      });
      it("updates, deletes, lists in order, no-ops on missing", async () => {
        const u = await user();
        const a2 = await a.createAccount(mkAccount(u, { createdAt: at(2) }));
        const a1 = await a.createAccount(mkAccount(u, { createdAt: at(1) }));
        expect((await a.listAccountsByUser(u.id)).map((x) => x.id)).toEqual([a1.id, a2.id]);
        const got = await a.updateAccount(a1.id, { accessToken: "new", expiresAt: at(9), scope: null });
        expect(got).toMatchObject({ accessToken: "new", userId: u.id, tenantId: t.id });
        expect(got!.expiresAt!.getTime()).toBe(at(9).getTime());
        expect(await a.updateAccount(id(), { accessToken: "x" })).toBeNull();
        await a.deleteAccount(a1.id);
        await a.deleteAccount(a1.id);
        expect((await a.listAccountsByUser(u.id)).map((x) => x.id)).toEqual([a2.id]);
      });
    });

    describe("sessions", () => {
      it("round-trips every field including amr", async () => {
        const u = await user();
        const s = mkSession(u, { amr: ["pwd", "otp"], ip: "1.2.3.4", userAgent: "UA", lastUsedAt: at(4), createdAt: at(1) });
        expect(await a.createSession(s)).toEqual(s);
        expect(await a.getSessionByTokenHash(s.tokenHash)).toEqual(s);
        expect(await a.getSessionByTokenHash("nope")).toBeNull();
      });
      it("preserves an empty amr", async () => {
        const u = await user();
        const s = await a.createSession(mkSession(u, { amr: [] }));
        expect((await a.getSessionByTokenHash(s.tokenHash))!.amr).toEqual([]);
      });
      it("conflicts on duplicate token hash and id", async () => {
        const u = await user();
        const s = await a.createSession(mkSession(u));
        await expectConflict(a.createSession(mkSession(u, { tokenHash: s.tokenHash })), "tokenHash");
        await expectConflict(a.createSession(mkSession(u, { id: s.id })), "id");
      });
      it("updates expiresAt, lastUsedAt and amr", async () => {
        const u = await user();
        const s = await a.createSession(mkSession(u));
        const got = await a.updateSession(s.id, { expiresAt: at(500), lastUsedAt: at(10), amr: ["pwd", "otp"] });
        expect(got!.expiresAt.getTime()).toBe(at(500).getTime());
        expect(got!.lastUsedAt.getTime()).toBe(at(10).getTime());
        expect(got!.amr).toEqual(["pwd", "otp"]);
        expect(await a.updateSession(id(), { lastUsedAt: at(1) })).toBeNull();
      });
      it("deleteSessionsByUser optionally keeps one", async () => {
        const u = await user();
        const other = await user();
        const s1 = await a.createSession(mkSession(u, { createdAt: at(1) }));
        const s2 = await a.createSession(mkSession(u, { createdAt: at(2) }));
        const os = await a.createSession(mkSession(other));
        expect((await a.listSessionsByUser(u.id)).map((x) => x.id)).toEqual([s1.id, s2.id]);
        await a.deleteSessionsByUser(u.id, s2.id);
        expect((await a.listSessionsByUser(u.id)).map((x) => x.id)).toEqual([s2.id]);
        await a.deleteSessionsByUser(u.id);
        expect(await a.listSessionsByUser(u.id)).toEqual([]);
        expect(await a.getSessionByTokenHash(os.tokenHash)).not.toBeNull();
      });
      it("deleteSession is a no-op when missing; deleteExpiredSessions returns the count", async () => {
        const u = await user();
        await a.deleteSession(id());
        await a.createSession(mkSession(u, { expiresAt: at(10) }));
        await a.createSession(mkSession(u, { expiresAt: at(20) }));
        const live = await a.createSession(mkSession(u, { expiresAt: at(30) }));
        expect(await a.deleteExpiredSessions(at(20))).toBe(2);
        expect((await a.listSessionsByUser(u.id)).map((s) => s.id)).toEqual([live.id]);
        expect(await a.deleteExpiredSessions(at(20))).toBe(0);
      });
    });

    describe("refresh tokens", () => {
      it("round-trips every field", async () => {
        const u = await user();
        const c = await client();
        const r = mkRefresh(u, { clientId: c.id, scope: "openid profile", amr: ["pwd", "otp"], authTime: at(1), familyCreatedAt: at(1), sessionId: id(), parentId: id(), createdAt: at(2) });
        expect(await a.createRefreshToken(r)).toEqual(r);
        expect(await a.getRefreshTokenByHash(r.tokenHash)).toEqual(r);
        const plain = await a.createRefreshToken(mkRefresh(u));
        expect(plain.clientId).toBeNull();
        expect(plain.scope).toBeNull();
        expect(plain.authTime).toBeNull();
        expect(plain.familyCreatedAt).toBeNull();
        expect(plain.sessionId).toBeNull();
        expect((await a.getRefreshTokenByHash(plain.tokenHash))!.authTime).toBeNull();
        expect((await a.getRefreshTokenByHash(r.tokenHash))!.authTime!.getTime()).toBe(at(1).getTime());
        expect(await a.getRefreshTokenByHash("nope")).toBeNull();
      });
      it("conflicts on duplicate hash and id", async () => {
        const u = await user();
        const r = await a.createRefreshToken(mkRefresh(u));
        await expectConflict(a.createRefreshToken(mkRefresh(u, { tokenHash: r.tokenHash })), "tokenHash");
        await expectConflict(a.createRefreshToken(mkRefresh(u, { id: r.id })), "id");
      });
      it("markRefreshTokenUsed is atomic: exactly one of 10 concurrent calls wins", async () => {
        const u = await user();
        const r = await a.createRefreshToken(mkRefresh(u));
        const results = await Promise.all(Array.from({ length: 10 }, () => a.markRefreshTokenUsed(r.id, at(5))));
        expect(results.filter((x) => x !== null)).toHaveLength(1);
        const got = (await a.getRefreshTokenByHash(r.tokenHash))!;
        expect(got.usedAt!.getTime()).toBe(at(5).getTime());
        expect(await a.markRefreshTokenUsed(r.id, at(6))).toBeNull();
      });
      it("markRefreshTokenUsed refuses revoked and missing tokens", async () => {
        const u = await user();
        const r = await a.createRefreshToken(mkRefresh(u, { revokedAt: at(1) }));
        expect(await a.markRefreshTokenUsed(r.id, at(2))).toBeNull();
        expect(await a.markRefreshTokenUsed(id(), at(2))).toBeNull();
      });
      it("revokes a family without touching others, keeping earlier revocation times", async () => {
        const u = await user();
        const fam = id();
        const r1 = await a.createRefreshToken(mkRefresh(u, { familyId: fam, revokedAt: at(1) }));
        const r2 = await a.createRefreshToken(mkRefresh(u, { familyId: fam }));
        const o = await a.createRefreshToken(mkRefresh(u));
        await a.revokeRefreshTokenFamily(fam, at(9));
        expect((await a.getRefreshTokenByHash(r1.tokenHash))!.revokedAt!.getTime()).toBe(at(1).getTime());
        expect((await a.getRefreshTokenByHash(r2.tokenHash))!.revokedAt!.getTime()).toBe(at(9).getTime());
        expect((await a.getRefreshTokenByHash(o.tokenHash))!.revokedAt).toBeNull();
      });
      it("both ways of revoking cover used tokens (access tokens are checked against the row they were issued with)", async () => {
        const u = await user();
        const revokedAt = async (x: RefreshToken) => (await a.getRefreshTokenByHash(x.tokenHash))!.revokedAt?.getTime();
        const byFamily = await a.createRefreshToken(mkRefresh(u));
        await a.markRefreshTokenUsed(byFamily.id, at(1));
        await a.revokeRefreshTokenFamily(byFamily.familyId, at(9));
        expect(await revokedAt(byFamily)).toBe(at(9).getTime());
        const byUser = await a.createRefreshToken(mkRefresh(u, { usedAt: at(1) }));
        const bySession = await a.createRefreshToken(mkRefresh(u, { usedAt: at(1), sessionId: "s-1" }));
        await a.revokeRefreshTokensByUser(u.id, at(10), { sessionId: "s-1" });
        expect([await revokedAt(byUser), await revokedAt(bySession)]).toEqual([undefined, at(10).getTime()]);
        await a.revokeRefreshTokensByUser(u.id, at(11));
        expect(await revokedAt(byUser)).toBe(at(11).getTime());
      });
      it("revokeRefreshTokensByUser revokes all of a user's tokens; with clientId only that client's", async () => {
        const u = await user();
        const other = await user();
        const c1 = await client();
        const c2 = await client();
        const tFirst = await a.createRefreshToken(mkRefresh(u));
        const t1 = await a.createRefreshToken(mkRefresh(u, { clientId: c1.id }));
        const t2 = await a.createRefreshToken(mkRefresh(u, { clientId: c2.id }));
        const to = await a.createRefreshToken(mkRefresh(other, { clientId: c1.id }));
        const revoked = async (x: RefreshToken): Promise<boolean> => (await a.getRefreshTokenByHash(x.tokenHash))!.revokedAt !== null;

        await a.revokeRefreshTokensByUser(u.id, at(5), { clientId: c1.id });
        expect([await revoked(tFirst), await revoked(t1), await revoked(t2), await revoked(to)]).toEqual([false, true, false, false]);

        await a.revokeRefreshTokensByUser(u.id, at(6));
        expect([await revoked(tFirst), await revoked(t1), await revoked(t2), await revoked(to)]).toEqual([true, true, true, false]);
        expect((await a.getRefreshTokenByHash(t1.tokenHash))!.revokedAt!.getTime()).toBe(at(5).getTime());
      });
      it("revokeRefreshTokensByUser with sessionId revokes only that session's tokens of that user", async () => {
        const u = await user();
        const other = await user();
        const sid = id();
        const mine = await a.createRefreshToken(mkRefresh(u, { sessionId: sid }));
        const otherSession = await a.createRefreshToken(mkRefresh(u, { sessionId: id() }));
        const noSession = await a.createRefreshToken(mkRefresh(u));
        const othersUser = await a.createRefreshToken(mkRefresh(other, { sessionId: sid }));
        await a.revokeRefreshTokensByUser(u.id, at(5), { sessionId: sid });
        const revoked = async (x: RefreshToken): Promise<boolean> => (await a.getRefreshTokenByHash(x.tokenHash))!.revokedAt !== null;
        expect([await revoked(mine), await revoked(otherSession), await revoked(noSession), await revoked(othersUser)]).toEqual([true, false, false, false]);
      });
      it("revokeRefreshTokensByUser with exceptFamilyId spares that family, alone and combined with clientId and sessionId", async () => {
        const c = await client();
        const sid = id();
        const run = async (opts: { clientId?: string; sessionId?: string }): Promise<boolean[]> => {
          const u = await user();
          const other = await user();
          const keep = id();
          const both = { clientId: c.id, sessionId: sid };
          const rows = [
            mkRefresh(u, { familyId: keep, ...both }),
            mkRefresh(u, { familyId: keep, usedAt: at(1), ...both }),
            mkRefresh(u, both),
            mkRefresh(u, { clientId: c.id }),
            mkRefresh(u, { sessionId: sid }),
            mkRefresh(u),
            mkRefresh(other, both),
          ];
          for (const r of rows) await a.createRefreshToken(r);
          await a.revokeRefreshTokensByUser(u.id, at(5), { ...opts, exceptFamilyId: keep });
          return Promise.all(rows.map(async (r) => (await a.getRefreshTokenByHash(r.tokenHash))!.revokedAt !== null));
        };
        expect(await run({})).toEqual([false, false, true, true, true, true, false]);
        expect(await run({ clientId: c.id })).toEqual([false, false, true, true, false, false, false]);
        expect(await run({ sessionId: sid })).toEqual([false, false, true, false, true, false, false]);
        expect(await run({ clientId: c.id, sessionId: sid })).toEqual([false, false, true, false, false, false, false]);
      });
      it("no refresh token outlives a revocation that ran while tokens were being rotated", async () => {
        const u = await user();
        for (let round = 0; round < 2; round++) {
          const familyId = id();
          const stored: RefreshToken[] = [];
          // What a refresh does (core/auth.ts, provider/tenant.ts): store the child, re-read the parent, and if that is revoked revoke the family.
          const rotate = async (parent: RefreshToken, steps: number): Promise<void> => {
            for (let i = 0; i < steps; i++) {
              const child = await a.createRefreshToken(mkRefresh(u, { familyId, parentId: parent.id }));
              stored.push(child);
              if ((await a.getRefreshTokenByHash(parent.tokenHash))!.revokedAt) return a.revokeRefreshTokenFamily(familyId, at(3));
              parent = child;
            }
          };
          await Promise.all(Array.from({ length: 1500 }, () => a.createRefreshToken(mkRefresh(u, { familyId, usedAt: at(1) })))); // makes the revocation take a while
          const parents = await Promise.all(Array.from({ length: 8 }, () => a.createRefreshToken(mkRefresh(u, { familyId }))));
          const rotations = parents.map((p) => rotate(p, 100)); // 100: far more than fit into one revocation
          await a.getRefreshTokenByHash(parents[0]!.tokenHash);
          await (round % 2 ? a.revokeRefreshTokensByUser(u.id, at(2)) : a.revokeRefreshTokenFamily(familyId, at(2)));
          await Promise.all(rotations);
          for (const c of stored) expect((await a.getRefreshTokenByHash(c.tokenHash))!.revokedAt).not.toBeNull();
        }
      });
    });

    describe("verification tokens", () => {
      it("round-trips data and null data", async () => {
        const u = await user();
        const withData = mkVerification(t.id, u.id, {
          type: "webauthn_challenge",
          data: { challenge: "abc", n: 1, nested: { list: [1, "a", null] } },
        });
        const without = mkVerification(t.id, u.id);
        expect(await a.createVerificationToken(withData)).toEqual(withData);
        expect(await a.createVerificationToken(without)).toEqual(without);
        expect(await a.getVerificationToken(withData.tokenHash, "webauthn_challenge")).toEqual(withData);
        expect((await a.getVerificationToken(without.tokenHash, "email_verification"))!.data).toBeNull();
      });
      it("getVerificationToken does not consume and respects type", async () => {
        const u = await user();
        const v = await a.createVerificationToken(mkVerification(t.id, u.id, { type: "mfa_pending" }));
        expect(await a.getVerificationToken(v.tokenHash, "mfa_pending")).toEqual(v);
        expect(await a.getVerificationToken(v.tokenHash, "mfa_pending")).toEqual(v);
        expect(await a.getVerificationToken(v.tokenHash, "password_reset")).toBeNull();
        expect(await a.getVerificationToken("nope", "mfa_pending")).toBeNull();
      });
      it("conflicts on duplicate hash", async () => {
        const v = await a.createVerificationToken(mkVerification(t.id, "x"));
        await expectConflict(a.createVerificationToken(mkVerification(t.id, "y", { tokenHash: v.tokenHash })), "tokenHash");
      });
      it("consume returns the token once, even when expired, and only for the right type", async () => {
        const v = await a.createVerificationToken(mkVerification(t.id, "x", { expiresAt: at(-1000), type: "password_reset", data: { k: 1 } }));
        expect(await a.consumeVerificationToken(v.tokenHash, "email_verification")).toBeNull();
        expect(await a.consumeVerificationToken(v.tokenHash, "password_reset")).toEqual(v);
        expect(await a.consumeVerificationToken(v.tokenHash, "password_reset")).toBeNull();
        expect(await a.getVerificationToken(v.tokenHash, "password_reset")).toBeNull();
      });
      it("consume is atomic: exactly one of 10 concurrent calls wins", async () => {
        const v = await a.createVerificationToken(mkVerification(t.id, "x"));
        const results = await Promise.all(Array.from({ length: 10 }, () => a.consumeVerificationToken(v.tokenHash, v.type)));
        expect(results.filter((x) => x !== null)).toHaveLength(1);
      });
      it("deleteVerificationTokens is scoped to tenant, identifier and type", async () => {
        const t2 = await a.createTenant(mkTenant());
        const keepType = await a.createVerificationToken(mkVerification(t.id, "same", { type: "password_reset" }));
        const keepId = await a.createVerificationToken(mkVerification(t.id, "different"));
        const keepTenant = await a.createVerificationToken(mkVerification(t2.id, "same"));
        const gone1 = await a.createVerificationToken(mkVerification(t.id, "same"));
        const gone2 = await a.createVerificationToken(mkVerification(t.id, "same"));
        await a.deleteVerificationTokens(t.id, "same", "email_verification");
        expect(await a.getVerificationToken(gone1.tokenHash, gone1.type)).toBeNull();
        expect(await a.getVerificationToken(gone2.tokenHash, gone2.type)).toBeNull();
        expect(await a.getVerificationToken(keepType.tokenHash, keepType.type)).not.toBeNull();
        expect(await a.getVerificationToken(keepId.tokenHash, keepId.type)).not.toBeNull();
        expect(await a.getVerificationToken(keepTenant.tokenHash, keepTenant.type)).not.toBeNull();
      });
    });

    describe("roles and RBAC", () => {
      it("round-trips, looks up by id and per-tenant name", async () => {
        const t2 = await a.createTenant(mkTenant());
        const r = mkRole(t.id, { name: "admin", description: "Admins", createdAt: at(3) });
        expect(await a.createRole(r)).toEqual(r);
        expect(await a.getRoleById(r.id)).toEqual(r);
        expect(await a.getRoleByName(t.id, "admin")).toEqual(r);
        expect(await a.getRoleByName(t2.id, "admin")).toBeNull();
        expect(await a.getRoleById(id())).toBeNull();
        expect((await a.createRole(mkRole(t.id))).description).toBeNull();
      });
      it("name is unique per tenant, not globally", async () => {
        const t2 = await a.createTenant(mkTenant());
        await a.createRole(mkRole(t.id, { name: "admin" }));
        await expectConflict(a.createRole(mkRole(t.id, { name: "admin" })), "name");
        const other = await a.createRole(mkRole(t2.id, { name: "admin" }));
        expect((await a.getRoleByName(t2.id, "admin"))!.id).toBe(other.id);
      });
      it("conflicts on duplicate id", async () => {
        const r = await a.createRole(mkRole(t.id));
        await expectConflict(a.createRole(mkRole(t.id, { id: r.id })), "id");
      });
      it("updateRole renames and re-describes, conflicts on a taken name, and ignores a missing role", async () => {
        const t2 = await a.createTenant(mkTenant());
        const r = await a.createRole(mkRole(t.id, { name: "staff", description: "Old", createdAt: at(5) }));
        await a.createRole(mkRole(t.id, { name: "taken" }));
        await a.createRole(mkRole(t2.id, { name: "free" }));
        await a.addPermissionToRole(r.id, "x:y");
        const renamed = await a.updateRole(r.id, { name: "crew" });
        expect(renamed).toEqual({ ...r, name: "crew" });
        expect((await a.getRoleByName(t.id, "crew"))!.id).toBe(r.id);
        expect(await a.getRoleByName(t.id, "staff")).toBeNull();
        expect(await a.listRolePermissions(r.id)).toEqual(["x:y"]);
        expect((await a.updateRole(r.id, { description: null }))!.description).toBeNull();
        expect((await a.updateRole(r.id, {}))!.name).toBe("crew");
        await expectConflict(a.updateRole(r.id, { name: "taken" }), "name");
        expect((await a.getRoleById(r.id))!.name).toBe("crew");
        // The same name in another tenant is fine, and renaming to the current name is not a conflict.
        expect((await a.updateRole(r.id, { name: "free" }))!.name).toBe("free");
        expect((await a.updateRole(r.id, { name: "free" }))!.name).toBe("free");
        expect(await a.updateRole(id(), { name: "nope" })).toBeNull();
      });
      it("listRoleAssignments returns every scope of one role, ordered by createdAt, user, scope", async () => {
        const [u1, u2] = [await user(), await user()];
        const [first, second] = [u1.id, u2.id].sort();
        const r = await a.createRole(mkRole(t.id));
        const other = await a.createRole(mkRole(t.id));
        await a.assignRole(mkAssign(second!, r.id, null, { createdAt: at(1) }));
        await a.assignRole(mkAssign(first!, r.id, "ws1", { createdAt: at(2) }));
        await a.assignRole(mkAssign(first!, r.id, null, { createdAt: at(2) }));
        await a.assignRole(mkAssign(first!, other.id, null, { createdAt: at(0) }));
        const rows = await a.listRoleAssignments(r.id);
        expect(rows.map((x) => [x.userId, x.scope])).toEqual([
          [second, null],
          [first, null],
          [first, "ws1"],
        ]);
        expect(rows[0]).toEqual(mkAssign(second!, r.id, null, { createdAt: at(1) }));
        expect(await a.listRoleAssignments(id())).toEqual([]);
        await a.removeRole(first!, r.id, null);
        expect((await a.listRoleAssignments(r.id)).map((x) => [x.userId, x.scope])).toEqual([
          [second, null],
          [first, "ws1"],
        ]);
      });
      it("lists roles of a tenant ordered by createdAt then id", async () => {
        const t2 = await a.createTenant(mkTenant());
        const r2 = await a.createRole(mkRole(t.id, { createdAt: at(2) }));
        const r1 = await a.createRole(mkRole(t.id, { createdAt: at(1) }));
        await a.createRole(mkRole(t2.id));
        expect((await a.listRoles(t.id)).map((r) => r.id)).toEqual([r1.id, r2.id]);
      });
      it("permissions are idempotent and sorted", async () => {
        const r = await a.createRole(mkRole(t.id));
        await a.addPermissionToRole(r.id, "b");
        await a.addPermissionToRole(r.id, "a");
        await a.addPermissionToRole(r.id, "a");
        expect(await a.listRolePermissions(r.id)).toEqual(["a", "b"]);
        await a.removePermissionFromRole(r.id, "a");
        await a.removePermissionFromRole(r.id, "a");
        expect(await a.listRolePermissions(r.id)).toEqual(["b"]);
        expect(await a.listRolePermissions(id())).toEqual([]);
      });
      it("assignRole is idempotent per (user, role, scope); removeRole targets one scope", async () => {
        const u = await user();
        const r = await a.createRole(mkRole(t.id));
        await a.assignRole(mkAssign(u.id, r.id));
        await a.assignRole(mkAssign(u.id, r.id));
        await a.assignRole(mkAssign(u.id, r.id, "ws1"));
        await a.assignRole(mkAssign(u.id, r.id, "ws1"));
        expect(await a.listUserRoles(u.id)).toHaveLength(2);
        await a.removeRole(u.id, r.id, "ws1");
        let roles = await a.listUserRoles(u.id);
        expect(roles).toHaveLength(1);
        expect(roles[0]!.scope).toBeNull();
        await a.removeRole(u.id, r.id, "ws1");
        await a.removeRole(u.id, r.id, null);
        roles = await a.listUserRoles(u.id);
        expect(roles).toEqual([]);
      });
      it("listUserRoles scope semantics: undefined all, string scope plus unscoped, null unscoped only", async () => {
        const u = await user();
        const rGlobal = await a.createRole(mkRole(t.id, { createdAt: at(1) }));
        const rWs1 = await a.createRole(mkRole(t.id, { createdAt: at(2) }));
        const rWs2 = await a.createRole(mkRole(t.id, { createdAt: at(3) }));
        await a.assignRole(mkAssign(u.id, rGlobal.id, null, { createdAt: at(1) }));
        await a.assignRole(mkAssign(u.id, rWs1.id, "ws1", { createdAt: at(2) }));
        await a.assignRole(mkAssign(u.id, rWs2.id, "ws2", { createdAt: at(3) }));
        const names = (rows: Array<UserRole & { role: Role }>): string[] => rows.map((x) => x.roleId);

        const all = await a.listUserRoles(u.id);
        expect(names(all)).toEqual([rGlobal.id, rWs1.id, rWs2.id]);
        expect(all[0]).toEqual({ ...mkAssign(u.id, rGlobal.id, null, { createdAt: at(1) }), role: rGlobal });
        expect(names(await a.listUserRoles(u.id, "ws1"))).toEqual([rGlobal.id, rWs1.id]);
        expect(names(await a.listUserRoles(u.id, "ws2"))).toEqual([rGlobal.id, rWs2.id]);
        expect(names(await a.listUserRoles(u.id, "other"))).toEqual([rGlobal.id]);
        expect(names(await a.listUserRoles(u.id, null))).toEqual([rGlobal.id]);
      });
      it("listUserPermissions is the union over the same scope semantics, deduplicated", async () => {
        const u = await user();
        const rGlobal = await a.createRole(mkRole(t.id));
        const rWs1 = await a.createRole(mkRole(t.id));
        await a.addPermissionToRole(rGlobal.id, "read");
        await a.addPermissionToRole(rGlobal.id, "shared");
        await a.addPermissionToRole(rWs1.id, "write");
        await a.addPermissionToRole(rWs1.id, "shared");
        await a.assignRole(mkAssign(u.id, rGlobal.id));
        await a.assignRole(mkAssign(u.id, rWs1.id, "ws1"));
        expect(await a.listUserPermissions(u.id)).toEqual(["read", "shared", "write"]);
        expect(await a.listUserPermissions(u.id, "ws1")).toEqual(["read", "shared", "write"]);
        expect(await a.listUserPermissions(u.id, "ws2")).toEqual(["read", "shared"]);
        expect(await a.listUserPermissions(u.id, null)).toEqual(["read", "shared"]);
        expect(await a.listUserPermissions(id())).toEqual([]);
      });
      it("deleting a role removes its permissions and assignments only", async () => {
        const u = await user();
        const r = await a.createRole(mkRole(t.id));
        const keep = await a.createRole(mkRole(t.id));
        await a.addPermissionToRole(r.id, "x");
        await a.addPermissionToRole(keep.id, "y");
        await a.assignRole(mkAssign(u.id, r.id));
        await a.assignRole(mkAssign(u.id, keep.id));
        await a.deleteRole(r.id);
        await a.deleteRole(r.id);
        expect(await a.getRoleById(r.id)).toBeNull();
        expect(await a.listRolePermissions(r.id)).toEqual([]);
        expect((await a.listUserRoles(u.id)).map((x) => x.roleId)).toEqual([keep.id]);
        expect(await a.listUserPermissions(u.id)).toEqual(["y"]);
      });
    });

    describe("MFA factors", () => {
      it("round-trips and lists in order", async () => {
        const u = await user();
        const f2 = mkFactor(u.id, { label: "phone", confirmedAt: at(4), lastUsedStep: 123_456_789, createdAt: at(2) });
        const f1 = mkFactor(u.id, { createdAt: at(1) });
        expect(await a.createMfaFactor(f2)).toEqual(f2);
        await a.createMfaFactor(f1);
        expect(await a.getMfaFactor(f2.id)).toEqual(f2);
        expect(typeof (await a.getMfaFactor(f2.id))!.lastUsedStep).toBe("number");
        expect(await a.getMfaFactor(f1.id)).toEqual(f1);
        expect((await a.listMfaFactors(u.id)).map((f) => f.id)).toEqual([f1.id, f2.id]);
        expect(await a.getMfaFactor(id())).toBeNull();
        await expectConflict(a.createMfaFactor(mkFactor(u.id, { id: f1.id })), "id");
      });
      it("updates confirmedAt and label; missing is a no-op", async () => {
        const u = await user();
        const f = await a.createMfaFactor(mkFactor(u.id));
        const got = await a.updateMfaFactor(f.id, { confirmedAt: at(8), label: "L" });
        expect(got!.label).toBe("L");
        expect(got!.confirmedAt!.getTime()).toBe(at(8).getTime());
        expect((await a.updateMfaFactor(f.id, { label: null }))!.label).toBeNull();
        expect((await a.updateMfaFactor(f.id, { secret: "v2.rotated" }))!.secret).toBe("v2.rotated");
        expect((await a.getMfaFactor(f.id))!.secret).toBe("v2.rotated");
        expect(await a.updateMfaFactor(id(), { label: "x" })).toBeNull();
      });
      it("updateMfaFactor with ifSecret writes only over that secret", async () => {
        const u = await user();
        const f = await a.createMfaFactor(mkFactor(u.id));
        expect(await a.updateMfaFactor(f.id, { secret: "v3.lost" }, "v2.other")).toBeNull();
        expect(await a.getMfaFactor(f.id)).toEqual(f);
        expect(await a.updateMfaFactor(f.id, {}, "v2.other")).toBeNull();
        expect(await a.updateMfaFactor(f.id, {}, f.secret)).toEqual(f);
        expect((await a.updateMfaFactor(f.id, { secret: "v3.new", label: "L" }, f.secret))!).toMatchObject({ secret: "v3.new", label: "L" });
        const won = (await Promise.all(["a", "b", "c", "d"].map((s) => a.updateMfaFactor(f.id, { secret: s }, "v3.new")))).filter(Boolean);
        expect(won).toHaveLength(1);
        expect((await a.getMfaFactor(f.id))!.secret).toBe(won[0]!.secret);
        expect(await a.updateMfaFactor(id(), { secret: "x" }, "x")).toBeNull();
      });
      it("advanceMfaFactorStep accepts increasing steps and rejects replays", async () => {
        const u = await user();
        const f = await a.createMfaFactor(mkFactor(u.id));
        expect((await a.advanceMfaFactorStep(f.id, 100))!.lastUsedStep).toBe(100);
        expect(await a.advanceMfaFactorStep(f.id, 100)).toBeNull();
        expect(await a.advanceMfaFactorStep(f.id, 99)).toBeNull();
        expect((await a.advanceMfaFactorStep(f.id, 101))!.lastUsedStep).toBe(101);
        expect((await a.getMfaFactor(f.id))!.lastUsedStep).toBe(101);
        expect(await a.advanceMfaFactorStep(id(), 1)).toBeNull();
      });
      it("advanceMfaFactorStep is atomic: exactly one of 10 concurrent calls with the same step wins", async () => {
        const u = await user();
        const f = await a.createMfaFactor(mkFactor(u.id));
        const results = await Promise.all(Array.from({ length: 10 }, () => a.advanceMfaFactorStep(f.id, 55_000_000)));
        expect(results.filter((x) => x !== null)).toHaveLength(1);
        expect((await a.getMfaFactor(f.id))!.lastUsedStep).toBe(55_000_000);
      });
      it("deleteMfaFactor removes only that factor; missing is a no-op", async () => {
        const u = await user();
        const f1 = await a.createMfaFactor(mkFactor(u.id));
        const f2 = await a.createMfaFactor(mkFactor(u.id));
        await a.deleteMfaFactor(f1.id);
        await a.deleteMfaFactor(f1.id);
        expect((await a.listMfaFactors(u.id)).map((f) => f.id)).toEqual([f2.id]);
      });
    });

    describe("recovery codes", () => {
      it("replaceRecoveryCodes replaces the user's whole set and nobody else's", async () => {
        const u = await user();
        const other = await user();
        const oc = mkRecovery(other.id);
        await a.replaceRecoveryCodes(other.id, [oc]);
        const first = [mkRecovery(u.id, { createdAt: at(1) }), mkRecovery(u.id, { createdAt: at(2), usedAt: at(5) })];
        await a.replaceRecoveryCodes(u.id, first);
        expect(await a.listRecoveryCodes(u.id)).toEqual(first);
        const second = [mkRecovery(u.id, { createdAt: at(3) })];
        await a.replaceRecoveryCodes(u.id, second);
        expect(await a.listRecoveryCodes(u.id)).toEqual(second);
        await a.replaceRecoveryCodes(u.id, []);
        expect(await a.listRecoveryCodes(u.id)).toEqual([]);
        expect(await a.listRecoveryCodes(other.id)).toEqual([oc]);
      });
      it("useRecoveryCode marks a code used once and rejects unknown codes", async () => {
        const u = await user();
        const other = await user();
        const c = mkRecovery(u.id);
        await a.replaceRecoveryCodes(u.id, [c]);
        expect(await a.useRecoveryCode(other.id, c.codeHash, at(1))).toBeNull();
        expect(await a.useRecoveryCode(u.id, "nope", at(1))).toBeNull();
        const used = await a.useRecoveryCode(u.id, c.codeHash, at(7));
        expect(used).toMatchObject({ id: c.id, codeHash: c.codeHash });
        expect(used!.usedAt!.getTime()).toBe(at(7).getTime());
        expect(await a.useRecoveryCode(u.id, c.codeHash, at(8))).toBeNull();
        expect((await a.listRecoveryCodes(u.id))[0]!.usedAt!.getTime()).toBe(at(7).getTime());
      });
      it("useRecoveryCode is atomic: exactly one of 10 concurrent calls wins", async () => {
        const u = await user();
        const c = mkRecovery(u.id);
        await a.replaceRecoveryCodes(u.id, [c]);
        const results = await Promise.all(Array.from({ length: 10 }, () => a.useRecoveryCode(u.id, c.codeHash, at(1))));
        expect(results.filter((x) => x !== null)).toHaveLength(1);
      });
      it("the same code hash may exist for two users", async () => {
        const u1 = await user();
        const u2 = await user();
        await a.replaceRecoveryCodes(u1.id, [mkRecovery(u1.id, { codeHash: "same" })]);
        await a.replaceRecoveryCodes(u2.id, [mkRecovery(u2.id, { codeHash: "same" })]);
        expect(await a.useRecoveryCode(u1.id, "same", at(1))).not.toBeNull();
        expect(await a.useRecoveryCode(u2.id, "same", at(1))).not.toBeNull();
      });
    });

    describe("passkeys", () => {
      it("round-trips every field and lists in order", async () => {
        const u = await user();
        const p2 = mkPasskey(u, {
          counter: 4_000_000_000,
          transports: ["usb", "nfc"],
          deviceType: "singleDevice",
          backedUp: false,
          name: "Key",
          createdAt: at(2),
          lastUsedAt: at(9),
        });
        const p1 = mkPasskey(u, { transports: [], createdAt: at(1) });
        expect(await a.createPasskey(p2)).toEqual(p2);
        await a.createPasskey(p1);
        expect(await a.getPasskey(p2.id)).toEqual(p2);
        expect(typeof (await a.getPasskey(p2.id))!.counter).toBe("number");
        expect(await a.getPasskey(p1.id)).toEqual(p1);
        expect((await a.listPasskeysByUser(u.id)).map((p) => p.id)).toEqual([p1.id, p2.id]);
        expect(await a.getPasskey("nope")).toBeNull();
      });
      it("conflicts on duplicate credential id, even across tenants", async () => {
        const t2 = await a.createTenant(mkTenant());
        const u = await user();
        const u2 = await user({}, t2);
        const p = await a.createPasskey(mkPasskey(u));
        await expectConflict(a.createPasskey(mkPasskey(u2, { id: p.id })), "id");
      });
      it("updates counter, lastUsedAt, name, backedUp; missing is a no-op", async () => {
        const u = await user();
        const p = await a.createPasskey(mkPasskey(u, { backedUp: false }));
        const got = await a.updatePasskey(p.id, { counter: 5, lastUsedAt: at(6), name: "Renamed", backedUp: true });
        expect(got).toMatchObject({ counter: 5, name: "Renamed", backedUp: true, publicKey: p.publicKey });
        expect(got!.lastUsedAt!.getTime()).toBe(at(6).getTime());
        expect(await a.updatePasskey("nope", { counter: 1 })).toBeNull();
      });
      it("deletePasskey removes only that passkey; missing is a no-op", async () => {
        const u = await user();
        const p1 = await a.createPasskey(mkPasskey(u));
        const p2 = await a.createPasskey(mkPasskey(u));
        await a.deletePasskey(p1.id);
        await a.deletePasskey(p1.id);
        expect((await a.listPasskeysByUser(u.id)).map((p) => p.id)).toEqual([p2.id]);
      });
    });

    describe("OAuth clients", () => {
      it("round-trips every field", async () => {
        const c = mkClient(t.id, {
          name: "Web",
          secretHash: "hash",
          redirectUris: ["https://a/cb", "https://b/cb"],
          postLogoutRedirectUris: ["https://a/out"],
          grantTypes: ["authorization_code", "client_credentials"],
          scopes: ["openid", "email", "offline_access"],
          tokenEndpointAuthMethod: "client_secret_basic",
          firstParty: true,
          metadata: { logo: "x", n: [1, 2] },
          createdAt: at(1),
          updatedAt: at(2),
        });
        expect(await a.createClient(c)).toEqual(c);
        expect(await a.getClient(c.id)).toEqual(c);
        expect(await a.getClient("nope")).toBeNull();
        const empty = await a.createClient(mkClient(t.id, { redirectUris: [], scopes: [], grantTypes: [] }));
        expect(await a.getClient(empty.id)).toMatchObject({ redirectUris: [], scopes: [], grantTypes: [], secretHash: null });
      });
      it("conflicts on duplicate id and returns copies", async () => {
        const c = await client();
        await expectConflict(a.createClient(mkClient(t.id, { id: c.id })), "id");
        c.redirectUris.push("mutated");
        c.metadata.k = "mutated";
        const got = (await a.getClient(c.id))!;
        expect(got.redirectUris).toEqual(["https://app.example/cb"]);
        expect(got.metadata).toEqual({});
      });
      it("lists per tenant in createdAt, id order", async () => {
        const t2 = await a.createTenant(mkTenant());
        const c2 = await client({ createdAt: at(2) });
        const c1 = await client({ createdAt: at(1) });
        await client({}, t2);
        expect((await a.listClients(t.id)).map((c) => c.id)).toEqual([c1.id, c2.id]);
      });
      it("updates fields; missing is a no-op", async () => {
        const c = await client();
        const got = await a.updateClient(c.id, {
          name: "Renamed",
          redirectUris: ["https://z/cb"],
          scopes: ["openid"],
          secretHash: "h",
          firstParty: true,
          metadata: { a: 1 },
          updatedAt: at(9),
        });
        expect(got).toMatchObject({ name: "Renamed", redirectUris: ["https://z/cb"], scopes: ["openid"], secretHash: "h", firstParty: true, metadata: { a: 1 }, tenantId: t.id });
        expect(got!.updatedAt.getTime()).toBe(at(9).getTime());
        expect(await a.updateClient("nope", { name: "x" })).toBeNull();
      });
      it("delete cascades to codes, consents and refresh tokens of that client only", async () => {
        const u = await user();
        const c = await client();
        const keep = await client();
        const rc = await a.createRefreshToken(mkRefresh(u, { clientId: c.id }));
        const rk = await a.createRefreshToken(mkRefresh(u, { clientId: keep.id }));
        const rp = await a.createRefreshToken(mkRefresh(u));
        const codeC = await a.createAuthorizationCode(mkCode(u, c.id));
        const codeK = await a.createAuthorizationCode(mkCode(u, keep.id));
        await a.upsertConsent(mkConsent(u.id, c.id));
        await a.upsertConsent(mkConsent(u.id, keep.id));

        await a.deleteClient(c.id);
        await a.deleteClient(c.id);

        expect(await a.getClient(c.id)).toBeNull();
        expect(await a.getRefreshTokenByHash(rc.tokenHash)).toBeNull();
        expect(await a.getAuthorizationCode(codeC.codeHash)).toBeNull();
        expect(await a.getConsent(u.id, c.id)).toBeNull();
        expect(await a.getRefreshTokenByHash(rk.tokenHash)).not.toBeNull();
        expect(await a.getRefreshTokenByHash(rp.tokenHash)).not.toBeNull();
        expect(await a.getAuthorizationCode(codeK.codeHash)).not.toBeNull();
        expect((await a.listConsentsByUser(u.id)).map((x) => x.clientId)).toEqual([keep.id]);
        expect(await a.getUserById(u.id)).not.toBeNull();
      });
    });

    describe("authorization codes", () => {
      it("round-trips every field", async () => {
        const u = await user();
        const c = await client();
        const code = mkCode(u, c.id, {
          nonce: "n-1",
          amr: ["pwd", "otp"],
          authTime: at(3),
          sessionId: id(),
          usedAt: at(4),
          familyId: id(),
          createdAt: at(2),
        });
        expect(await a.createAuthorizationCode(code)).toEqual(code);
        expect(await a.getAuthorizationCode(code.codeHash)).toEqual(code);
        const plain = await a.createAuthorizationCode(mkCode(u, c.id));
        expect(plain).toMatchObject({ nonce: null, sessionId: null, usedAt: null, familyId: null });
        expect(await a.getAuthorizationCode("nope")).toBeNull();
        // Using or cancelling a code keeps the session it came from.
        expect((await a.markAuthorizationCodeUsed(plain.codeHash, at(5), null))!.sessionId).toBeNull();
        const bound = await a.createAuthorizationCode(mkCode(u, c.id, { sessionId: "sess-1" }));
        expect((await a.markAuthorizationCodeUsed(bound.codeHash, at(5), id()))!.sessionId).toBe("sess-1");
      });
      it("conflicts on duplicate code hash", async () => {
        const u = await user();
        const c = await client();
        const code = await a.createAuthorizationCode(mkCode(u, c.id));
        await expectConflict(a.createAuthorizationCode(mkCode(u, c.id, { codeHash: code.codeHash })), "codeHash");
      });
      it("markAuthorizationCodeUsed records usedAt and familyId once", async () => {
        const u = await user();
        const c = await client();
        const code = await a.createAuthorizationCode(mkCode(u, c.id));
        const fam = id();
        const used = await a.markAuthorizationCodeUsed(code.codeHash, at(5), fam);
        expect(used).toMatchObject({ codeHash: code.codeHash, familyId: fam });
        expect(used!.usedAt!.getTime()).toBe(at(5).getTime());
        expect(await a.markAuthorizationCodeUsed(code.codeHash, at(6), id())).toBeNull();
        expect(await a.markAuthorizationCodeUsed("nope", at(6), null)).toBeNull();
        const stored = (await a.getAuthorizationCode(code.codeHash))!;
        expect(stored.familyId).toBe(fam);
        expect(stored.usedAt!.getTime()).toBe(at(5).getTime());
      });
      it("markAuthorizationCodeUsed is atomic: exactly one of 10 concurrent calls wins", async () => {
        const u = await user();
        const c = await client();
        const code = await a.createAuthorizationCode(mkCode(u, c.id));
        const results = await Promise.all(Array.from({ length: 10 }, () => a.markAuthorizationCodeUsed(code.codeHash, at(1), id())));
        expect(results.filter((x) => x !== null)).toHaveLength(1);
      });
      it("invalidateAuthorizationCodesByUser marks only that user's unused codes used", async () => {
        const u = await user();
        const other = await user();
        const c = await client();
        const used = await a.createAuthorizationCode(mkCode(u, c.id));
        const fam = id();
        await a.markAuthorizationCodeUsed(used.codeHash, at(1), fam);
        const live = await a.createAuthorizationCode(mkCode(u, c.id));
        const theirs = await a.createAuthorizationCode(mkCode(other, c.id));
        expect(await a.invalidateAuthorizationCodesByUser(u.id, at(5))).toBe(1);
        expect(await a.getAuthorizationCode(live.codeHash)).toMatchObject({ usedAt: at(5), familyId: null });
        expect(await a.getAuthorizationCode(used.codeHash)).toMatchObject({ usedAt: at(1), familyId: fam });
        expect((await a.getAuthorizationCode(theirs.codeHash))!.usedAt).toBeNull();
        expect(await a.markAuthorizationCodeUsed(live.codeHash, at(6), id())).toBeNull();
        expect(await a.invalidateAuthorizationCodesByUser(u.id, at(7))).toBe(0);
      });
      it("deleteExpiredAuthorizationCodes removes expired codes and returns the count", async () => {
        const u = await user();
        const c = await client();
        await a.createAuthorizationCode(mkCode(u, c.id, { expiresAt: at(10) }));
        await a.createAuthorizationCode(mkCode(u, c.id, { expiresAt: at(20) }));
        const live = await a.createAuthorizationCode(mkCode(u, c.id, { expiresAt: at(30) }));
        expect(await a.deleteExpiredAuthorizationCodes(at(20))).toBe(2);
        expect(await a.getAuthorizationCode(live.codeHash)).not.toBeNull();
        expect(await a.deleteExpiredAuthorizationCodes(at(20))).toBe(0);
      });
    });

    describe("consents", () => {
      it("upsert inserts, then replaces scopes and updatedAt", async () => {
        const u = await user();
        const c = await client();
        const first = mkConsent(u.id, c.id, { scopes: ["openid", "email"], createdAt: at(1), updatedAt: at(1) });
        expect(await a.upsertConsent(first)).toEqual(first);
        expect(await a.getConsent(u.id, c.id)).toEqual(first);
        const second = await a.upsertConsent(mkConsent(u.id, c.id, { scopes: ["openid"], createdAt: at(5), updatedAt: at(5) }));
        expect(second.scopes).toEqual(["openid"]);
        expect(second.updatedAt.getTime()).toBe(at(5).getTime());
        expect(await a.listConsentsByUser(u.id)).toHaveLength(1);
        expect((await a.getConsent(u.id, c.id))!.scopes).toEqual(["openid"]);
      });
      it("concurrent upserts leave exactly one row", async () => {
        const u = await user();
        const c = await client();
        await Promise.all(Array.from({ length: 10 }, (_, i) => a.upsertConsent(mkConsent(u.id, c.id, { scopes: [`s${i}`] }))));
        expect(await a.listConsentsByUser(u.id)).toHaveLength(1);
      });
      it("lists a user's consents in createdAt order, deletes one, missing is a no-op", async () => {
        const u = await user();
        const c1 = await client();
        const c2 = await client();
        await a.upsertConsent(mkConsent(u.id, c2.id, { createdAt: at(2) }));
        await a.upsertConsent(mkConsent(u.id, c1.id, { createdAt: at(1) }));
        expect((await a.listConsentsByUser(u.id)).map((x) => x.clientId)).toEqual([c1.id, c2.id]);
        expect(await a.getConsent(u.id, id())).toBeNull();
        await a.deleteConsent(u.id, c1.id);
        await a.deleteConsent(u.id, c1.id);
        expect((await a.listConsentsByUser(u.id)).map((x) => x.clientId)).toEqual([c2.id]);
      });
      it("returns copies", async () => {
        const u = await user();
        const c = await client();
        const saved = await a.upsertConsent(mkConsent(u.id, c.id, { scopes: ["a"] }));
        saved.scopes.push("mutated");
        expect((await a.getConsent(u.id, c.id))!.scopes).toEqual(["a"]);
      });
    });

    describe("API keys", () => {
      it("creates and reads by id and by publicId, round-tripping every field", async () => {
        const u = await user();
        const k = mkApiKey(t.id, {
          userId: u.id,
          name: "ci",
          scopes: ["read:posts", "write:*"],
          expiresAt: at(9_000),
          lastUsedAt: at(5),
          revokedAt: at(7),
          createdAt: at(1),
        });
        expect(await a.createApiKey(k)).toEqual(k);
        expect(await a.getApiKey(k.id)).toEqual(k);
        expect(await a.getApiKeyByPublicId(k.publicId)).toEqual(k);
      });
      it("round-trips a service key (null owner, no expiry) and empty scopes", async () => {
        const k = mkApiKey(t.id);
        const saved = await a.createApiKey(k);
        expect(saved.userId).toBeNull();
        expect(saved.expiresAt).toBeNull();
        expect(saved.scopes).toEqual([]);
        expect(await a.getApiKey(k.id)).toEqual(k);
      });
      it("missing lookups return null", async () => {
        expect(await a.getApiKey(id())).toBeNull();
        expect(await a.getApiKeyByPublicId("nope")).toBeNull();
      });
      it("rejects duplicate id and duplicate publicId (globally, across tenants)", async () => {
        const k = await a.createApiKey(mkApiKey(t.id));
        await expectConflict(a.createApiKey(mkApiKey(t.id, { id: k.id })), "id");
        await expectConflict(a.createApiKey(mkApiKey(t.id, { publicId: k.publicId })), "publicId");
        const other = await a.createTenant(mkTenant());
        await expectConflict(a.createApiKey(mkApiKey(other.id, { publicId: k.publicId })), "publicId");
      });
      it("lists a tenant's keys in createdAt order, optionally by owner, never across tenants", async () => {
        const u1 = await user();
        const u2 = await user();
        const other = await a.createTenant(mkTenant());
        const k2 = await a.createApiKey(mkApiKey(t.id, { userId: u2.id, createdAt: at(2) }));
        const k1 = await a.createApiKey(mkApiKey(t.id, { userId: u1.id, createdAt: at(1) }));
        const k3 = await a.createApiKey(mkApiKey(t.id, { createdAt: at(3) }));
        await a.createApiKey(mkApiKey(other.id, { createdAt: at(0) }));
        expect((await a.listApiKeys(t.id)).map((k) => k.id)).toEqual([k1.id, k2.id, k3.id]);
        expect((await a.listApiKeys(t.id, { userId: u2.id })).map((k) => k.id)).toEqual([k2.id]);
        expect(await a.listApiKeys(t.id, { userId: id() })).toEqual([]);
      });
      it("touchApiKey only moves lastUsedAt forward; missing is a no-op", async () => {
        const k = await a.createApiKey(mkApiKey(t.id));
        await a.touchApiKey(k.id, at(100));
        expect((await a.getApiKey(k.id))!.lastUsedAt!.getTime()).toBe(at(100).getTime());
        await a.touchApiKey(k.id, at(50));
        expect((await a.getApiKey(k.id))!.lastUsedAt!.getTime()).toBe(at(100).getTime());
        await a.touchApiKey(k.id, at(200));
        expect((await a.getApiKey(k.id))!.lastUsedAt!.getTime()).toBe(at(200).getTime());
        await a.touchApiKey(id(), at(1));
      });
      it("revokeApiKey sets revokedAt once (first wins) and returns the stored row; missing returns null", async () => {
        const k = await a.createApiKey(mkApiKey(t.id));
        const first = await a.revokeApiKey(k.id, at(10));
        expect(first!.revokedAt!.getTime()).toBe(at(10).getTime());
        expect(first!.secretHash).toBe(k.secretHash);
        const again = await a.revokeApiKey(k.id, at(99));
        expect(again!.revokedAt!.getTime()).toBe(at(10).getTime());
        expect((await a.getApiKey(k.id))!.revokedAt!.getTime()).toBe(at(10).getTime());
        expect(await a.revokeApiKey(id(), at(1))).toBeNull();
      });
      it("deleting a user removes that user's keys but keeps service keys and other users' keys", async () => {
        const u1 = await user();
        const u2 = await user();
        const mine = await a.createApiKey(mkApiKey(t.id, { userId: u1.id }));
        const theirs = await a.createApiKey(mkApiKey(t.id, { userId: u2.id }));
        const service = await a.createApiKey(mkApiKey(t.id));
        await a.deleteUser(u1.id);
        expect(await a.getApiKey(mine.id)).toBeNull();
        expect(await a.getApiKeyByPublicId(mine.publicId)).toBeNull();
        expect(await a.getApiKey(theirs.id)).not.toBeNull();
        expect(await a.getApiKey(service.id)).not.toBeNull();
      });
      it("deleting a tenant removes its keys (owned and service) and leaves other tenants'", async () => {
        const other = await a.createTenant(mkTenant());
        const u = await user();
        const owned = await a.createApiKey(mkApiKey(t.id, { userId: u.id }));
        const service = await a.createApiKey(mkApiKey(t.id));
        const keep = await a.createApiKey(mkApiKey(other.id));
        await a.deleteTenant(t.id);
        expect(await a.getApiKey(owned.id)).toBeNull();
        expect(await a.getApiKey(service.id)).toBeNull();
        expect(await a.getApiKey(keep.id)).not.toBeNull();
        expect(await a.listApiKeys(t.id)).toEqual([]);
      });
      it("returns copies", async () => {
        const saved = await a.createApiKey(mkApiKey(t.id, { scopes: ["a"] }));
        saved.scopes.push("mutated");
        expect((await a.getApiKey(saved.id))!.scopes).toEqual(["a"]);
        (await a.getApiKey(saved.id))!.scopes.push("x");
        expect((await a.getApiKey(saved.id))!.scopes).toEqual(["a"]);
      });
    });

    describe("tenant settings", () => {
      const custom = {
        signUpPolicy: "domain" as const,
        allowedDomains: ["acme.com", "acme.io"],
        enforceSso: true,
        autoJoin: { enabled: true, roles: ["member", "viewer"] },
      };
      it("a new tenant carries the defaults and they round-trip", async () => {
        expect(t.settings).toEqual(defaultTenantSettings());
        expect((await a.getTenant(t.id))!.settings).toEqual({
          signUpPolicy: "open",
          allowedDomains: [],
          enforceSso: false,
          autoJoin: { enabled: false, roles: [] },
        });
      });
      it("round-trips custom settings on create and on update, and updates leave them alone otherwise", async () => {
        const x = await a.createTenant(mkTenant({ settings: custom }));
        expect(x.settings).toEqual(custom);
        expect((await a.getTenant(x.id))!.settings).toEqual(custom);
        expect((await a.listTenants()).find((y) => y.id === x.id)!.settings).toEqual(custom);

        const next = { ...custom, signUpPolicy: "invite-only" as const, allowedDomains: [], autoJoin: { enabled: false, roles: [] } };
        expect((await a.updateTenant(t.id, { settings: next, updatedAt: at(5) }))!.settings).toEqual(next);
        expect((await a.getTenant(t.id))!.settings).toEqual(next);
        await a.updateTenant(t.id, { name: "Renamed", updatedAt: at(6) });
        expect((await a.getTenant(t.id))!.settings).toEqual(next);
      });
      it("returns copies", async () => {
        const x = await a.createTenant(mkTenant({ settings: structuredClone(custom) }));
        x.settings.allowedDomains.push("mutated.com");
        (await a.getTenant(x.id))!.settings.autoJoin.roles.push("mutated");
        expect((await a.getTenant(x.id))!.settings).toEqual(custom);
      });
    });

    describe("user externalId", () => {
      it("round-trips and looks up inside the tenant only", async () => {
        const t2 = await a.createTenant(mkTenant());
        const u = await user({ externalId: "scim-1" });
        expect(u.externalId).toBe("scim-1");
        expect((await a.getUserById(u.id))!.externalId).toBe("scim-1");
        expect(await a.getUserByExternalId(t.id, "scim-1")).toEqual(u);
        expect(await a.getUserByExternalId(t2.id, "scim-1")).toBeNull();
        expect(await a.getUserByExternalId(t.id, "nope")).toBeNull();
      });
      it("is unique per tenant, not globally", async () => {
        const t2 = await a.createTenant(mkTenant());
        await user({ externalId: "same" });
        await expectConflict(a.createUser(mkUser(t.id, { externalId: "same" })), "externalId");
        await user({ externalId: "same" }, t2);
        expect(await a.getUserByExternalId(t2.id, "same")).not.toBeNull();
      });
      it("null is not a value: any number of users can have none", async () => {
        const u1 = await user();
        const u2 = await user();
        expect(u1.externalId).toBeNull();
        expect(u2.externalId).toBeNull();
        expect((await a.getUserById(u2.id))!.externalId).toBeNull();
      });
      it("can be set, changed and cleared by updateUser, with conflicts reported", async () => {
        const u1 = await user();
        const u2 = await user({ externalId: "taken" });
        expect((await a.updateUser(u1.id, { externalId: "e1" }))!.externalId).toBe("e1");
        expect((await a.getUserByExternalId(t.id, "e1"))!.id).toBe(u1.id);
        await expectConflict(a.updateUser(u1.id, { externalId: "taken" }), "externalId");
        expect((await a.getUserById(u1.id))!.externalId).toBe("e1");
        expect((await a.updateUser(u1.id, { externalId: "e2" }))!.externalId).toBe("e2");
        expect(await a.getUserByExternalId(t.id, "e1")).toBeNull();
        expect((await a.updateUser(u1.id, { externalId: null }))!.externalId).toBeNull();
        expect(await a.getUserByExternalId(t.id, "e2")).toBeNull();
        // clearing frees the value for someone else
        await a.updateUser(u2.id, { externalId: null });
        expect((await a.updateUser(u1.id, { externalId: "taken" }))!.externalId).toBe("taken");
        // unrelated updates keep it
        expect((await a.updateUser(u1.id, { name: "N" }))!.externalId).toBe("taken");
      });
    });

    describe("invitations", () => {
      it("creates and reads by id and by token hash, round-tripping every field", async () => {
        const inviter = await user();
        const invitee = await user();
        const i = mkInvitation(t.id, {
          email: "new@acme.com",
          roles: ["admin", "member"],
          invitedBy: inviter.id,
          expiresAt: at(9_000),
          acceptedAt: at(5),
          acceptedUserId: invitee.id,
          revokedAt: at(7),
          createdAt: at(1),
        });
        expect(await a.createInvitation(i)).toEqual(i);
        expect(await a.getInvitation(i.id)).toEqual(i);
        expect(await a.getInvitationByTokenHash(i.tokenHash)).toEqual(i);
        expect((await a.getInvitation(i.id))!.expiresAt).toBeInstanceOf(Date);
      });
      it("round-trips the minimal shape (no roles, no inviter)", async () => {
        const i = mkInvitation(t.id);
        const saved = await a.createInvitation(i);
        expect(saved.roles).toEqual([]);
        expect(saved.invitedBy).toBeNull();
        expect(saved.acceptedAt).toBeNull();
        expect(saved.acceptedUserId).toBeNull();
        expect(saved.revokedAt).toBeNull();
        expect(await a.getInvitation(i.id)).toEqual(i);
      });
      it("missing lookups return null", async () => {
        expect(await a.getInvitation(id())).toBeNull();
        expect(await a.getInvitationByTokenHash("nope")).toBeNull();
      });
      it("allows one open invitation per tenant and email (conflict on email), any number of closed ones", async () => {
        const other = await a.createTenant(mkTenant());
        const open = await a.createInvitation(mkInvitation(t.id, { email: "one@acme.com" }));
        await expectConflict(a.createInvitation(mkInvitation(t.id, { email: "one@acme.com" })), "email");
        await a.createInvitation(mkInvitation(other.id, { email: "one@acme.com" })); // another tenant
        await a.createInvitation(mkInvitation(t.id, { email: "one@acme.com", revokedAt: at(1) }));
        await a.createInvitation(mkInvitation(t.id, { email: "one@acme.com", acceptedAt: at(1) }));
        await a.revokeInvitation(open.id, at(2));
        await a.createInvitation(mkInvitation(t.id, { email: "one@acme.com" })); // the slot is free again
      });
      it("rejects duplicate id and duplicate token hash (globally, across tenants)", async () => {
        const i = await a.createInvitation(mkInvitation(t.id));
        await expectConflict(a.createInvitation(mkInvitation(t.id, { id: i.id })), "id");
        await expectConflict(a.createInvitation(mkInvitation(t.id, { tokenHash: i.tokenHash })), "tokenHash");
        const other = await a.createTenant(mkTenant());
        await expectConflict(a.createInvitation(mkInvitation(other.id, { tokenHash: i.tokenHash })), "tokenHash");
      });
      it("lists a tenant's invitations in createdAt order, optionally by email, never across tenants", async () => {
        const other = await a.createTenant(mkTenant());
        const i2 = await a.createInvitation(mkInvitation(t.id, { email: "b@acme.com", createdAt: at(2) }));
        const i1 = await a.createInvitation(mkInvitation(t.id, { email: "a@acme.com", createdAt: at(1) }));
        const i3 = await a.createInvitation(mkInvitation(t.id, { email: "a@acme.com", createdAt: at(3), revokedAt: at(4) }));
        await a.createInvitation(mkInvitation(other.id, { email: "a@acme.com", createdAt: at(0) }));
        expect((await a.listInvitations(t.id)).map((i) => i.id)).toEqual([i1.id, i2.id, i3.id]);
        expect((await a.listInvitations(t.id, { email: "a@acme.com" })).map((i) => i.id)).toEqual([i1.id, i3.id]);
        expect(await a.listInvitations(t.id, { email: "zzz@acme.com" })).toEqual([]);
      });

      it("consumeInvitation sets acceptedAt once and returns the row", async () => {
        const i = await a.createInvitation(mkInvitation(t.id, { roles: ["r"] }));
        const got = await a.consumeInvitation(i.tokenHash, at(10));
        expect(got).toMatchObject({ id: i.id, roles: ["r"] });
        expect(got!.acceptedAt!.getTime()).toBe(at(10).getTime());
        expect((await a.getInvitation(i.id))!.acceptedAt!.getTime()).toBe(at(10).getTime());
        expect(await a.consumeInvitation(i.tokenHash, at(11))).toBeNull();
        expect((await a.getInvitation(i.id))!.acceptedAt!.getTime()).toBe(at(10).getTime());
      });
      it("consumeInvitation refuses unknown, expired (also exactly at expiry), revoked and already accepted invitations", async () => {
        expect(await a.consumeInvitation("nope", at(0))).toBeNull();
        const expired = await a.createInvitation(mkInvitation(t.id, { expiresAt: at(50) }));
        expect(await a.consumeInvitation(expired.tokenHash, at(50))).toBeNull();
        expect(await a.consumeInvitation(expired.tokenHash, at(51))).toBeNull();
        expect((await a.getInvitation(expired.id))!.acceptedAt).toBeNull();
        const justBefore = await a.createInvitation(mkInvitation(t.id, { expiresAt: at(50) }));
        expect(await a.consumeInvitation(justBefore.tokenHash, at(49))).not.toBeNull();
        const revoked = await a.createInvitation(mkInvitation(t.id, { revokedAt: at(1) }));
        expect(await a.consumeInvitation(revoked.tokenHash, at(2))).toBeNull();
        expect((await a.getInvitation(revoked.id))!.acceptedAt).toBeNull();
      });
      it("consumeInvitation is atomic: exactly one of 10 concurrent calls wins", async () => {
        const i = await a.createInvitation(mkInvitation(t.id));
        const results = await Promise.all(Array.from({ length: 10 }, () => a.consumeInvitation(i.tokenHash, at(10))));
        expect(results.filter((r) => r !== null)).toHaveLength(1);
      });
      it("setInvitationAcceptedUser records the user once, and only after acceptance", async () => {
        const u1 = await user();
        const u2 = await user();
        const i = await a.createInvitation(mkInvitation(t.id));
        await a.setInvitationAcceptedUser(i.id, u1.id);
        expect((await a.getInvitation(i.id))!.acceptedUserId).toBeNull(); // not accepted yet
        await a.consumeInvitation(i.tokenHash, at(5));
        await a.setInvitationAcceptedUser(i.id, u1.id);
        await a.setInvitationAcceptedUser(i.id, u2.id);
        expect((await a.getInvitation(i.id))!.acceptedUserId).toBe(u1.id);
        await a.setInvitationAcceptedUser(id(), u1.id); // missing: no-op
      });
      it("rotateInvitation replaces the token and expiry; the old token stops working", async () => {
        const i = await a.createInvitation(mkInvitation(t.id, { expiresAt: at(100) }));
        const newHash = id();
        const got = await a.rotateInvitation(i.id, newHash, at(5_000));
        expect(got).toMatchObject({ id: i.id, tokenHash: newHash });
        expect(got!.expiresAt.getTime()).toBe(at(5_000).getTime());
        expect(await a.getInvitationByTokenHash(i.tokenHash)).toBeNull();
        expect((await a.getInvitationByTokenHash(newHash))!.id).toBe(i.id);
        expect(await a.consumeInvitation(i.tokenHash, at(1))).toBeNull();
        expect(await a.consumeInvitation(newHash, at(1))).not.toBeNull();
      });
      it("rotateInvitation revives an expired invitation but never an accepted, revoked or missing one", async () => {
        const expired = await a.createInvitation(mkInvitation(t.id, { expiresAt: at(10) }));
        expect(await a.rotateInvitation(expired.id, id(), at(500))).not.toBeNull();
        const accepted = await a.createInvitation(mkInvitation(t.id, { acceptedAt: at(1) }));
        expect(await a.rotateInvitation(accepted.id, id(), at(500))).toBeNull();
        const revoked = await a.createInvitation(mkInvitation(t.id, { revokedAt: at(1) }));
        expect(await a.rotateInvitation(revoked.id, id(), at(500))).toBeNull();
        expect(await a.rotateInvitation(id(), id(), at(500))).toBeNull();
        expect((await a.getInvitation(accepted.id))!.tokenHash).toBe(accepted.tokenHash);
      });
      it("rotateInvitation conflicts on a token hash that is already taken", async () => {
        const i1 = await a.createInvitation(mkInvitation(t.id));
        const i2 = await a.createInvitation(mkInvitation(t.id));
        await expectConflict(a.rotateInvitation(i2.id, i1.tokenHash, at(500)), "tokenHash");
        expect((await a.getInvitation(i2.id))!.tokenHash).toBe(i2.tokenHash);
      });
      it("revokeInvitation sets revokedAt once (first wins), blocks consumption, and never touches an accepted invitation", async () => {
        const i = await a.createInvitation(mkInvitation(t.id));
        const first = await a.revokeInvitation(i.id, at(10));
        expect(first!.revokedAt!.getTime()).toBe(at(10).getTime());
        expect((await a.revokeInvitation(i.id, at(99)))!.revokedAt!.getTime()).toBe(at(10).getTime());
        expect(await a.consumeInvitation(i.tokenHash, at(11))).toBeNull();

        const accepted = await a.createInvitation(mkInvitation(t.id));
        await a.consumeInvitation(accepted.tokenHash, at(5));
        const after = await a.revokeInvitation(accepted.id, at(6));
        expect(after!.revokedAt).toBeNull();
        expect(after!.acceptedAt).not.toBeNull();
        expect(await a.revokeInvitation(id(), at(1))).toBeNull();
      });
      it("deleting a user clears invitedBy and acceptedUserId but keeps the invitation", async () => {
        const inviter = await user();
        const invitee = await user();
        const bystander = await user();
        const i = await a.createInvitation(mkInvitation(t.id, { invitedBy: inviter.id }));
        await a.consumeInvitation(i.tokenHash, at(5));
        await a.setInvitationAcceptedUser(i.id, invitee.id);
        const j = await a.createInvitation(mkInvitation(t.id, { invitedBy: bystander.id }));
        await a.deleteUser(inviter.id);
        expect(await a.getInvitation(i.id)).toMatchObject({ invitedBy: null, acceptedUserId: invitee.id });
        await a.deleteUser(invitee.id);
        expect(await a.getInvitation(i.id)).toMatchObject({ invitedBy: null, acceptedUserId: null });
        expect((await a.getInvitation(i.id))!.acceptedAt).not.toBeNull();
        expect((await a.getInvitation(j.id))!.invitedBy).toBe(bystander.id);
      });
      it("deleting a tenant removes its invitations and leaves other tenants'", async () => {
        const other = await a.createTenant(mkTenant());
        const mine = await a.createInvitation(mkInvitation(t.id));
        const keep = await a.createInvitation(mkInvitation(other.id));
        await a.deleteTenant(t.id);
        expect(await a.getInvitation(mine.id)).toBeNull();
        expect(await a.getInvitationByTokenHash(mine.tokenHash)).toBeNull();
        expect(await a.listInvitations(t.id)).toEqual([]);
        expect(await a.getInvitation(keep.id)).not.toBeNull();
      });
      it("returns copies", async () => {
        const saved = await a.createInvitation(mkInvitation(t.id, { roles: ["a"] }));
        saved.roles.push("mutated");
        expect((await a.getInvitation(saved.id))!.roles).toEqual(["a"]);
        (await a.getInvitation(saved.id))!.roles.push("x");
        expect((await a.getInvitation(saved.id))!.roles).toEqual(["a"]);
      });
    });

    describe("SSO connections", () => {
      it("creates and reads, round-tripping every field (including a null secret)", async () => {
        const c = mkSso(t.id, { createdAt: at(1), updatedAt: at(2), scopes: ["openid", "groups"] });
        const pub = mkSso(t.id, { clientSecret: null, enabled: false, createdAt: at(3), updatedAt: at(3) });
        expect(await a.createSsoConnection(c)).toEqual(c);
        expect(await a.createSsoConnection(pub)).toEqual(pub);
        expect(await a.getSsoConnection(c.id)).toEqual(c);
        expect(await a.getSsoConnection(pub.id)).toEqual(pub);
        expect((await a.getSsoConnection(c.id))!.createdAt).toBeInstanceOf(Date);
        expect(await a.getSsoConnection(id())).toBeNull();
      });
      it("ids are unique", async () => {
        const c = await a.createSsoConnection(mkSso(t.id));
        await expectConflict(a.createSsoConnection(mkSso(t.id, { id: c.id })), "id");
      });
      it("lists a tenant's connections (disabled included) by createdAt, and only that tenant's", async () => {
        const other = await a.createTenant(mkTenant());
        const second = await a.createSsoConnection(mkSso(t.id, { createdAt: at(5) }));
        const first = await a.createSsoConnection(mkSso(t.id, { createdAt: at(1), enabled: false }));
        await a.createSsoConnection(mkSso(other.id));
        expect((await a.listSsoConnections(t.id)).map((c) => c.id)).toEqual([first.id, second.id]);
        expect(await a.listSsoConnections(`t-${id()}`)).toEqual([]);
      });
      it("updates only the given mutable fields; a missing id returns null", async () => {
        const c = await a.createSsoConnection(mkSso(t.id));
        const u = await a.updateSsoConnection(c.id, {
          name: "Entra",
          enabled: false,
          scopes: ["openid"],
          clientSecret: null,
          clientId: "c2",
          tokenEndpointAuthMethod: "client_secret_post",
          updatedAt: at(9),
        });
        expect(u).toEqual({
          ...c,
          name: "Entra",
          enabled: false,
          scopes: ["openid"],
          clientSecret: null,
          clientId: "c2",
          tokenEndpointAuthMethod: "client_secret_post",
          updatedAt: at(9),
        });
        expect(await a.getSsoConnection(c.id)).toEqual(u);
        const same = await a.updateSsoConnection(c.id, { updatedAt: at(10) });
        expect(same).toMatchObject({ name: "Entra", issuer: c.issuer, tenantId: t.id, updatedAt: at(10) });
        expect(await a.updateSsoConnection(id(), { name: "x" })).toBeNull();
      });
      it("deleteSsoConnection removes one and is a no-op when missing", async () => {
        const c = await a.createSsoConnection(mkSso(t.id));
        const keep = await a.createSsoConnection(mkSso(t.id));
        await a.deleteSsoConnection(c.id);
        await a.deleteSsoConnection(c.id);
        expect(await a.getSsoConnection(c.id)).toBeNull();
        expect(await a.getSsoConnection(keep.id)).not.toBeNull();
      });
      it("deleting a tenant removes its connections and leaves other tenants'", async () => {
        const other = await a.createTenant(mkTenant());
        const mine = await a.createSsoConnection(mkSso(t.id));
        const keep = await a.createSsoConnection(mkSso(other.id));
        await a.deleteTenant(t.id);
        expect(await a.getSsoConnection(mine.id)).toBeNull();
        expect(await a.getSsoConnection(keep.id)).not.toBeNull();
      });
      it("returns copies", async () => {
        const saved = await a.createSsoConnection(mkSso(t.id));
        saved.scopes.push("mutated");
        saved.enabled = false;
        const again = (await a.getSsoConnection(saved.id))!;
        expect(again.scopes).toEqual(["openid", "email", "profile"]);
        expect(again.enabled).toBe(true);
      });
    });

    describe("verified domains", () => {
      it("creates and reads, round-tripping a pending and a verified claim", async () => {
        const pending = mkDomain(t.id, { domain: "pending.example.com", createdAt: at(1) });
        const verified = mkDomain(t.id, { domain: "verified.example.com", verifiedAt: at(9), createdAt: at(2) });
        expect(await a.createTenantDomain(pending)).toEqual(pending);
        expect(await a.createTenantDomain(verified)).toEqual(verified);
        expect(await a.getTenantDomain(pending.id)).toEqual(pending);
        expect(await a.getTenantDomain(verified.id)).toEqual(verified);
        expect(await a.getTenantDomainByName(t.id, "verified.example.com")).toEqual(verified);
        expect((await a.getTenantDomain(verified.id))!.verifiedAt).toBeInstanceOf(Date);
        expect((await a.getTenantDomain(pending.id))!.verifiedAt).toBeNull();
      });
      it("missing lookups return null", async () => {
        expect(await a.getTenantDomain(id())).toBeNull();
        expect(await a.getTenantDomainByName(t.id, "nope.example.com")).toBeNull();
        expect(await a.getVerifiedTenantDomain("nope.example.com")).toBeNull();
      });
      it("a tenant claims a domain once; claims of the same domain by different tenants may coexist while pending", async () => {
        const other = await a.createTenant(mkTenant());
        const d = await a.createTenantDomain(mkDomain(t.id, { domain: "shared.example.com" }));
        await expectConflict(a.createTenantDomain(mkDomain(t.id, { domain: "shared.example.com" })), "domain");
        await expectConflict(a.createTenantDomain(mkDomain(t.id, { id: d.id })), "id");
        await a.createTenantDomain(mkDomain(other.id, { domain: "shared.example.com" }));
        expect((await a.getTenantDomainByName(other.id, "shared.example.com"))!.tenantId).toBe(other.id);
        expect(await a.getVerifiedTenantDomain("shared.example.com")).toBeNull(); // pending claims do not count
      });
      it("getVerifiedTenantDomain finds the verified claim whichever tenant owns it", async () => {
        const other = await a.createTenant(mkTenant());
        await a.createTenantDomain(mkDomain(t.id, { domain: "acme.example.com" }));
        const v = await a.createTenantDomain(mkDomain(other.id, { domain: "acme.example.com", verifiedAt: at(3) }));
        expect(await a.getVerifiedTenantDomain("acme.example.com")).toEqual(v);
      });
      it("only one tenant can hold a verified domain, whether created verified or marked verified", async () => {
        const other = await a.createTenant(mkTenant());
        await a.createTenantDomain(mkDomain(t.id, { domain: "one.example.com", verifiedAt: at(1) }));
        await expectConflict(a.createTenantDomain(mkDomain(other.id, { domain: "one.example.com", verifiedAt: at(2) })), "domain");
        const pending = await a.createTenantDomain(mkDomain(other.id, { domain: "one.example.com" }));
        await expectConflict(a.markTenantDomainVerified(pending.id, at(3)), "domain");
        expect((await a.getTenantDomain(pending.id))!.verifiedAt).toBeNull();
        expect((await a.getVerifiedTenantDomain("one.example.com"))!.tenantId).toBe(t.id);
      });
      it("markTenantDomainVerified sets verifiedAt once and leaves a verified claim unchanged; missing returns null", async () => {
        const d = await a.createTenantDomain(mkDomain(t.id));
        const first = await a.markTenantDomainVerified(d.id, at(10));
        expect(first!.verifiedAt!.getTime()).toBe(at(10).getTime());
        expect((await a.markTenantDomainVerified(d.id, at(99)))!.verifiedAt!.getTime()).toBe(at(10).getTime());
        expect((await a.getVerifiedTenantDomain(d.domain))!.id).toBe(d.id);
        expect(await a.markTenantDomainVerified(id(), at(1))).toBeNull();
      });
      it("verified uniqueness holds under concurrency: of 8 tenants proving one domain at once exactly one wins", async () => {
        const tenants = await Promise.all(Array.from({ length: 8 }, () => a.createTenant(mkTenant())));
        const claims = await Promise.all(tenants.map((x) => a.createTenantDomain(mkDomain(x.id, { domain: "race.example.com" }))));
        const results = await Promise.allSettled(claims.map((c) => a.markTenantDomainVerified(c.id, at(10))));
        const won = results.filter((r) => r.status === "fulfilled");
        const lost = results.filter((r) => r.status === "rejected") as PromiseRejectedResult[];
        expect(won).toHaveLength(1);
        expect(lost).toHaveLength(7);
        for (const l of lost) {
          expect(l.reason).toBeInstanceOf(AdapterConflictError);
          expect((l.reason as AdapterConflictError).field).toBe("domain");
        }
        const winner = (won[0] as PromiseFulfilledResult<TenantDomain | null>).value!;
        expect((await a.getVerifiedTenantDomain("race.example.com"))!.id).toBe(winner.id);
      });
      it("lists a tenant's claims, pending and verified, in createdAt order and never across tenants", async () => {
        const other = await a.createTenant(mkTenant());
        const d2 = await a.createTenantDomain(mkDomain(t.id, { createdAt: at(2) }));
        const d1 = await a.createTenantDomain(mkDomain(t.id, { createdAt: at(1), verifiedAt: at(5) }));
        await a.createTenantDomain(mkDomain(other.id, { createdAt: at(0) }));
        expect((await a.listTenantDomains(t.id)).map((d) => d.id)).toEqual([d1.id, d2.id]);
      });
      it("deleteTenantDomain removes only that claim, frees a verified domain for others, and a missing id is a no-op", async () => {
        const other = await a.createTenant(mkTenant());
        const mine = await a.createTenantDomain(mkDomain(t.id, { domain: "free.example.com", verifiedAt: at(1) }));
        const theirs = await a.createTenantDomain(mkDomain(other.id, { domain: "free.example.com" }));
        await a.deleteTenantDomain(mine.id);
        expect(await a.getTenantDomain(mine.id)).toBeNull();
        expect(await a.getVerifiedTenantDomain("free.example.com")).toBeNull();
        expect((await a.markTenantDomainVerified(theirs.id, at(2)))!.verifiedAt).not.toBeNull();
        expect((await a.getVerifiedTenantDomain("free.example.com"))!.tenantId).toBe(other.id);
        await a.deleteTenantDomain(id());
      });
      it("deleting a tenant removes its claims (a verified domain becomes free) and leaves other tenants'", async () => {
        const other = await a.createTenant(mkTenant());
        const mine = await a.createTenantDomain(mkDomain(t.id, { domain: "gone.example.com", verifiedAt: at(1) }));
        const keep = await a.createTenantDomain(mkDomain(other.id, { domain: "kept.example.com", verifiedAt: at(1) }));
        await a.deleteTenant(t.id);
        expect(await a.getTenantDomain(mine.id)).toBeNull();
        expect(await a.getVerifiedTenantDomain("gone.example.com")).toBeNull();
        expect(await a.listTenantDomains(t.id)).toEqual([]);
        expect(await a.getTenantDomain(keep.id)).not.toBeNull();
        expect(await a.getVerifiedTenantDomain("kept.example.com")).not.toBeNull();
      });
      it("returns copies", async () => {
        const saved = await a.createTenantDomain(mkDomain(t.id));
        saved.verifiedAt = at(1);
        expect((await a.getTenantDomain(saved.id))!.verifiedAt).toBeNull();
      });
    });
  });
}
