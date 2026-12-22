/** Demo accounts the seed script creates. Local use only. The passwords must satisfy authloom's policy: 15+ characters, no part of the email. */
export const DEMO_EMAIL = "demo@example.com";
export const DEMO_PASSWORD = "velvet-tractor-lantern";
export const ORG_ADMIN_PASSWORD = "granite-otter-compass";
export const ORGS = [
  // Acme: invitations only. Globex: anyone at its verified domain may sign up and becomes a member.
  { id: "acme", name: "Acme", domain: "acme.example", admin: "admin@acme.example", open: false },
  { id: "globex", name: "Globex", domain: "globex.example", admin: "admin@globex.example", open: true },
] as const;
