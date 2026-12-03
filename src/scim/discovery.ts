/** Static discovery documents: /ServiceProviderConfig, /ResourceTypes, /Schemas (RFC 7643 sections 5 to 7, RFC 7644 section 4). */
import { MAX_COUNT, URN, notFound } from "./util.js";

type Attr = Record<string, unknown>;

const attr = (name: string, type: string, o: Partial<Attr> = {}): Attr => ({
  name,
  type,
  multiValued: false,
  required: false,
  caseExact: false,
  mutability: "readWrite",
  returned: "default",
  uniqueness: "none",
  ...o,
});

const USER_SCHEMA: Attr = {
  id: URN.user,
  name: "User",
  description: "User Account",
  attributes: [
    attr("userName", "string", {
      required: true,
      uniqueness: "server",
      description: "The user's email address, unique within the tenant. Compared case-insensitively.",
    }),
    attr("externalId", "string", { caseExact: true, description: "Identifier of the user in the provisioning client." }),
    attr("name", "complex", {
      description: "The user's name. `formatted` is the same value as `displayName`.",
      subAttributes: [attr("formatted", "string"), attr("givenName", "string"), attr("familyName", "string")],
    }),
    attr("displayName", "string", { description: "Stored as the user's name." }),
    attr("emails", "complex", {
      multiValued: true,
      description: "Must carry the same address as userName; only that address is stored.",
      subAttributes: [attr("value", "string"), attr("type", "string"), attr("primary", "boolean")],
    }),
    attr("active", "boolean", { description: "false disables the user and ends every session and refresh token." }),
  ],
};

const GROUP_SCHEMA: Attr = {
  id: URN.group,
  name: "Group",
  description: "Group. Each group is a role of the tenant.",
  attributes: [
    attr("displayName", "string", { required: true, uniqueness: "server", description: "The role name." }),
    attr("members", "complex", {
      multiValued: true,
      description: "Users holding the role tenant-wide.",
      subAttributes: [
        attr("value", "string", { mutability: "immutable" }),
        attr("$ref", "reference", { mutability: "immutable", referenceTypes: ["User"] }),
        attr("type", "string", { mutability: "immutable", canonicalValues: ["User"] }),
        attr("display", "string", { mutability: "readOnly" }),
      ],
    }),
  ],
};

const SCHEMAS = [USER_SCHEMA, GROUP_SCHEMA];

export const serviceProviderConfig = (base: string): Attr => ({
  schemas: [URN.spc],
  patch: { supported: true },
  bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
  filter: { supported: true, maxResults: MAX_COUNT },
  changePassword: { supported: false },
  sort: { supported: false },
  etag: { supported: true },
  authenticationSchemes: [
    {
      type: "oauthbearertoken",
      name: "Tenant API key",
      description: "Authorization: Bearer alk_..., an API key of this tenant with the `scim` scope.",
      specUri: "https://www.rfc-editor.org/rfc/rfc6750",
      primary: true,
    },
  ],
  meta: { resourceType: "ServiceProviderConfig", location: `${base}/ServiceProviderConfig` },
});

const resourceTypes = (base: string): Attr[] => [
  {
    schemas: [URN.resourceType],
    id: "User",
    name: "User",
    endpoint: "/Users",
    description: "User Account",
    schema: URN.user,
    meta: { resourceType: "ResourceType", location: `${base}/ResourceTypes/User` },
  },
  {
    schemas: [URN.resourceType],
    id: "Group",
    name: "Group",
    endpoint: "/Groups",
    description: "Group (a role of the tenant)",
    schema: URN.group,
    meta: { resourceType: "ResourceType", location: `${base}/ResourceTypes/Group` },
  },
];

const schemaResources = (base: string): Attr[] =>
  SCHEMAS.map((s) => ({ schemas: [URN.schema], ...s, meta: { resourceType: "Schema", location: `${base}/Schemas/${String(s["id"])}` } }));

const list = (resources: Attr[]): Attr => ({
  schemas: [URN.list],
  totalResults: resources.length,
  startIndex: 1,
  itemsPerPage: resources.length,
  Resources: resources,
});

/** `GET /ResourceTypes[/{id}]` and `GET /Schemas[/{id}]`. */
export function discovery(kind: "ResourceTypes" | "Schemas", id: string | undefined, base: string): Attr {
  const all = kind === "ResourceTypes" ? resourceTypes(base) : schemaResources(base);
  if (id === undefined) return list(all);
  const found = all.find((r) => r["id"] === id);
  if (!found) throw notFound();
  return found;
}
