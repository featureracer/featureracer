import agentResultSchema from "../../../schemas/agent-result.schema.json" with { type: "json" };
import cleanRoomMessageSchema from "../../../schemas/clean-room-message.schema.json" with {
  type: "json",
};
import cleanRoomSpecSchema from "../../../schemas/clean-room-spec.schema.json" with {
  type: "json",
};
import intelligenceSignalSchema from "../../../schemas/intelligence-signal.schema.json" with {
  type: "json",
};
import policySchema from "../../../schemas/policy.schema.json" with { type: "json" };
import provenanceEntrySchema from "../../../schemas/provenance-entry.schema.json" with {
  type: "json",
};
import signedHandoffSchema from "../../../schemas/signed-handoff.schema.json" with { type: "json" };
import verificationReceiptSchema from "../../../schemas/verification-receipt.schema.json" with {
  type: "json",
};
import type { SchemaName } from "./types.ts";

type JsonSchema = Record<string, unknown>;

const SCHEMAS: Record<SchemaName, JsonSchema> = {
  policy: policySchema as JsonSchema,
  "intelligence-signal": intelligenceSignalSchema as JsonSchema,
  "clean-room-spec": cleanRoomSpecSchema as JsonSchema,
  "clean-room-message": cleanRoomMessageSchema as JsonSchema,
  "signed-handoff": signedHandoffSchema as JsonSchema,
  "agent-result": agentResultSchema as JsonSchema,
  "verification-receipt": verificationReceiptSchema as JsonSchema,
  "provenance-entry": provenanceEntrySchema as JsonSchema,
};

const FILE_REF_MAP: Record<string, SchemaName> = {
  "policy.schema.json": "policy",
  "intelligence-signal.schema.json": "intelligence-signal",
  "clean-room-spec.schema.json": "clean-room-spec",
  "clean-room-message.schema.json": "clean-room-message",
  "signed-handoff.schema.json": "signed-handoff",
  "agent-result.schema.json": "agent-result",
  "verification-receipt.schema.json": "verification-receipt",
  "provenance-entry.schema.json": "provenance-entry",
};

const ISO_DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function resolveRef(ref: string, rootSchema: JsonSchema): { schema: JsonSchema; root: JsonSchema } {
  if (ref.startsWith("#/$defs/")) {
    const key = ref.slice("#/$defs/".length);
    const defs = rootSchema.$defs;
    if (isPlainObject(defs) && isPlainObject(defs[key])) {
      return { schema: defs[key] as JsonSchema, root: rootSchema };
    }
    throw new Error(`Unresolved local schema ref: ${ref}`);
  }
  const targetName = FILE_REF_MAP[ref];
  if (targetName) {
    const target = SCHEMAS[targetName];
    return { schema: target, root: target };
  }
  throw new Error(`Unsupported schema ref: ${ref}`);
}

function validateNode(
  schema: JsonSchema,
  rootSchema: JsonSchema,
  value: unknown,
  path: string,
  errors: string[],
): void {
  if (typeof schema.$ref === "string") {
    const resolved = resolveRef(schema.$ref, rootSchema);
    validateNode(resolved.schema, resolved.root, value, path, errors);
    return;
  }

  if ("const" in schema && value !== schema.const) {
    errors.push(`${path}: must equal ${JSON.stringify(schema.const)}`);
    return;
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${path}: must be one of ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}`);
    return;
  }

  const expectedType = schema.type;
  if (typeof expectedType === "string") {
    if (expectedType === "object") {
      if (!isPlainObject(value)) {
        errors.push(`${path}: must be an object`);
        return;
      }
      if (Array.isArray(schema.required)) {
        for (const reqKey of schema.required) {
          if (typeof reqKey === "string" && !(reqKey in value)) {
            errors.push(`${path}: missing required property "${reqKey}"`);
          }
        }
      }
      const props = isPlainObject(schema.properties)
        ? (schema.properties as Record<string, JsonSchema>)
        : {};
      const allowAdditional = schema.additionalProperties !== false;
      for (const [key, propVal] of Object.entries(value)) {
        const propSchema = props[key];
        if (!propSchema) {
          if (!allowAdditional) {
            errors.push(`${path}: unexpected property "${key}"`);
          }
          continue;
        }
        validateNode(propSchema, rootSchema, propVal, `${path}.${key}`, errors);
      }
      return;
    }

    if (expectedType === "array") {
      if (!Array.isArray(value)) {
        errors.push(`${path}: must be an array`);
        return;
      }
      if (typeof schema.minItems === "number" && value.length < schema.minItems) {
        errors.push(`${path}: must contain at least ${schema.minItems} item(s)`);
      }
      if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
        errors.push(`${path}: must contain at most ${schema.maxItems} item(s)`);
      }
      if (isPlainObject(schema.items)) {
        for (let i = 0; i < value.length; i += 1) {
          validateNode(schema.items, rootSchema, value[i], `${path}[${i}]`, errors);
        }
      }
      return;
    }

    if (expectedType === "string") {
      if (typeof value !== "string") {
        errors.push(`${path}: must be a string`);
        return;
      }
      if (typeof schema.minLength === "number" && value.length < schema.minLength) {
        errors.push(`${path}: length must be >= ${schema.minLength}`);
      }
      if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
        errors.push(`${path}: length must be <= ${schema.maxLength}`);
      }
      if (typeof schema.pattern === "string") {
        const re = new RegExp(schema.pattern);
        if (!re.test(value)) {
          errors.push(`${path}: does not match pattern ${schema.pattern}`);
        }
      }
      if (schema.format === "date-time") {
        if (!ISO_DATE_TIME_RE.test(value) || Number.isNaN(Date.parse(value))) {
          errors.push(`${path}: must be a valid RFC3339 date-time`);
        }
      } else if (schema.format === "sha256") {
        if (!SHA256_RE.test(value)) {
          errors.push(`${path}: must be a 64-character lowercase sha256 hex digest`);
        }
      }
      return;
    }

    if (expectedType === "integer" || expectedType === "number") {
      if (typeof value !== "number" || !Number.isFinite(value)) {
        errors.push(`${path}: must be a finite ${expectedType}`);
        return;
      }
      if (expectedType === "integer" && !Number.isInteger(value)) {
        errors.push(`${path}: must be an integer`);
        return;
      }
      if (typeof schema.minimum === "number" && value < schema.minimum) {
        errors.push(`${path}: must be >= ${schema.minimum}`);
      }
      if (typeof schema.maximum === "number" && value > schema.maximum) {
        errors.push(`${path}: must be <= ${schema.maximum}`);
      }
      return;
    }

    if (expectedType === "boolean") {
      if (typeof value !== "boolean") {
        errors.push(`${path}: must be a boolean`);
      }
      return;
    }

    if (expectedType === "null" && value !== null) {
      errors.push(`${path}: must be null`);
    }
  }
}

export function validateAgainstSchema(
  schemaName: SchemaName,
  value: unknown,
): { valid: boolean; errors: string[] } {
  const schema = SCHEMAS[schemaName];
  const errors: string[] = [];
  validateNode(schema, schema, value, "$", errors);
  return { valid: errors.length === 0, errors };
}

export function assertValidSchema(schemaName: SchemaName, value: unknown): void {
  const result = validateAgainstSchema(schemaName, value);
  if (!result.valid) {
    throw new Error(`Schema validation failed (${schemaName}): ${result.errors.join("; ")}`);
  }
}
