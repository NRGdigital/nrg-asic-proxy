function quote(value: string): string {
  // Go's encoding/json still escapes these separators with SetEscapeHTML(false).
  return JSON.stringify(value).replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029");
}

function encode(value: unknown, root = false): string {
  if (value === null || typeof value === "boolean") return String(value);
  if (typeof value === "string") return quote(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Non-finite JSON number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(item => encode(item)).join(",") + "]";
  if (typeof value !== "object") throw new TypeError("Expected JSON");
  // Emit sorted pairs directly. Rebuilding an object would reorder integer-like keys.
  const fields = Object.keys(value).sort()
    .filter(key => !root || key !== "receipt_sha256")
    .map(key => quote(key) + ":" + encode((value as Record<string, unknown>)[key]));
  return "{" + fields.join(",") + "}";
}

export function canonicalJSON(receipt: object): string {
  return encode(receipt, true);
}

export async function receiptSHA256(receipt: object): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalJSON(receipt));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}
