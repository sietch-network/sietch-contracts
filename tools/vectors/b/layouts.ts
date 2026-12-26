// A Stop ends the program: the input is not something this program can work out.
export class Stop extends Error {}

// A Refused is the result of a case. Its message is the refusal reason.
export class Refused extends Error {}

export type Fields = Record<string, unknown>;

export const toHex = (bytes: Uint8Array): string => "0x" + Buffer.from(bytes).toString("hex");
export const toNumber = (bytes: Uint8Array): bigint => BigInt("0x0" + Buffer.from(bytes).toString("hex"));
export const concat = (parts: Uint8Array[]): Uint8Array => Uint8Array.from(Buffer.concat(parts));
export const labelBytes = (label: string): Uint8Array => Uint8Array.from(Buffer.from(label.slice(2), "hex"));

export function objectOf(value: unknown, where: string): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Stop(`${where} is not an object`);
  return value as Fields;
}

export function fieldsOf(value: unknown, where: string, required: string[], optional: string[] = []): Fields {
  const fields = objectOf(value, where);
  for (const name of Object.keys(fields)) {
    if (!required.includes(name) && !optional.includes(name)) throw new Stop(`unknown field ${name} in ${where}`);
  }
  for (const name of required) {
    if (!Object.hasOwn(fields, name)) throw new Stop(`field ${name} is missing in ${where}`);
  }
  return fields;
}

export function hexOf(value: unknown, name: string, where: string): Uint8Array {
  if (typeof value !== "string" || !/^0x(?:[0-9a-f]{2})*$/.test(value)) {
    throw new Stop(`${name} in ${where} is not lower-case hex`);
  }
  return Uint8Array.from(Buffer.from(value.slice(2), "hex"));
}

export function numberOf(value: unknown, name: string, where: string): bigint {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/.test(value)) {
    throw new Stop(`${name} in ${where} is not a whole number in decimal text`);
  }
  return BigInt(value);
}

export function word(bytes: Uint8Array): Uint8Array {
  if (bytes.length !== 32) throw new Refused("length");
  return bytes;
}

type Range = { min: bigint; max: bigint; reason: string };
type Field = { name: string; bytes: number; hex?: true; range?: Range; known?: Range };

const hex = (name: string): Field => ({ name, bytes: 32, hex: true });
const number = (name: string, bytes: number, range?: Range): Field => ({ name, bytes, range });
// A code or a version: of the numbers that fit the field, only those from min to max exist.
const code = (name: string, bytes: number, min: bigint, max: bigint, reason = "unknown-code"): Field => ({
  name,
  bytes,
  known: { min, max, reason },
});

const amount = number("amount", 12, { min: 0n, max: 2n ** 96n - 1n, reason: "amount" });
const notePosition = number("position", 8, { min: 0n, max: 2n ** 34n - 1n, reason: "position" });
export const depositNumber = number("depositNumber", 8, { min: 1n, max: 2n ** 32n - 1n, reason: "deposit-number" });
const node = [hex("child0"), hex("child1"), hex("child2"), hex("child3")];

// Typed from sections 2 and 12 of the interface ADR: the fields after the label, in the order
// they are packed. Numbers are big-endian. The markers of 0x0107 are put in order in reader.
export const layouts: Record<string, Field[]> = {
  "0x0101": [
    hex("keyRoot"),
    hex("spendSecretHash"),
    hex("randomness"),
    number("keyIndex", 2),
    amount,
    number("asset", 8),
    number("feeCredits", 8),
    code("version", 1, 1n, 1n, "version"),
  ],
  "0x0102": [hex("spendSecret")],
  "0x0103": [hex("noteHash"), hex("number")],
  "0x0104": node,
  "0x0105": [hex("oneTimeKey"), hex("number")],
  "0x0106": [hex("marker"), number("outputIndex", 2)],
  "0x0107": [hex("firstMarker"), hex("secondMarker")],
  "0x0108": [number("generation", 2), number("asset", 8), depositNumber],
  "0x0201": [number("generation", 2), hex("oneTimeKey")],
  "0x0202": node,
  "0x0401": [hex("marker"), code("kind", 2, 1n, 3n), number("reference", 8), hex("lineId")],
  "0x0402": node,
  "0x0403": [hex("lineId"), number("restartNumber", 8), number("batchNumber", 8), number("lineIndex", 2)],
  "0x0404": node,
  "0x0405": [hex("lineId")],
  "0x0406": node,
  "0x0407": [number("requestNumber", 8), code("queue", 2, 1n, 2n), code("answer", 2, 1n, 2n)],
  "0x0408": node,
  "0x0409": [depositNumber, hex("noteLeaf"), notePosition],
  "0x040a": node,
  "0x0901": [hex("seed"), number("generation", 2), number("addressNumber", 8), number("keyIndex", 2)],
  "0x0902": [hex("seed"), number("generation", 2), number("addressNumber", 8)],
  "0x0903": [hex("payerSecret")],
};

// A number with a range is refused outside it, however large it is. Any other number that does
// not fit its field stops the program: it is never wrapped and never cut. A code or a version
// that fits its field and does not exist is refused.
function part(field: Field, value: unknown, where: string): () => Uint8Array {
  if (field.hex) {
    const bytes = hexOf(value, field.name, where);
    return () => {
      if (bytes.length !== field.bytes) throw new Refused("length");
      return bytes;
    };
  }
  const { range } = field;
  const given = numberOf(value, field.name, where);
  if (range === undefined && given >= 2n ** BigInt(8 * field.bytes)) {
    throw new Stop(`${field.name} in ${where} does not fit ${field.bytes} bytes`);
  }
  const limit = range ?? field.known;
  return () => {
    if (limit !== undefined && (given < limit.min || given > limit.max)) throw new Refused(limit.reason);
    return Uint8Array.from(Buffer.from(given.toString(16).padStart(2 * field.bytes, "0"), "hex"));
  };
}

// Reads the fields of a label. Every stop happens here, before any refusal. The function that
// comes back refuses, or gives the bytes that are hashed, label included.
export function reader(label: string, input: unknown, where: string): () => Uint8Array {
  const layout = layouts[label];
  const fields = fieldsOf(input, where, layout.map((field) => field.name));
  const parts = layout.map((field) => part(field, fields[field.name], where));
  return () => {
    const read = parts.map((read) => read());
    if (label === "0x0107") {
      const [first, second] = read.map(toNumber);
      if (first === second) throw new Refused("order");
      if (first > second) read.reverse();
    }
    return concat([labelBytes(label), ...read]);
  };
}
