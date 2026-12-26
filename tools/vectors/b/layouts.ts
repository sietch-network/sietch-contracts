import { keccak256 } from "./hashes.ts";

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

function listOf(value: unknown, name: string): unknown[] {
  if (!Array.isArray(value)) throw new Stop(`${name} is not a list`);
  return value;
}

const bigEndian = (value: bigint, bytes: number): Uint8Array =>
  Uint8Array.from(Buffer.from(value.toString(16).padStart(2 * bytes, "0"), "hex"));

type Range = { min: bigint; max: bigint; reason: string };
// A value that is not one text of the input: the fields of the input it is made of, and how they
// are read. Every stop happens in `read`, and the function that comes back refuses or gives the bytes.
type Made = { of: string[]; read: (fields: Fields, where: string) => () => Uint8Array };
// `only` is the one value that a hex field may have. `most` is the largest number that the ADR
// allows where it names no refusal: a larger one stops the program.
type Field = {
  name: string;
  bytes: number;
  hex?: true;
  only?: { value: string; reason: string };
  range?: Range;
  known?: Range;
  most?: bigint;
  made?: Made;
};

const hex = (name: string, bytes = 32): Field => ({ name, bytes, hex: true });
const number = (name: string, bytes: number, range?: Range): Field => ({ name, bytes, range });
// A code or a version: of the numbers that fit the field, only those from min to max exist.
const code = (name: string, bytes: number, min: bigint, max: bigint, reason = "unknown-code"): Field => ({
  name,
  bytes,
  known: { min, max, reason },
});

const amountOf = (name: string): Field => number(name, 12, { min: 0n, max: 2n ** 96n - 1n, reason: "amount" });
const amount = amountOf("amount");
const notePosition = number("position", 8, { min: 0n, max: 2n ** 34n - 1n, reason: "position" });
export const depositNumber = number("depositNumber", 8, { min: 1n, max: 2n ** 32n - 1n, reason: "deposit-number" });
const node = [hex("child0"), hex("child1"), hex("child2"), hex("child3")];
const noteVersion = code("version", 1, 1n, 1n, "version");

// Section 0 point 7: the interface version is 0x0100. A draft had another one.
const interfaceVersion: Field = { ...hex("interfaceVersion", 2), only: { value: "0x0100", reason: "version" } };
const chainId = number("chainId", 32);
const generation = number("generation", 2);

// Section 5: a tag and a line differ in their first hash alone.
const lineOrTag = (firstHash: string): Field[] => [
  hex(firstHash),
  hex("marker"),
  amountOf("share"),
  number("asset", 8),
  hex("receiver", 20),
  amountOf("quickFee"),
  amountOf("payoutTip"),
  hex("changeNoteHash"),
];

// Section 1: all lines of a Quick batch, each with its label. Section 4: 1 to 32 of them.
const allLines: Made = {
  of: ["lines"],
  read: (fields) => {
    const lines = listOf(fields.lines, "lines").map((line) => reader("0x0302", line, "lines"));
    return () => {
      if (lines.length < 1 || lines.length > 32) throw new Refused("line-count");
      return concat(lines.map((read) => read()));
    };
  },
};

// Section 4: a Quick batch names its lines by their number and by their hash 0x0303.
const linesOfBatch = (fields: Fields, where: string): (() => Uint8Array) => reader("0x0303", { lines: fields.lines }, where);
const numberOfLines: Made = {
  of: ["lines"],
  read: (fields, where) => {
    const read = linesOfBatch(fields, where);
    // The lines are read first, so that what refuses them refuses their number too.
    return () => {
      read();
      return bigEndian(BigInt((fields.lines as unknown[]).length), 2);
    };
  },
};
const hashOfLines: Made = {
  of: ["lines"],
  read: (fields, where) => {
    const read = linesOfBatch(fields, where);
    return () => keccak256(read());
  },
};

// Section 9: for seats 0 to 19 the leanSPHINCS key, then the SLH-DSA key.
const seat = [hex("leanSphincsKey", 40), hex("slhDsaKey", 32)];
const seats: Made = {
  of: ["seats"],
  read: (fields) => {
    const list = listOf(fields.seats, "seats");
    if (list.length !== 20) throw new Stop("seats does not have 20 entries");
    const keys = list.map((entry) => partsOf(seat, entry, "seats").read);
    return () => concat(keys.flatMap((read) => read()));
  },
};

// Section 6: the contract computes the note hash. SIE-258 rule 5: the note holds the amount credited.
const noteOfDeposit: Made = {
  of: ["keyRoot", "spendSecretHash", "randomness", "keyIndex", "amountCredited", "asset", "feeCredits", "version"],
  read: (fields, where) => {
    const { keyRoot, spendSecretHash, randomness, keyIndex, amountCredited, asset, feeCredits, version } = fields;
    const note = { keyRoot, spendSecretHash, randomness, keyIndex, amount: amountCredited, asset, feeCredits, version };
    const read = reader("0x0101", note, where);
    return () => keccak256(read());
  },
};

// Typed from sections 2 to 7, 9 and 12 of the interface ADR: the fields after the label, in the
// order they are packed, each with its bytes. Numbers are big-endian. The markers of 0x0107 are
// put in order in reader. The bytes of the lines in 0x0303 are those of one line.
export const layouts: Record<string, Field[]> = {
  "0x0101": [
    hex("keyRoot"),
    hex("spendSecretHash"),
    hex("randomness"),
    number("keyIndex", 2),
    amount,
    number("asset", 8),
    number("feeCredits", 8),
    noteVersion,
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
  "0x0301": lineOrTag("oneTimeKey"),
  "0x0302": lineOrTag("withdrawalTag"),
  "0x0303": [{ name: "lines", bytes: 162, made: allLines }],
  "0x0304": [hex("oneTimeKey"), hex("noteHash"), hex("owner", 20), hex("salt")],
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
  "0x0501": [
    interfaceVersion,
    chainId,
    hex("rootContract", 20),
    generation,
    code("kind", 2, 1n, 4n),
    number("rootHeight", 8),
    hex("parentRootHash"),
    number("restartNumber", 8),
    number("ethereumBlockNumber", 8),
    hex("ethereumBlockHash"),
    number("ethereumBlockTime", 8),
    number("lastSietchBlockNumber", 8),
    hex("lastSietchBlockHash"),
    { name: "notesInTree", bytes: 8, most: 2n ** 34n },
    hex("noteTreeRoot"),
    hex("spendLabelTreeRoot"),
    hex("disputedTreeRoot"),
    hex("withdrawalLinesRoot"),
    number("numberOfLines", 8),
    hex("requestAnswersRoot"),
    number("lastNormalRequestAnswered", 8),
    number("lastReopenedPlaceAnswered", 8),
    number("highestDepositCovered", 8),
    hex("depositTreeRoot"),
    hex("dataHash"),
    hex("blobChain"),
    number("dataLength", 8),
    hex("signingSetHash"),
    hex("nextSetHash"),
  ],
  "0x0502": [
    interfaceVersion,
    chainId,
    hex("rootContract", 20),
    generation,
    number("restartNumber", 8),
    number("batchNumber", 8),
    number("taggingBlockNumber", 8),
    hex("taggingBlockHash"),
    number("deadline", 8),
    hex("signingSetHash"),
    { name: "numberOfLines", bytes: 2, made: numberOfLines },
    { name: "hashOfLines", bytes: 32, made: hashOfLines },
    { name: "landingPart", bytes: 2, most: 10000n },
  ],
  "0x0503": [{ name: "seats", bytes: 20 * (40 + 32), made: seats }],
  "0x0504": [interfaceVersion, chainId, hex("rootContract", 20), generation, hex("newSetHash"), number("actionNumber", 8)],
  "0x0505": [
    interfaceVersion,
    chainId,
    hex("rootContract", 20),
    generation,
    number("newGeneration", 2),
    hex("newRootContract", 20),
    number("actionNumber", 8),
  ],
  "0x0506": [interfaceVersion, chainId, generation, number("restartNumber", 8), number("sietchBlockNumber", 8), hex("sietchBlockHash")],
  "0x0507": [interfaceVersion, chainId, hex("rootContract", 20), generation, hex("rootHash")],
  "0x0509": [interfaceVersion, chainId, hex("contract", 20), generation, number("actionNumber", 8)],
  "0x0601": [
    generation,
    depositNumber,
    number("asset", 8),
    hex("keyRoot"),
    hex("spendSecretHash"),
    hex("randomness"),
    number("keyIndex", 2),
    amountOf("amountReceived"),
    amountOf("amountCredited"),
    number("feeCredits", 8),
    noteVersion,
    number("highestFeeAccepted", 2),
    number("feeCharged", 2),
    number("ethereumBlockNumber", 8),
    number("ethereumBlockTime", 8),
    { name: "noteHash", bytes: 32, made: noteOfDeposit },
  ],
  "0x0602": [
    generation,
    code("kind", 1, 1n, 2n),
    number("recordNumber", 8),
    number("asset", 8),
    hex("marker"),
    hex("noteHash"),
    notePosition,
    amount,
    amountOf("alreadyTaken"),
    hex("owner", 20),
    hex("receiver", 20),
    number("sealTime", 8),
    number("revealBlock", 8),
    number("revealTime", 8),
    number("gasDeposit", 12),
    hex("rootHash"),
  ],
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
    const { only } = field;
    return () => {
      if (bytes.length !== field.bytes) throw new Refused("length");
      if (only !== undefined && toHex(bytes) !== only.value) throw new Refused(only.reason);
      return bytes;
    };
  }
  const { range, most } = field;
  const given = numberOf(value, field.name, where);
  if (range === undefined && given >= 2n ** BigInt(8 * field.bytes)) {
    throw new Stop(`${field.name} in ${where} does not fit ${field.bytes} bytes`);
  }
  if (most !== undefined && given > most) throw new Stop(`${field.name} in ${where} is above ${most}`);
  const limit = range ?? field.known;
  return () => {
    if (limit !== undefined && (given < limit.min || given > limit.max)) throw new Refused(limit.reason);
    return bigEndian(given, field.bytes);
  };
}

// Reads an object by a layout. Every stop happens here, before any refusal. The function that
// comes back refuses, or gives the bytes of each field.
function partsOf(layout: Field[], input: unknown, where: string): { fields: Fields; read: () => Uint8Array[] } {
  const fields = fieldsOf(input, where, [...new Set(layout.flatMap((field) => field.made?.of ?? [field.name]))]);
  const parts = layout.map((field) => (field.made ? field.made.read(fields, where) : part(field, fields[field.name], where)));
  return { fields, read: () => parts.map((read) => read()) };
}

// Section 5, for a tag and a line: the share is at least 1, quick fee and tip together are not
// above it, and each of the two has at most two significant digits. The sum is a whole number of
// any size, never cut to the 12 bytes of an amount.
function lineRules(fields: Fields): void {
  const [share, quickFee, payoutTip] = ["share", "quickFee", "payoutTip"].map((name) => BigInt(fields[name] as string));
  if (share === 0n) throw new Refused("share-zero");
  if (quickFee + payoutTip > share) throw new Refused("fee-above-share");
  for (let digits of [quickFee, payoutTip]) {
    while (digits !== 0n && digits % 10n === 0n) digits /= 10n;
    if (digits >= 100n) throw new Refused("digits");
  }
}

// Reads the fields of a label. Every stop happens here, before any refusal. The function that
// comes back refuses, or gives the bytes that are hashed, label included.
export function reader(label: string, input: unknown, where: string): () => Uint8Array {
  const parts = partsOf(layouts[label], input, where);
  return () => {
    const read = parts.read();
    if (label === "0x0107") {
      const [first, second] = read.map(toNumber);
      if (first === second) throw new Refused("order");
      if (first > second) read.reverse();
    }
    if (label === "0x0301" || label === "0x0302") lineRules(parts.fields);
    return concat([labelBytes(label), ...read]);
  };
}
