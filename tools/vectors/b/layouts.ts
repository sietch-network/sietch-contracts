import { keccak256 } from "./hashes.ts";
import { labels } from "./labels.ts";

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

export function listOf(value: unknown, name: string): unknown[] {
  if (!Array.isArray(value)) throw new Stop(`${name} is not a list`);
  return value;
}

export const bigEndian = (value: bigint, bytes: number): Uint8Array =>
  Uint8Array.from(Buffer.from(value.toString(16).padStart(2 * bytes, "0"), "hex"));

type Range = { min: bigint; max: bigint; reason: string };
// A value that is not one text of the input: the fields of the input it is made of, and how they
// are read. A field in `optional` need not be there. Every stop happens in `read`, and the
// function that comes back refuses or gives the bytes.
type Made = { of: string[]; optional?: string[]; read: (fields: Fields, where: string) => () => Uint8Array };
// `only` holds the values that a hex field may have. `most` is the largest number that the ADR
// allows where it names no refusal: a larger one stops the program. So does a value that has the
// bytes of its field and of which `ruledOut` says that the ADR rules it out without a refusal.
export type Field = {
  name: string;
  bytes: number;
  hex?: true;
  only?: { values: string[]; reason: string };
  range?: Range;
  known?: Range;
  most?: bigint;
  ruledOut?: (value: bigint) => boolean;
  made?: Made;
};

export const hex = (name: string, bytes = 32): Field => ({ name, bytes, hex: true });
export const number = (name: string, bytes: number, range?: Range): Field => ({ name, bytes, range });
// A code or a version: of the numbers that fit the field, only those from min to max exist.
export const code = (name: string, bytes: number, min: bigint, max: bigint, reason = "unknown-code"): Field => ({
  name,
  bytes,
  known: { min, max, reason },
});

const amountOf = (name: string): Field => number(name, 12, { min: 0n, max: 2n ** 96n - 1n, reason: "amount" });
const amount = amountOf("amount");
const notePosition = number("position", 8, { min: 0n, max: 2n ** 34n - 1n, reason: "position" });
export const depositNumber = number("depositNumber", 8, { min: 1n, max: 2n ** 32n - 1n, reason: "deposit-number" });
// Point 6 of ADR-113: the number in 0x0108 and in a row 0x0006 is that of a deposit, of a released
// SIETCH entry, 2^32 + n with n from 1 to 2^32 - 1, or of a payment from a reserve, 2^48 + 2^32 x
// reserve + sequence number, with a reserve below 2^15 and a sequence number from 1 to 2^32 - 1.
// Any other number is refused, also one of the range kept free for pay. Everything else keeps
// depositNumber and its limit.
export function numberOfNote(given: bigint): Uint8Array {
  const ofDeposit = given >= depositNumber.range!.min && given <= depositNumber.range!.max;
  const ofEntry = given > 2n ** 32n && given < 2n ** 33n;
  // The sequence number is the low 32 bits, and no reserve has the number 0.
  const ofPayment = given >= 2n ** 48n && given < 2n ** 48n + 2n ** 47n && given % 2n ** 32n !== 0n;
  if (!ofDeposit && !ofEntry && !ofPayment) throw new Refused("deposit-number");
  return bigEndian(given, 8);
}
// SIE-702: in 0x0108 the number is judged before the asset. A deposit has the asset of its vault,
// never 0, and every other number has asset 0.
const noteNumber: Made = {
  of: ["asset", "depositNumber"],
  read: (fields, where) => {
    const given = numberOf(fields.depositNumber, "depositNumber", where);
    const asset = numberOf(fields.asset, "asset", where);
    return () => {
      const bytes = numberOfNote(given);
      const ofDeposit = given <= depositNumber.range!.max;
      if (ofDeposit === (asset === 0n)) throw new Refused("asset");
      return bytes;
    };
  },
};
const node = [hex("child0"), hex("child1"), hex("child2"), hex("child3")];
const noteVersion = code("version", 1, 1n, 1n, "version");

// Section 0 point 7: the interface version is 0x0100. A draft had another one.
const interfaceVersion: Field = { ...hex("interfaceVersion", 2), only: { values: ["0x0100"], reason: "version" } };
const chainId = number("chainId", 32);
const generation = number("generation", 2);
// Section 9: a pay address and a token are never zero, and the first message and update have number 1.
const neverZero = (field: Field): Field => ({ ...field, ruledOut: (value) => value === 0n });
// Section 9: the start of a day in UTC, which 86,400 divides.
const day = (name: string): Field => ({ ...number(name, 8), ruledOut: (value) => value % 86400n !== 0n });
const linkKey = hex("linkKey", 2592);
const versionedHash = hex("versionedHash");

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

// Section 9: for seats 0 to 19 the leanSPHINCS key, then the SLH-DSA key. ADR-114: a seat is
// filled if neither key is zero and empty if both are, and a set with any other seat is invalid
// as a whole. A key is zero only if all its bytes are zero.
const seat = [hex("leanSphincsKey", 40), hex("slhDsaKey", 32)];
const seats: Made = {
  of: ["seats"],
  read: (fields) => {
    const list = listOf(fields.seats, "seats");
    if (list.length !== 20) throw new Stop("seats does not have 20 entries");
    const keys = list.map((entry) => partsOf(seat, entry, "seats").read);
    return () => {
      const read = keys.map((ofSeat) => ofSeat());
      if (read.some(([leanSphincs, slhDsa]) => (toNumber(leanSphincs) === 0n) !== (toNumber(slhDsa) === 0n))) throw new Refused("seat-keys");
      return concat(read.flat());
    };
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

// Section 9: the node name is Keccak-256 of label 0x0806 and the link key.
const nodeName: Made = {
  of: ["linkKey"],
  read: (fields, where) => {
    const read = part(linkKey, fields.linkKey, where);
    return () => keccak256(concat([labelBytes("0x0806"), read()]));
  },
};

// Section 9: the addresses of a list, 20 bytes each and rising, so that none stands twice.
// ADR-122: the event data of ListCreated and ListUpdated is built whole around an address of
// another length, and there alone `anyLength` lifts that one rule.
const addresses = (name: string, anyLength = false): Made => ({
  of: [name],
  read: (fields) => {
    const list = listOf(fields[name], name).map((entry) => {
      if (!anyLength) return partsOf([hex("address", 20)], entry, name).read;
      const bytes = hexOf(fieldsOf(entry, name, ["address"]).address, "address", name);
      return () => [bytes];
    });
    return () => {
      const read = list.flatMap((entry) => entry());
      if (read.some((address, i) => i > 0 && toNumber(read[i - 1]) >= toNumber(address))) throw new Refused("order");
      return concat(read);
    };
  },
});

// Section 9: a list update counts its additions and its removals in 2 bytes each. Point 3 of
// ADR-113: a new-keys message counts its keys in 1 byte.
const countOf = (name: string, bytes = 2): Made => ({
  of: [name],
  read: (fields) => {
    const count = listOf(fields[name], name).length;
    if (count >= 2 ** (8 * bytes)) throw new Stop(`the number of ${name} does not fit ${bytes} bytes`);
    return () => bigEndian(BigInt(count), bytes);
  },
});

// Point 3 of ADR-113: the three messages of a SIETCH reserve.
export const reserveLabels = ["0x050f", "0x0510", "0x0511"];

// Point 3 of ADR-113: the hash of the message before it is Keccak-256 of that whole message, from
// its label to its last own value. The README: a case gives it in exactly one of two fields, as
// the hash or as the message, which is read as a case of its label is and may hold a message
// before it again. SIE-556: a message there that would be refused, that is of another reserve or
// whose number is not one less stops the program.
const hashBefore: Made = {
  of: [],
  optional: ["previousMessageHash", "messageBefore"],
  read: (fields, where) => {
    const asHash = Object.hasOwn(fields, "previousMessageHash");
    if (asHash === Object.hasOwn(fields, "messageBefore")) throw new Stop(`not exactly one of previousMessageHash and messageBefore in ${where}`);
    if (asHash) return part(hex("previousMessageHash"), fields.previousMessageHash, where);
    const { messageLabel, ...message } = objectOf(fields.messageBefore, "messageBefore");
    if (typeof messageLabel !== "string" || !reserveLabels.includes(messageLabel)) throw new Stop("messageLabel in messageBefore is none of the three labels");
    const read = reader(messageLabel, message, "messageBefore");
    // The reader has taken both numbers of the message before as decimal text.
    const follows = (name: string, by: bigint): boolean => BigInt(message[name] as string) + by === numberOf(fields[name], name, where);
    if (!follows("reserve", 0n)) throw new Stop(`messageBefore in ${where} names another reserve`);
    if (!follows("sequenceNumber", 1n)) throw new Stop(`sequenceNumber in messageBefore is not one less than in ${where}`);
    let hash: Uint8Array;
    try {
      hash = keccak256(read());
    } catch (error) {
      if (error instanceof Refused) throw new Stop(`the message in messageBefore would be refused: ${error.message}`);
      throw error;
    }
    return () => hash;
  },
};

// Point 3 of ADR-113: the common head of the three messages, behind the label. The network hash
// stands where other signed messages have the chain ID. A reserve number is below 2^15, and only
// reserve 0 may send a fee rate. The sequence number is 1 for the first message, and 2^32 is
// refused. readReserve judges the version and the hash, behind the length.
const reserveHead = (highestReserve: bigint): Field[] => [
  hex("interfaceVersion", 2),
  hex("networkHash"),
  generation,
  { name: "reserve", bytes: 2, most: highestReserve },
  { ...neverZero(number("sequenceNumber", 8)), most: 2n ** 32n - 1n },
  { name: "previousMessageHash", bytes: 32, made: hashBefore },
  number("endTime", 8),
];
const anyReserve = 2n ** 15n - 1n;

// Point 3 of ADR-113: the number of keys in 1 byte, then the keys, 32 bytes each, in the order of
// the new list. The README: the program counts the keys, and where a case gives numberOfKeys,
// that number stands in the message instead. readReserve finds what is wrong with it. A number
// that is the count names no fault and stops the program.
const numberOfKeys: Made = {
  of: ["newKeys"],
  optional: ["numberOfKeys"],
  read: (fields, where) => {
    if (!Object.hasOwn(fields, "numberOfKeys")) return countOf("newKeys", 1).read(fields, where);
    const given = numberOf(fields.numberOfKeys, "numberOfKeys", where);
    if (given === BigInt(listOf(fields.newKeys, "newKeys").length)) throw new Stop(`numberOfKeys in ${where} is the number of newKeys`);
    return part(number("numberOfKeys", 1), fields.numberOfKeys, where);
  },
};
const newKeys: Made = {
  of: ["newKeys"],
  read: (fields) => {
    const keys = listOf(fields.newKeys, "newKeys").map((entry) => partsOf([hex("key")], entry, "newKeys").read);
    return () => concat(keys.flatMap((read) => read()));
  },
};

// Section 9: the network name is ASCII and has 1 to 255 bytes. Its length stands before it.
function nameOf(fields: Fields, where: string): () => Uint8Array {
  const name = hexOf(fields.networkName, "networkName", where);
  if (name.some((byte) => byte > 0x7f)) throw new Stop(`networkName in ${where} is not ASCII`);
  return () => {
    if (name.length < 1 || name.length > 255) throw new Refused("length");
    return name;
  };
}
const networkName: Made = { of: ["networkName"], read: nameOf };
const nameLength: Made = {
  of: ["networkName"],
  read: (fields, where) => {
    const read = nameOf(fields, where);
    return () => Uint8Array.of(read().length);
  },
};

// Section 9 names the twelve codes that work at once. 0x000e can name only a vote with one of
// the other codes, which wait and mark their number.
const atOnce = [0x0001n, 0x0002n, 0x0003n, 0x0004n, 0x0006n, 0x0008n, 0x0009n, 0x000en, 0x0010n, 0x0011n, 0x0013n, 0x001an];
const cancelledActionCode: Field = {
  ...hex("cancelledActionCode", 2),
  ruledOut: (code) => atOnce.includes(code) || !Object.hasOwn(actions, "0x" + code.toString(16).padStart(4, "0")),
};

// Typed from section 9 of the interface ADR, and from point 4 of ADR-113 for 0x001c: the own
// values of an action, one row for each of the 27 codes. They follow the fields that all actions
// share. 0x0018 is retired and has no row.
export const actions: Record<string, Field[]> = {
  "0x0001": [number("lengthInSeconds", 8)],
  "0x0002": [],
  "0x0003": [number("holdActionNumber", 8)],
  "0x0004": [],
  "0x0005": [],
  "0x0006": [],
  "0x0007": [],
  "0x0008": [hex("rootHash")],
  "0x0009": [number("currentRestartNumber", 8), number("currentQuickNumber", 8)],
  "0x000a": [number("newGeneration", 2), hex("newRootContract", 20)],
  "0x000b": [number("seat", 2), hex("oldKey"), hex("backupKey")],
  "0x000c": [number("firstSeat", 2), hex("firstNewKey"), number("secondSeat", 2), hex("secondNewKey")],
  "0x000d": [],
  "0x000e": [cancelledActionCode, number("cancelledActionNumber", 8)],
  "0x000f": [hex("newSetHash")],
  "0x0010": [],
  "0x0011": [],
  "0x0012": [number("newFee", 2)],
  "0x0013": [amountOf("weiPerCredit")],
  "0x0014": [amountOf("validatorWeiADay"), amountOf("watcherWeiADay"), amountOf("archiveWeiADay"), amountOf("lineEWeiADay"), hex("paidSeatsMap", 4)],
  "0x0015": [hex("address", 20)],
  "0x0016": [neverZero(hex("token", 20)), number("tokenAmount", 32)],
  "0x0017": [hex("address", 20)],
  "0x0019": [{ name: "place", bytes: 1, most: 4n }, hex("newAddress", 20)],
  "0x001a": [hex("address", 20), number("updateNumber", 8)],
  "0x001b": [hex("newOracleContract", 20), hex("codeHash")],
  "0x001c": [amountOf("newCap")],
};

// The README's extraBytes: bytes that follow the last value of an action. The length of an
// action follows from its code, so one byte there makes it wrong.
const extraBytes: Field = {
  name: "extraBytes",
  bytes: 0,
  made: {
    of: ["extraBytes"],
    read: (fields, where) => {
      const extra = hexOf(fields.extraBytes, "extraBytes", where);
      return () => {
        if (extra.length > 0) throw new Refused("length");
        return extra;
      };
    },
  },
};

// Section 11: the proof part is the length of the Plonky3 proof in 4 bytes, that proof, the
// length of the Longfellow proof in 4 bytes and that proof. The README: the program works both
// lengths out, and a refused case names one fault. plonky3Length or longfellowLength is a number
// that stands in place of a length, and extraBytes are bytes behind the Longfellow proof.
// SIE-702: a length that is the real one, no extra bytes and more than one of the three name no
// one fault and stop the program, and so does a length that does not fit its 4 bytes.
const proof = (name: string): Made => ({
  of: [name],
  read: (fields, where) => {
    const bytes = hexOf(fields[name], name, where);
    return () => bytes;
  },
});
const proofLength = (of: string, fault: string): Made => ({
  of: [of],
  optional: [fault],
  read: (fields, where) => {
    const real = BigInt(hexOf(fields[of], of, where).length);
    if (!Object.hasOwn(fields, fault)) return () => bigEndian(real, 4);
    const given = numberOf(fields[fault], fault, where);
    if (given >= 2n ** 32n) throw new Stop(`${fault} in ${where} does not fit 4 bytes`);
    if (given === real) throw new Stop(`${fault} in ${where} is the length of ${of}`);
    return () => {
      throw new Refused("length");
    };
  },
});
const leftover: Made = {
  of: [],
  optional: ["extraBytes"],
  read: (fields, where) => {
    if (["plonky3Length", "longfellowLength", "extraBytes"].filter((name) => Object.hasOwn(fields, name)).length > 1) {
      throw new Stop(`more than one of plonky3Length, longfellowLength and extraBytes in ${where}`);
    }
    if (!Object.hasOwn(fields, "extraBytes")) return () => new Uint8Array(0);
    if (hexOf(fields.extraBytes, "extraBytes", where).length === 0) throw new Stop(`extraBytes in ${where} is empty`);
    return () => {
      throw new Refused("leftover");
    };
  },
};

// Section 8: the header of the posted data counts the rows in 8 bytes. The README: where a case
// gives numberOfRows, that number stands in the header instead. Above the real number bytes are
// missing, and below it bytes are left over. The two numbers are compared, and nothing is read or
// reserved by the one given. A number that is the real one names no fault and stops the program.
const numberOfRows: Made = {
  of: ["rows"],
  optional: ["numberOfRows"],
  read: (fields, where) => {
    const real = BigInt(listOf(fields.rows, "rows").length);
    if (!Object.hasOwn(fields, "numberOfRows")) return () => bigEndian(real, 8);
    const given = numberOf(fields.numberOfRows, "numberOfRows", where);
    if (given >= 2n ** 64n) throw new Stop(`numberOfRows in ${where} does not fit 8 bytes`);
    if (given === real) throw new Stop(`numberOfRows in ${where} is the number of rows`);
    return () => {
      throw new Refused(given > real ? "length" : "leftover");
    };
  },
};

// Typed from sections 2 to 9 and 11 to 13 of the interface ADR, from point 3 of ADR-113 for 0x050f
// to 0x0511 and from SIE-311 rule 16 for 0xff01: the fields after the label, in the order they
// are packed, each with its bytes. Numbers are big-endian. The markers of 0x0107 are put in
// order in reader. The bytes of the lines in 0x0303 are those of one line, the bytes of a list
// of addresses those of one address, the bytes of the new keys those of one key, the bytes of
// the network name those of its shortest, and a proof has none. 0x0508 has the fields that all
// actions share, and 0x0801 those that every type of transaction starts with: transactions.ts
// has the fields of each type. 0x0701 has its header: posted-data.ts has the rows.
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
  "0x0108": [number("generation", 2), number("asset", 8), { name: "depositNumber", bytes: 8, made: noteNumber }],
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
  "0x0508": [
    interfaceVersion,
    chainId,
    hex("contract", 20),
    generation,
    { ...hex("actionCode", 2), only: { values: Object.keys(actions), reason: "unknown-code" } },
    number("actionNumber", 8),
    number("endDate", 8),
  ],
  "0x0509": [interfaceVersion, chainId, hex("contract", 20), generation, number("actionNumber", 8)],
  "0x050b": [
    interfaceVersion,
    chainId,
    hex("rootContract", 20),
    generation,
    hex("newSetHash"),
    { name: "seat", bytes: 2, most: 19n },
    { name: "nodeName", bytes: 32, made: nodeName },
    hex("votingKeyMlDsa", 2592),
    hex("votingKeySlhDsa", 64),
    linkKey,
  ],
  "0x050c": [
    interfaceVersion,
    chainId,
    hex("feePot", 20),
    generation,
    hex("slhDsaKey"),
    neverZero(hex("payAddress", 20)),
    neverZero(number("messageNumber", 8)),
  ],
  "0x050d": [{ name: "addresses", bytes: 20, made: addresses("addresses") }],
  "0x050e": [
    interfaceVersion,
    chainId,
    hex("listContract", 20),
    neverZero(number("updateNumber", 8)),
    day("fileDate"),
    day("dayMade"),
    hex("stateHashBefore"),
    { name: "numberOfAdditions", bytes: 2, made: countOf("additions") },
    { name: "numberOfRemovals", bytes: 2, made: countOf("removals") },
    { name: "additions", bytes: 20, made: addresses("additions") },
    { name: "removals", bytes: 20, made: addresses("removals") },
  ],
  // The amount of a payment is at least 1.
  "0x050f": [...reserveHead(anyReserve), neverZero(number("amount", 12)), hex("keyRoot"), hex("spendSecretHash"), hex("randomness"), number("keyIndex", 2)],
  "0x0510": [...reserveHead(anyReserve), { name: "numberOfKeys", bytes: 1, made: numberOfKeys }, { name: "newKeys", bytes: 32, made: newKeys }],
  "0x0511": [...reserveHead(0n), number("unitsPerCredit", 12)],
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
    amountOf("gasDeposit"),
    hex("rootHash"),
  ],
  "0x0701": [
    interfaceVersion,
    generation,
    number("restartNumber", 8),
    number("rootHeight", 8),
    hex("parentRootHash"),
    number("firstSietchBlockNumber", 8),
    number("lastSietchBlockNumber", 8),
    { name: "numberOfRows", bytes: 8, made: numberOfRows },
  ],
  "0x0702": [hex("previousValue"), versionedHash],
  "0x0801": [interfaceVersion, hex("typeCode", 2), generation, hex("noteTreeRoot")],
  "0x0802": [
    { name: "plonky3Length", bytes: 4, made: proofLength("plonky3Proof", "plonky3Length") },
    { name: "plonky3Proof", bytes: 0, made: proof("plonky3Proof") },
    { name: "longfellowLength", bytes: 4, made: proofLength("longfellowProof", "longfellowLength") },
    { name: "longfellowProof", bytes: 0, made: proof("longfellowProof") },
    { name: "extraBytes", bytes: 0, made: leftover },
  ],
  "0x0803": [hex("parentBlockHash"), hex("transactionHash")],
  "0x0806": [linkKey],
  "0x0901": [hex("seed"), number("generation", 2), number("addressNumber", 8), number("keyIndex", 2)],
  "0x0902": [hex("seed"), number("generation", 2), number("addressNumber", 8)],
  "0x0903": [hex("payerSecret")],
  "0xff01": [interfaceVersion, chainId, number("seat", 2), code("keyType", 1, 1n, 2n), hex("publicKey"), number("date", 8)],
  "0xff02": [interfaceVersion, code("kind", 1, 1n, 5n), hex("randomNumber"), hex("nameAndKeysHash")],
  "0xff03": [
    { name: "nameLength", bytes: 1, made: nameLength },
    { name: "networkName", bytes: 1, made: networkName },
    hex("bridgeKey", 40),
    hex("backupBridgeKey"),
    hex("votingKeyMlDsa", 2592),
    hex("votingKeySlhDsa", 64),
    linkKey,
    hex("ethereumAccount", 20),
  ],
};

// A number with a range is refused outside it, however large it is. Any other number that does
// not fit its field stops the program: it is never wrapped and never cut. A code or a version
// that fits its field and does not exist is refused.
function part(field: Field, value: unknown, where: string): () => Uint8Array {
  const { only, range, most, ruledOut } = field;
  const stopIfRuledOut = (given: bigint): void => {
    if (ruledOut?.(given)) throw new Stop(`${field.name} in ${where} is a value that the ADR rules out`);
  };
  if (field.hex) {
    const bytes = hexOf(value, field.name, where);
    if (bytes.length === field.bytes) stopIfRuledOut(toNumber(bytes));
    return () => {
      if (bytes.length !== field.bytes) throw new Refused("length");
      if (only !== undefined && !only.values.includes(toHex(bytes))) throw new Refused(only.reason);
      return bytes;
    };
  }
  const given = numberOf(value, field.name, where);
  if (range === undefined && given >= 2n ** BigInt(8 * field.bytes)) {
    throw new Stop(`${field.name} in ${where} does not fit ${field.bytes} bytes`);
  }
  if (most !== undefined && given > most) throw new Stop(`${field.name} in ${where} is above ${most}`);
  stopIfRuledOut(given);
  const limit = range ?? field.known;
  return () => {
    if (limit !== undefined && (given < limit.min || given > limit.max)) throw new Refused(limit.reason);
    return bigEndian(given, field.bytes);
  };
}

// Reads an object by a layout. Every stop happens here, before any refusal. The function that
// comes back refuses, or gives the bytes of each field.
export function partsOf(layout: Field[], input: unknown, where: string): { fields: Fields; read: () => Uint8Array[] } {
  const required = [...new Set(layout.flatMap((field) => field.made?.of ?? [field.name]))];
  const fields = fieldsOf(input, where, required, layout.flatMap((field) => field.made?.optional ?? []));
  const parts = layout.map((field) => (field.made ? field.made.read(fields, where) : part(field, fields[field.name], where)));
  return { fields, read: () => parts.map((read) => read()) };
}

// Section 5, for a tag and a line: the share is at least 1, quick fee and tip together are not
// above it, and each of the two has at most two significant digits. The sum is a whole number of
// any size, never cut to the 12 bytes of an amount. ADR-119: a line in QuickLanded may have the
// share 0, and there alone `zeroShare` lifts that one rule.
function lineRules(fields: Fields, zeroShare: boolean): void {
  const [share, quickFee, payoutTip] = ["share", "quickFee", "payoutTip"].map((name) => BigInt(fields[name] as string));
  if (share === 0n && !zeroShare) throw new Refused("share-zero");
  if (quickFee + payoutTip > share) throw new Refused("fee-above-share");
  for (let digits of [quickFee, payoutTip]) {
    while (digits !== 0n && digits % 10n === 0n) digits /= 10n;
    if (digits >= 100n) throw new Refused("digits");
  }
}

// The fields of an action are those that all actions share, then the row of its code, then
// extraBytes where the input has it. A code without a row, also one of another length, has the
// shared fields alone, and the field of the code refuses it. With `anyLength` the lists of
// 0x050d and 0x050e take an address of any length.
function fieldsFor(label: string, input: unknown, where: string, anyLength: boolean): Field[] {
  const lists = ["addresses", "additions", "removals"];
  if (anyLength) return layouts[label].map((field) => (lists.includes(field.name) ? { ...field, made: addresses(field.name, true) } : field));
  if (label !== "0x0508") return layouts[label];
  const fields = objectOf(input, where);
  const code = fields.actionCode;
  const own = typeof code === "string" && Object.hasOwn(actions, code) ? actions[code] : [];
  return [...layouts[label], ...own, ...(Object.hasOwn(fields, "extraBytes") ? [extraBytes] : [])];
}

const zeroAddress = "0x" + "00".repeat(20);
const zeroHash = "0x" + "00".repeat(32);

// Section 9: action 0x001b with zero for both values takes the oracle away, and only one zero is
// refused. The README has no reason for it, so it stops the program. Each of the two has the
// bytes of its field here: with other bytes the length is wrong.
function oneZero({ actionCode, newOracleContract, codeHash }: Fields): boolean {
  if (actionCode !== "0x001b") return false;
  const whole = (newOracleContract as string).length === zeroAddress.length && (codeHash as string).length === zeroHash.length;
  return whole && (newOracleContract === zeroAddress) !== (codeHash === zeroHash);
}

// Reads the bytes of a message of a reserve strictly. It knows the label and nothing else of the
// case. "Where an entry ends" in point 3 of ADR-113: the label, and for 0x0510 the number of
// keys at offset 88, say how many bytes a message has, and only bytes that run out, or here are
// left over, make it one that cannot be decoded. Every other mistake leaves it decoded and
// invalid: another interface version than 0x0100 at offset 2, and at offset 48 a hash that
// cannot be right for the sequence number at offset 40. Number 1 names 32 zero bytes, and no
// later number does.
export function readReserve(label: string, bytes: Uint8Array): void {
  const length = labels.find((own) => own.number === label)!.length ?? 89 + 32 * (bytes[88] ?? 0);
  if (bytes.length !== length) throw new Refused("length");
  if (toHex(bytes.subarray(2, 4)) !== "0x0100") throw new Refused("version");
  const first = toNumber(bytes.subarray(40, 48)) === 1n;
  if (first !== (toNumber(bytes.subarray(48, 80)) === 0n)) throw new Refused("previous-hash");
}

// Reads the fields of a label. Every stop happens here, before any refusal. The function that
// comes back refuses, or gives the bytes that are hashed, label included.
export function reader(label: string, input: unknown, where: string, zeroShare = false, anyLength = false): () => Uint8Array {
  const parts = partsOf(fieldsFor(label, input, where, anyLength), input, where);
  if (label === "0x0508" && oneZero(parts.fields)) throw new Stop(`only one of newOracleContract and codeHash in ${where} is zero`);
  return () => {
    const read = parts.read();
    if (label === "0x0107") {
      const [first, second] = read.map(toNumber);
      if (first === second) throw new Refused("order");
      if (first > second) read.reverse();
    }
    if (label === "0x0301" || label === "0x0302") lineRules(parts.fields, zeroShare);
    const bytes = concat([labelBytes(label), ...read]);
    if (reserveLabels.includes(label)) readReserve(label, bytes);
    return bytes;
  };
}

// Section 8: a blob chain starts with 32 zero bytes, and each blob, in the order given, is one
// step 0x0702 on the value before it. The README: a chain has blobs, a list of at least one
// object, each with versionedHash alone. Every stop happens here, before any refusal. The
// function that comes back refuses, or gives the bytes of the last step.
export function chainReader(input: unknown, where: string): () => Uint8Array {
  const blobs = listOf(fieldsOf(input, where, ["blobs"]).blobs, "blobs");
  if (blobs.length === 0) throw new Stop("blobs is empty");
  const hashes = blobs.map((blob) => partsOf([versionedHash], blob, "blobs").read);
  return () => {
    let previous = new Uint8Array(32);
    let bytes = previous;
    for (const [hash] of hashes.map((read) => read())) {
      bytes = concat([labelBytes("0x0702"), previous, hash]);
      previous = keccak256(bytes);
    }
    return bytes;
  };
}
