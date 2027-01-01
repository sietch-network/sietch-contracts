import { keccak256 } from "./hashes.ts";
import { labels } from "./labels.ts";
import {
  bigEndian,
  concat,
  fieldsOf,
  hex,
  hexOf,
  layouts,
  number,
  numberOf,
  objectOf,
  partsOf,
  reader,
  Refused,
  Stop,
  toHex,
  toNumber,
  type Field,
  type Fields,
} from "./layouts.ts";

export type WorkedName = { bytes: string; topic?: string } | { bytes: string; refused: string };

// A piece of the bytes of a name: a field, or so many zero bytes of padding.
type Piece = Field | number;
// One row of the table in point 2 of ADR-117: the bytes from `from` to `to`, both included, are
// read as one big-endian number, and the data is refused with `reason` unless `holds` takes that
// number. A row with `onlyIf` counts only where that byte of the data has that value.
type FixedBytes = { from: number; to: number; holds: (value: bigint) => boolean; reason: string; onlyIf?: { at: number; is: number } };
// `bytes` is the length that the ADR gives. `event` is the text whose Keccak-256 is the first
// topic. `fixedBytes` is what ADR-117 fixes in the data, in the order in which the reader looks.
type Row = { bytes: number; pieces: Piece[]; event?: string; fixedBytes?: FixedBytes[] };

const ascii = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "ascii"));

// A value that the ADR fixes and that no input gives.
const fixed = (name: string, bytes: Uint8Array): Field => ({ name, bytes: bytes.length, made: { of: [], read: () => () => bytes } });
// Ethereum's padded encoding: a value stands at the end of 32 bytes, behind zero bytes.
const padded = (field: Field): Piece[] => [32 - field.bytes, field];
// A code of 1 byte, as a field of an input. Another value than these gives no good bytes.
const oneOf = (name: string, values: bigint[]): Field => ({ ...number(name, 1), ruledOut: (value) => !values.includes(value) });
// Section 10: the routes of a payout, and the kinds of an exit entry with 0 for a cancelled claim.
const routes = [1n, 2n, 3n, 4n, 5n, 6n];
const entryKinds = [0n, 2n, 3n, 4n, 5n, 6n];

// Fixed bytes that hold one of these values, and fixed bytes that are zero.
const only = (from: number, to: number, values: bigint[], reason: string): FixedBytes => ({ from, to, holds: (value) => values.includes(value), reason });
const zeros = (from: number, to: number): FixedBytes => only(from, to, [0n], "padding");

// A line or a record by its label: the layout of that label reads its fields from the input and
// gives its bytes, label included.
function byLabel(label: string): Field {
  const of = [...new Set(layouts[label].flatMap((field) => field.made?.of ?? [field.name]))];
  const read = (fields: Fields, where: string): (() => Uint8Array) => reader(label, Object.fromEntries(of.map((name) => [name, fields[name]])), where);
  return { name: label, bytes: labels.find((own) => own.number === label)!.length!, made: { of, read } };
}
const line = byLabel("0x0302");
const depositRecord = byLabel("0x0601");
const record = byLabel("0x0602");

// The layout of Deposited: the length of the record is the number in the 32 bytes at offset 64.
const lengthOfRecord = { at: 64, is: 203n };

const rootAndRestart = (event: string): Row => ({
  event,
  bytes: 64,
  pieces: [hex("rootHash"), ...padded(number("restartNumber", 8))],
  fixedBytes: [zeros(32, 55)],
});

// The question starts with the first 4 bytes of Keccak-256 of its text.
const selector = keccak256(ascii("isSanctioned(address)")).subarray(0, 4);

// The kind of the exit entry says what payExit takes and is no part of its bytes.
const kindOfEntry: Field = { name: "entryKind", bytes: 0, made: { of: ["entryKind"], read: () => () => new Uint8Array(0) } };
// "What payExit takes": first the marker. With a line or a record 0x0602 it is their marker too.
const afterTheMarker = (what: Field, bytes: number): Row => ({ bytes, pieces: [kindOfEntry, hex("marker"), what] });

// Typed from section 10 of the interface ADR: the six events, the sanctions question and the
// inputs of three calls, each with its length and its values in their order. An event and the
// question have Ethereum's padded encoding. The input of a call is packed without padding, by
// SIE-232 rule 10. payExit has one row for each kind of exit entry. None of the ten is a label,
// so none stands in the table of the labels. The fixed bytes of the six events and the question
// are typed from the table in point 2 of ADR-117, which has none for a call.
export const names: Record<string, Row | { kinds: Record<string, Row> }> = {
  Deposited: {
    event: "Deposited(bytes,address)",
    bytes: 320,
    // Where the record starts, the caller, the length of the record, the record, and 21 zero bytes.
    pieces: [
      fixed("startOfRecord", bigEndian(64n, 32)),
      ...padded(hex("caller", 20)),
      fixed("lengthOfRecord", bigEndian(lengthOfRecord.is, 32)),
      depositRecord,
      21,
    ],
    // The first word, the zero bytes and the length of the record, and of the record its label,
    // its deposit number and its note version. The length at byte 95 is read before the zero
    // bytes in front of it, so a number that is wrong in both is refused as a length (SIE-574).
    fixedBytes: [
      only(0, 31, [64n], "padding"),
      zeros(32, 43),
      only(95, 95, [lengthOfRecord.is], "length"),
      zeros(64, 94),
      only(96, 97, [0x0601n], "unknown-code"),
      { from: 100, to: 107, holds: (value) => value >= 1n && value < 2n ** 32n, reason: "deposit-number" },
      only(246, 246, [1n], "version"),
      zeros(299, 319),
    ],
  },
  RootRejected: rootAndRestart("RootRejected(bytes32,uint64)"),
  RootVoided: rootAndRestart("RootVoided(bytes32,uint64)"),
  RootDelayed: {
    event: "RootDelayed(bytes32,uint8,uint8)",
    bytes: 96,
    pieces: [hex("rootHash"), ...padded(hex("ownerSeats", 1)), ...padded(hex("watcherSeats", 1))],
    // Every bit of the two maps is free, also one that names no seat.
    fixedBytes: [zeros(32, 62), zeros(64, 94)],
  },
  PayoutRefused: {
    event: "PayoutRefused(uint8,bytes32,bytes32,address)",
    bytes: 128,
    pieces: [...padded(oneOf("route", routes)), hex("marker"), hex("lineId"), ...padded(hex("receiver", 20))],
    fixedBytes: [zeros(0, 30), only(31, 31, routes, "unknown-code"), zeros(96, 107)],
  },
  ExitEntry: {
    event: "ExitEntry(bytes32,uint8,bytes32,uint96,uint64,uint64,address,address,uint64,bytes32,bytes32,bytes32,bytes32,uint8)",
    bytes: 448,
    pieces: [
      hex("marker"),
      ...padded(oneOf("entryKind", entryKinds)),
      hex("payHash"),
      ...padded(number("amount", 12)),
      ...padded(number("age", 8)),
      ...padded(number("filedAt", 8)),
      ...padded(hex("owner", 20)),
      ...padded(hex("receiver", 20)),
      ...padded(number("withdrawalAge", 8)),
      hex("oldMarker1"),
      hex("oldSpend1"),
      hex("oldMarker2"),
      hex("oldSpend2"),
      ...padded(number("vault", 1)),
    ],
    // The kind at byte 63 stands before the row that depends on it: only for kind 4 are bytes
    // 320 to 343 the zero bytes in front of a request number.
    fixedBytes: [
      zeros(32, 62),
      only(63, 63, entryKinds, "unknown-code"),
      zeros(96, 115),
      zeros(128, 151),
      zeros(160, 183),
      zeros(192, 203),
      zeros(224, 235),
      zeros(256, 279),
      { ...zeros(320, 343), onlyIf: { at: 63, is: 4 } },
      zeros(416, 446),
    ],
  },
  isSanctioned: {
    bytes: 36,
    pieces: [fixed("selector", selector), ...padded(hex("address", 20))],
    fixedBytes: [only(0, 3, [toNumber(selector)], "unknown-code"), zeros(4, 15)],
  },
  refundDeposit: { bytes: 1055, pieces: [depositRecord, hex("oneTimeKey"), hex("salt"), hex("keyPath", 768), hex("receiver", 20)] },
  payExit: {
    kinds: {
      "2": afterTheMarker(line, 194),
      "3": afterTheMarker(line, 194),
      "4": afterTheMarker(record, 257),
      "5": afterTheMarker(record, 257),
      "6": afterTheMarker(depositRecord, 235),
    },
  },
  collectDepositFee: { bytes: 203, pieces: [depositRecord] },
};

// The row of a name. For payExit the kind of the exit entry says which one, never the bytes.
function rowOf(name: string, entryKind?: bigint): Row {
  const named = names[name];
  if (!("kinds" in named)) return named;
  const kind = String(entryKind);
  if (!Object.hasOwn(named.kinds, kind)) throw new Stop("entryKind in input is a value that the ADR rules out");
  return named.kinds[kind];
}

// The fixed bytes of a row that count for these bytes.
const fixedIn = (row: Row, bytes: Uint8Array): FixedBytes[] => (row.fixedBytes ?? []).filter(({ onlyIf }) => onlyIf === undefined || bytes[onlyIf.at] === onlyIf.is);

// Reads the bytes of a name strictly, from the bytes alone. It knows the name and, for payExit,
// the kind of the exit entry, and nothing else of the case. It refuses another length, by the
// ADR and SIE-232 rule 10, and then the first of the row's fixed bytes that holds another value,
// with the reason of ADR-117. Every other byte may have any value.
export function readName(name: string, bytes: Uint8Array, entryKind?: bigint): void {
  const row = rowOf(name, entryKind);
  if (bytes.length !== row.bytes) throw new Refused("length");
  for (const { from, to, holds, reason } of fixedIn(row, bytes)) {
    if (!holds(toNumber(bytes.subarray(from, to + 1)))) throw new Refused(reason);
  }
}

// What the ADR rules out between the values of a name, with no refusal reason. Every value has
// the form and the bytes of its field here. What comes back says what is wrong.
const ruledOut: Record<string, (value: (name: string) => bigint) => string | undefined> = {
  // The layout of PayoutRefused: the line ID is zero for routes 5 and 6.
  PayoutRefused: (value) => (value("route") >= 5n && value("lineId") !== 0n ? "lineId in input is not zero for route 5 or 6" : undefined),
  // The layout of ExitEntry and the points under it, in the order of the checks: a cancelled
  // claim has kind 0 and zero behind the marker, and only there the vault is 0. Owner and
  // receiver are zero for kinds 2 and 3. The age of a refund is 0. An older age of 0 means that
  // none stands. For kind 4 the line ID of the first old note is 24 zero bytes and the request
  // number. For a debt the first old marker is the marker of the entry. Of two old notes the
  // lower marker comes first.
  ExitEntry: (value) => {
    const kind = value("entryKind");
    const zero = (fields: string[]): boolean => fields.every((name) => value(name) === 0n);
    const old = ["oldMarker1", "oldSpend1", "oldMarker2", "oldSpend2"];
    if (kind === 0n && !zero(["payHash", "amount", "age", "filedAt", "owner", "receiver", "withdrawalAge", ...old, "vault"])) {
      return "a value behind the marker in input is not zero for entryKind 0";
    }
    if (kind !== 0n && value("vault") === 0n) return "vault in input is 0 for an entryKind other than 0";
    if ((kind === 2n || kind === 3n) && !zero(["owner", "receiver"])) return "owner or receiver in input is not zero for entryKind 2 or 3";
    if (kind === 6n && value("age") !== 0n) return "age in input is not 0 for entryKind 6";
    if (value("withdrawalAge") === 0n && !zero(old)) return "an old marker or line ID in input is not zero for withdrawalAge 0";
    if (kind === 4n && value("oldSpend1") >> 64n !== 0n) return "oldSpend1 in input does not start with 24 zero bytes for entryKind 4";
    if ([2n, 3n, 4n].includes(kind) && value("withdrawalAge") !== 0n && value("oldMarker1") !== value("marker")) {
      return "oldMarker1 in input is not the marker for a debt with an older age";
    }
    if (value("oldMarker2") !== 0n && value("oldMarker1") >= value("oldMarker2")) return "oldMarker1 in input is not below oldMarker2";
    return undefined;
  },
  // "What payExit takes": a forced debt has a request record, which section 7 gives the kind 1.
  payExit: (value) => (value("entryKind") === 4n && value("kind") !== 1n ? "kind in input is not 1 for entryKind 4" : undefined),
};

// The four fields of the README that name a fault. A case has at most one of them.
const faults = ["extraBytes", "missingBytes", "recordLength", "changedByte"];

// The good bytes with the one fault that the field names. A fault that the README does not have
// for this name, that cannot be made or that changes nothing stops the program.
function withFault(name: string, row: Row, good: Uint8Array, fault: string, given: unknown): Uint8Array {
  if (fault === "extraBytes") {
    const extra = hexOf(given, fault, "input");
    if (extra.length === 0) throw new Stop("extraBytes in input has no byte");
    return concat([good, extra]);
  }
  if (fault === "missingBytes") {
    const missing = numberOf(given, fault, "input");
    if (missing === 0n) throw new Stop("missingBytes in input is 0");
    if (missing > BigInt(good.length)) throw new Stop("missingBytes in input is more than the bytes that are there");
    return good.subarray(0, good.length - Number(missing));
  }
  const faulty = Uint8Array.from(good);
  if (fault === "recordLength") {
    if (name !== "Deposited") throw new Stop(`recordLength stands in a case of ${name}`);
    const length = numberOf(given, fault, "input");
    if (length === lengthOfRecord.is) throw new Stop("recordLength in input is the length of the record");
    if (length >= 2n ** 256n) throw new Stop("recordLength in input does not fit 32 bytes");
    faulty.set(bigEndian(length, 32), lengthOfRecord.at);
    return faulty;
  }
  // changedByte: one byte that ADR-117 fixes gets another value. A call has no such byte.
  if (row.fixedBytes === undefined) throw new Stop(`changedByte stands in a case of ${name}`);
  const change = fieldsOf(given, "changedByte", ["offset", "value"]);
  const offset = numberOf(change.offset, "offset", "changedByte");
  const byte = hexOf(change.value, "value", "changedByte");
  if (byte.length !== 1) throw new Stop("value in changedByte is not one byte");
  if (offset >= BigInt(good.length)) throw new Stop("offset in changedByte is outside the data");
  const at = Number(offset);
  // Every padding byte is fixed, so a byte that no row fixes is no padding byte either.
  if (!fixedIn(row, good).some(({ from, to }) => at >= from && at <= to)) throw new Stop("changedByte in input hits no padding byte");
  if (byte[0] === good[at]) throw new Stop("value in changedByte is the value that the byte has");
  faulty[at] = byte[0];
  return faulty;
}

// Works out one case of a name from its input alone. The good bytes are built from the fields.
// A fault field changes them, and the reader then finds the refusal in the faulty bytes: no
// field is a reason for a refusal. Whatever else is wrong stops the program, also a value that
// a label number refuses with a reason, because a refused case of a name shows its bytes.
export function workOutName(name: string, input: unknown): WorkedName {
  const fields = objectOf(input, "input");
  const named = faults.filter((fault) => Object.hasOwn(fields, fault));
  if (named.length > 1) throw new Stop("more than one of extraBytes, missingBytes, recordLength and changedByte in input");
  const [fault] = named;
  const own = Object.fromEntries(Object.entries(fields).filter(([field]) => field !== fault));

  let entryKind: bigint | undefined;
  if (name === "payExit") {
    if (!Object.hasOwn(own, "entryKind")) throw new Stop("field entryKind is missing in input");
    entryKind = numberOf(own.entryKind, "entryKind", "input");
  }
  const row = rowOf(name, entryKind);
  const parts = partsOf(row.pieces.filter((piece): piece is Field => typeof piece !== "number"), own, "input");
  let good: Uint8Array;
  try {
    const read = parts.read();
    good = concat(row.pieces.map((piece) => (typeof piece === "number" ? new Uint8Array(piece) : read.shift()!)));
  } catch (error) {
    if (error instanceof Refused) throw new Stop(`no good bytes follow from input: ${error.message}`);
    throw error;
  }
  const wrong = ruledOut[name]?.((field) => BigInt(own[field] as string));
  if (wrong !== undefined) throw new Stop(wrong);

  if (fault === undefined) {
    return row.event === undefined ? { bytes: toHex(good) } : { bytes: toHex(good), topic: toHex(keccak256(ascii(row.event))) };
  }
  const faulty = withFault(name, row, good, fault, fields[fault]);
  try {
    readName(name, faulty, entryKind);
  } catch (error) {
    if (error instanceof Refused) return { bytes: toHex(faulty), refused: error.message };
    throw error;
  }
  throw new Stop("the ADR names no refusal for the bytes with this fault");
}
