import { keccak256 } from "./hashes.ts";
import { labels } from "./labels.ts";
import {
  actions,
  bigEndian,
  concat,
  fieldsOf,
  hex,
  hexOf,
  labelBytes,
  layouts,
  listOf,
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
// number. A row with `onlyIf` counts only where that byte of the data has that value. `holds`
// also gets the whole data, for the root hash of RootLanded.
type FixedBytes = { from: number; to: number; holds: (value: bigint, data: Uint8Array) => boolean; reason: string; onlyIf?: { at: number; is: number } };
// `bytes` is the length that the ADR gives. `event` is the text whose Keccak-256 is the first
// topic. `fixedBytes` is what ADR-117, ADR-118, ADR-119 or ADR-122 fixes in the data, in the
// order in which the reader looks.
type Row = { bytes: number; pieces: Piece[]; event?: string; fixedBytes?: FixedBytes[] };
// An event of ADR-122 whose length follows from a list: the row is made for a size, which is the
// number of hashes of DataPosted and the bytes of the bytes value of a list event. `asked` is
// the size that an input asks for. `found` is the one that the event data holds: the reader
// takes it from the bytes alone and refuses data that holds none. A list event also has its
// `lengthField`, with the form that a length of whole addresses has, from no address on, and
// `whole`, which says whether the list of an input is itself the fault.
type Sized = {
  row: (size: number) => Row;
  asked: (own: Fields) => number;
  found: (bytes: Uint8Array) => number;
  lengthField?: { at: number; formed: (length: bigint) => boolean };
  whole?: (own: Fields) => boolean;
};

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
// Point 1 of ADR-122: the results of a vote that ended are 1 carried out, 2 cancelled and 3 vetoed.
const results = [1n, 2n, 3n];

// Fixed bytes that hold one of these values, and fixed bytes that are zero.
const only = (from: number, to: number, values: bigint[], reason: string): FixedBytes => ({ from, to, holds: (value) => values.includes(value), reason });
const zeros = (from: number, to: number): FixedBytes => only(from, to, [0n], "padding");

// A line or a record by its label: the layout of that label reads its fields from the input and
// gives its bytes, label included.
const fieldNames = (label: string): string[] => [...new Set(layouts[label].flatMap((field) => field.made?.of ?? [field.name]))];
function byLabel(label: string): Field {
  const of = fieldNames(label);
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

// A map of seats, as its bytes. A bit for a seat that does not exist gives no good bytes
// (SIE-612): owners have seats 0 to 6, watchers 0 to 4 and validators 0 to 19.
const seatsMap = (name: string, bytes: number, seats: number): Field => ({ ...hex(name, bytes), ruledOut: (map) => map >> BigInt(seats) !== 0n });

// Point 1 of ADR-118: the root message of section 3, and in front of everything its Keccak-256.
const rootMessage = byLabel("0x0501");
const hashOfRootMessage: Field = {
  name: "rootHash",
  bytes: 32,
  made: {
    of: rootMessage.made!.of,
    read: (fields, where) => {
      const read = rootMessage.made!.read(fields, where);
      return () => keccak256(read());
    },
  },
};
// Point 3 of ADR-118: bytes 0 to 31 of RootLanded are Keccak-256 of bytes 128 to 691. The row
// stands once for the hash and once for the message, so that a changed byte of either is a fault.
const rootHashOver = (from: number, to: number): FixedBytes => ({
  from,
  to,
  holds: (_, data) => toHex(data.subarray(0, 32)) === toHex(keccak256(data.subarray(128, 692))),
  reason: "root-hash",
});

// Point 1 of ADR-118: VotePassed has no single length. Its action has n bytes by its code, then
// p zero bytes fill the last word, and the data has 256 + n + p bytes. So it has one row for
// each of the 27 codes, with one length each, as payExit has one for each kind. The input names
// the code, and the reader finds it in the bytes.
const sharedByActions = layouts["0x0508"].map((field) => field.name);
function votePassed(code: string): Row {
  const of = [...sharedByActions, ...actions[code].map((field) => field.name)];
  const n = [...layouts["0x0508"], ...actions[code]].reduce((sum, field) => sum + field.bytes, 2);
  const p = (32 - (n % 32)) % 32;
  const action: Field = {
    name: "0x0508",
    bytes: n,
    made: { of, read: (fields, where) => reader("0x0508", Object.fromEntries(of.map((name) => [name, fields[name]])), where) },
  };
  return {
    event: "VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)",
    bytes: 256 + n + p,
    pieces: [
      fixed("startOfAction", bigEndian(224n, 32)),
      ...padded(seatsMap("ownerSeats", 1, 7)),
      ...padded(seatsMap("watcherSeats", 1, 5)),
      ...padded(seatsMap("validatorSeats", 4, 20)),
      ...padded(number("takesEffectAt", 8)),
      ...padded(number("lapsesAt", 8)),
      ...padded(number("endsAt", 8)),
      fixed("lengthOfAction", bigEndian(BigInt(n), 32)),
      action,
      p,
    ],
    // The table of point 3 in its order: the length at byte 255 is read before the zero bytes
    // behind the action, so a shorter action in as many bytes of data is refused as a length
    // (SIE-612). Owner bit 7 and watcher bits 5 to 7 are free, validator bits 20 to 31 are not.
    fixedBytes: [
      only(0, 31, [224n], "padding"),
      zeros(32, 62),
      zeros(64, 94),
      zeros(96, 123),
      { from: 124, to: 127, holds: (map) => map >> 20n === 0n, reason: "seats" },
      zeros(128, 151),
      zeros(160, 183),
      zeros(192, 215),
      zeros(224, 254),
      only(255, 255, [BigInt(n)], "length"),
      only(256, 257, [0x0508n], "unknown-code"),
      only(258, 259, [0x0100n], "version"),
      only(314, 315, [BigInt(code)], "unknown-code"),
      ...(p === 0 ? [] : [zeros(256 + n, 255 + n + p)]),
    ],
  };
}
const votePassedRows: Record<string, Row> = Object.fromEntries(Object.keys(actions).map((code) => [code, votePassed(code)]));

// Point 1 of ADR-119: QuickLanded has no single length either. A batch of n lines has 162 x n
// bytes of lines, then p zero bytes fill the last word, and the data has 352 + 162 x n + p
// bytes. A table with a row for each of 1 to 32 lines could not build a batch without a line or
// of more than 32, which SIE-639 wants built whole, so the row is made for the number asked.
// The input has that number in its list, and the reader finds it in the length field. A line has
// its label and may have the share 0. A map bit for a line that the batch does not have gives
// no good bytes.
function quickLanded(n: number): Row {
  const p = (32 - ((162 * n) % 32)) % 32;
  const lines: Field = {
    name: "lines",
    bytes: 162 * n,
    made: {
      of: ["lines"],
      read: (fields) => {
        const read = listOf(fields.lines, "lines").map((line) => reader("0x0302", line, "lines", true));
        return () => concat(read.map((ofLine) => ofLine()));
      },
    },
  };
  return {
    event: "QuickLanded(uint64,uint64,uint64,bytes32,bytes,uint64,address,uint16,uint64,uint32)",
    bytes: 352 + 162 * n + p,
    pieces: [
      ...padded(number("restartNumber", 8)),
      ...padded(number("batchNumber", 8)),
      ...padded(number("taggingBlockNumber", 8)),
      hex("taggingBlockHash"),
      fixed("startOfLines", bigEndian(320n, 32)),
      ...padded(number("landingTime", 8)),
      ...padded(hex("lander", 20)),
      ...padded(number("landingPart", 2)),
      ...padded(number("quickNumber", 8)),
      ...padded({ ...hex("leftOut", 4), ruledOut: (map) => map >> BigInt(n) !== 0n }),
      fixed("lengthOfLines", bigEndian(BigInt(162 * n), 32)),
      lines,
      p,
    ],
    // The table of point 3. The reader has taken n from bytes 320 to 351, so their row holds for
    // every batch that it reads: it stands here so that a changed byte there is a fault.
    fixedBytes: [
      zeros(0, 23),
      zeros(32, 55),
      zeros(64, 87),
      only(128, 159, [320n], "padding"),
      zeros(160, 183),
      zeros(192, 203),
      zeros(224, 253),
      zeros(256, 279),
      zeros(288, 315),
      { from: 316, to: 319, holds: (map) => map >> BigInt(n) === 0n, reason: "line-count" },
      only(320, 351, [BigInt(162 * n)], "length"),
      ...(p === 0 ? [] : [zeros(352 + 162 * n, 351 + 162 * n + p)]),
    ],
  };
}

// Points 1 and 3 of ADR-119: ForcedRevealed and ExitRevealed hold a record 0x0602 and differ in
// the kind that they take at byte 68: 1 is a request and 2 a claim. The label of the record and
// everything else inside it is the business of its own decoder.
const revealed = (event: string, kind: bigint): Row => ({
  event,
  bytes: 320,
  pieces: [fixed("startOfRecord", bigEndian(32n, 32)), fixed("lengthOfRecord", bigEndian(225n, 32)), record, 31],
  fixedBytes: [only(0, 31, [32n], "padding"), zeros(32, 62), only(63, 63, [225n], "length"), only(68, 68, [kind], "unknown-code"), zeros(289, 319)],
});

// Point 2 of ADR-119: the keys are the set of section 9 without its label, and the set hash is
// Keccak-256 of the label 0x0503 and the keys. A set that its decoder refuses gives no good bytes.
const validatorSet = byLabel("0x0503");
const keysOfSet: Field = {
  name: "keys",
  bytes: 1440,
  made: {
    of: validatorSet.made!.of,
    read: (fields, where) => {
      const read = validatorSet.made!.read(fields, where);
      return () => read().subarray(2);
    },
  },
};
const hashOfSet: Field = {
  name: "setHash",
  bytes: 32,
  made: {
    of: validatorSet.made!.of,
    read: (fields, where) => {
      const read = validatorSet.made!.read(fields, where);
      return () => keccak256(read());
    },
  },
};
// Point 3 of ADR-119: bytes 0 to 31 of ValidatorChangeScheduled are Keccak-256 of the label
// 0x0503 and bytes 128 to 1,567. As in RootLanded the row stands once for the hash and once for
// what it covers.
const setHashOver = (from: number, to: number): FixedBytes => ({
  from,
  to,
  holds: (_, data) => toHex(data.subarray(0, 32)) === toHex(keccak256(concat([labelBytes("0x0503"), data.subarray(128, 1568)]))),
  reason: "set-hash",
});

// A list of the input, which must be there before the size of its event is known.
function listIn(own: Fields, name: string): unknown[] {
  if (!Object.hasOwn(own, name)) throw new Stop(`field ${name} is missing in input`);
  return listOf(own[name], name);
}

// Point 1 of ADR-122: DataPosted with n hashes has 128 + 32 x n bytes, and the word in front of
// the hashes counts them. Point 3: the reader takes n from the length of the data and refuses
// another number in bytes 96 to 127. No hash and more than 6 are read like any other number.
function dataPosted(n: number): Row {
  const hashes: Field = {
    name: "blobs",
    bytes: 32 * n,
    made: {
      of: ["blobs"],
      read: (fields) => {
        const read = listOf(fields.blobs, "blobs").map((blob) => partsOf([hex("versionedHash")], blob, "blobs").read);
        return () => concat(read.flatMap((ofBlob) => ofBlob()));
      },
    },
  };
  return {
    event: "DataPosted(address,uint64,bytes32[])",
    bytes: 128 + 32 * n,
    pieces: [...padded(hex("uploader", 20)), ...padded(number("uploadNumber", 8)), fixed("startOfHashes", bigEndian(96n, 32)), fixed("numberOfHashes", bigEndian(BigInt(n), 32)), hashes],
    fixedBytes: [zeros(0, 11), zeros(32, 55), only(64, 95, [96n], "padding"), only(96, 127, [BigInt(n)], "length")],
  };
}
const sizedByHashes: Sized = {
  row: dataPosted,
  asked: (own) => listIn(own, "blobs").length,
  found: (bytes) => {
    if (bytes.length < 128 || bytes.length % 32 !== 0) throw new Refused("length");
    return (bytes.length - 128) / 32;
  },
};

// Point 2 of ADR-122: the first list 0x050d and the update 0x050e of section 9, as a value of a
// list event: what `from` takes of the message, which starts with its label. The label reads the
// input, so what it refuses or stops at gives no good bytes, but an address has any length here.
function ofList(label: string, name: string, bytes: number, from: (message: Uint8Array) => Uint8Array): Field {
  const of = fieldNames(label);
  const read = (fields: Fields, where: string): (() => Uint8Array) => {
    const message = reader(label, Object.fromEntries(of.map((field) => [field, fields[field]])), where, false, true);
    return () => from(message());
  };
  return { name, bytes, made: { of, read } };
}
// Point 3 of ADR-122: a state hash is Keccak-256 of what `covered` takes of the event data. As
// in RootLanded the row stands once for the hash and once for what it covers.
const stateHashOver = (from: number, to: number, hashAt: number, covered: (data: Uint8Array) => Uint8Array): FixedBytes => ({
  from,
  to,
  holds: (_, data) => toHex(data.subarray(hashAt, hashAt + 32)) === toHex(keccak256(covered(data))),
  reason: "state-hash",
});
// The zero bytes that fill the last word behind a bytes value.
const fill = (bytes: number): number => (32 - (bytes % 32)) % 32;

// Point 1 of ADR-122: ListCreated with `length` bytes of addresses, 20 for each, has p zero
// bytes behind them and 128 + length + p bytes. The state hash covers the label 0x050D and the
// addresses. The row is made for any length, also for none and for one that 20 does not divide,
// which the README wants built whole.
function listCreated(length: number): Row {
  const p = fill(length);
  const covered = (data: Uint8Array): Uint8Array => concat([labelBytes("0x050d"), data.subarray(128, 128 + length)]);
  return {
    event: "ListCreated(uint64,bytes32,bytes)",
    bytes: 128 + length + p,
    pieces: [
      ...padded(number("fileDate", 8)),
      ofList("0x050d", "stateHash", 32, keccak256),
      fixed("startOfAddresses", bigEndian(96n, 32)),
      fixed("lengthOfAddresses", bigEndian(BigInt(length), 32)),
      ofList("0x050d", "addresses", length, (list) => list.subarray(2)),
      p,
    ],
    fixedBytes: [
      zeros(0, 23),
      stateHashOver(32, 63, 32, covered),
      only(64, 95, [96n], "padding"),
      only(96, 127, [BigInt(length)], "length"),
      ...(length === 0 ? [] : [stateHashOver(128, 127 + length, 32, covered)]),
      ...(p === 0 ? [] : [zeros(128 + length, 127 + length + p)]),
    ],
  };
}

// Point 1 of ADR-122: ListUpdated with a message of m bytes has p zero bytes behind it and
// 96 + m + p bytes. The state hash covers the message, which already starts with its label.
function listUpdated(m: number): Row {
  const p = fill(m);
  const covered = (data: Uint8Array): Uint8Array => data.subarray(96, 96 + m);
  return {
    event: "ListUpdated(bytes32,bytes)",
    bytes: 96 + m + p,
    pieces: [
      ofList("0x050e", "stateHash", 32, keccak256),
      fixed("startOfMessage", bigEndian(64n, 32)),
      fixed("lengthOfMessage", bigEndian(BigInt(m), 32)),
      ofList("0x050e", "message", m, (message) => message),
      p,
    ],
    fixedBytes: [
      stateHashOver(0, 31, 0, covered),
      only(32, 63, [64n], "padding"),
      only(64, 95, [BigInt(m)], "length"),
      stateHashOver(96, 95 + m, 0, covered),
      ...(p === 0 ? [] : [zeros(96 + m, 95 + m + p)]),
    ],
  };
}

// The size of a list event is the length of its bytes value: `least` bytes in front of the
// addresses of `lists`, and 20 for each address. Point 3 of ADR-122: the reader takes it from
// the length field at `at`, and refuses data that ends before it, a length that is not one of
// whole addresses, and one without an address.
function sizedByLists(lists: string[], least: number, at: number, row: (length: number) => Row): Sized {
  const formed = (length: bigint): boolean => length >= BigInt(least) && (length - BigInt(least)) % 20n === 0n;
  // The bytes of each address of the input, whatever their number.
  const addresses = (own: Fields): number[] => lists.flatMap((name) => listIn(own, name).map((entry) => hexOf(fieldsOf(entry, name, ["address"]).address, "address", name).length));
  const asked = (own: Fields): number => addresses(own).reduce((sum, bytes) => sum + bytes, least);
  return {
    row,
    asked,
    found: (bytes) => {
      if (bytes.length < at + 32) throw new Refused("length");
      const length = toNumber(bytes.subarray(at, at + 32));
      // A length above that of the data cannot be that of its bytes value, whatever its form.
      if (!formed(length) || length === BigInt(least) || length > BigInt(bytes.length)) throw new Refused("length");
      return Number(length);
    },
    lengthField: { at, formed },
    // The README: a list without an address, or with an address that is not 20 bytes, is built
    // whole and names no fault. The choices on SIE-685: an address of another length is built
    // only where the reader then refuses the length, so not where the lengths add up again.
    whole: (own) => {
      const wrong = addresses(own).some((bytes) => bytes !== 20);
      if (wrong && formed(BigInt(asked(own)))) throw new Stop("an address in input is not 20 bytes, and the length that follows is that of whole addresses");
      return wrong || asked(own) === least;
    },
  };
}

// Typed from section 10 of the interface ADR: the six events, the sanctions question and the
// inputs of three calls, each with its length and its values in their order. An event and the
// question have Ethereum's padded encoding. The input of a call is packed without padding, by
// SIE-232 rule 10. payExit has one row for each kind of exit entry. None of the ten is a label,
// so none stands in the table of the labels. The fixed bytes of the six events and the question
// are typed from the table in point 2 of ADR-117, which has none for a call. The four events
// behind them are typed from points 1 and 3 of ADR-118, the seven behind those from points 1
// and 3 of ADR-119, and the last eleven from points 1 and 3 of ADR-122.
export const names: Record<string, Row | { kinds: Record<string, Row> } | { codes: Record<string, Row> } | { lines: (n: number) => Row } | { sized: Sized }> = {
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
  RootLanded: {
    event: "RootLanded(bytes32,bytes,uint64)",
    bytes: 704,
    // The root hash, where the message starts, the time, the length of the message, the message,
    // and 12 zero bytes.
    pieces: [hashOfRootMessage, fixed("startOfMessage", bigEndian(96n, 32)), ...padded(number("time", 8)), fixed("lengthOfMessage", bigEndian(564n, 32)), rootMessage, 12],
    // The message is judged by its length and its hash alone.
    fixedBytes: [rootHashOver(0, 31), only(32, 63, [96n], "padding"), zeros(64, 87), zeros(96, 125), only(126, 127, [564n], "length"), rootHashOver(128, 691), zeros(692, 703)],
  },
  RootConfirmed: {
    event: "RootConfirmed(bytes32,uint8)",
    bytes: 64,
    pieces: [hex("rootHash"), ...padded(seatsMap("watcherSeats", 1, 5))],
    // Bits 5 to 7 of the map are free.
    fixedBytes: [zeros(32, 62)],
  },
  BackupSwitched: { event: "BackupSwitched(uint64)", bytes: 32, pieces: padded(number("restartNumber", 8)), fixedBytes: [zeros(0, 23)] },
  VotePassed: { codes: votePassedRows },
  QuickLanded: { lines: quickLanded },
  Paid: {
    event: "Paid(bytes32,bytes32,uint8,uint96,uint96,uint96,address,uint96,uint96)",
    bytes: 288,
    // The order is not that of PayoutRefused, which starts with the route.
    pieces: [
      hex("lineId"),
      hex("marker"),
      ...padded(oneOf("route", routes)),
      ...padded(number("amountSent", 12)),
      ...padded(number("quickFee", 12)),
      ...padded(number("tip", 12)),
      ...padded(hex("sender", 20)),
      ...padded(number("landerPart", 12)),
      ...padded(number("amountOwed", 12)),
    ],
    fixedBytes: [zeros(64, 94), only(95, 95, routes, "unknown-code"), zeros(96, 115), zeros(128, 147), zeros(160, 179), zeros(192, 203), zeros(224, 243), zeros(256, 275)],
  },
  ForcedRevealed: revealed("ForcedRevealed(bytes)", 1n),
  ExitRevealed: revealed("ExitRevealed(bytes)", 2n),
  RequestReopened: {
    event: "RequestReopened(uint64,uint64)",
    bytes: 64,
    pieces: [...padded(number("requestNumber", 8)), ...padded(number("place", 8))],
    fixedBytes: [zeros(0, 23), zeros(32, 55)],
  },
  ValidatorChangeScheduled: {
    event: "ValidatorChangeScheduled(bytes32,bytes,uint64)",
    bytes: 1568,
    pieces: [hashOfSet, fixed("startOfKeys", bigEndian(96n, 32)), ...padded(number("startTime", 8)), fixed("lengthOfKeys", bigEndian(1440n, 32)), keysOfSet],
    // The keys are judged by their length and their hash alone.
    fixedBytes: [setHashOver(0, 31), only(32, 63, [96n], "padding"), zeros(64, 87), zeros(96, 125), only(126, 127, [1440n], "length"), setHashOver(128, 1567)],
  },
  ClosingStarted: { event: "ClosingStarted(uint64)", bytes: 32, pieces: padded(number("startTime", 8)), fixedBytes: [zeros(0, 23)] },
  DataPosted: { sized: sizedByHashes },
  RootFinished: { event: "RootFinished(bytes32,uint64)", bytes: 64, pieces: [hex("rootHash"), ...padded(number("rootHeight", 8))], fixedBytes: [zeros(32, 55)] },
  QuickRejected: { event: "QuickRejected(uint64)", bytes: 32, pieces: padded(number("quickNumber", 8)), fixedBytes: [zeros(0, 23)] },
  PaymentFailed: { event: "PaymentFailed(bytes32,address)", bytes: 64, pieces: [hex("lineId"), ...padded(hex("receiver", 20))], fixedBytes: [zeros(32, 43)] },
  Sealed: { event: "Sealed(bytes32,uint64)", bytes: 64, pieces: [hex("seal"), ...padded(number("time", 8))], fixedBytes: [zeros(32, 55)] },
  KeyTakenOver: { event: "KeyTakenOver(bytes32,address)", bytes: 64, pieces: [hex("marker"), ...padded(hex("sender", 20))], fixedBytes: [zeros(32, 43)] },
  VoteEnded: {
    event: "VoteEnded(uint64,uint8)",
    bytes: 64,
    pieces: [...padded(number("actionNumber", 8)), ...padded(oneOf("voteResult", results))],
    fixedBytes: [zeros(0, 23), zeros(32, 62), only(63, 63, results, "unknown-code")],
  },
  ExitOpened: { event: "ExitOpened(bytes32,uint64)", bytes: 64, pieces: [hex("rootHash"), ...padded(number("time", 8))], fixedBytes: [zeros(32, 55)] },
  // The pay address and the number may be zero here: the limits of 0x050c stay with that label.
  PayAddressSet: {
    event: "PayAddressSet(bytes32,address,uint64)",
    bytes: 96,
    pieces: [hex("slhDsaKey"), ...padded(hex("payAddress", 20)), ...padded(number("messageNumber", 8))],
    fixedBytes: [zeros(32, 43), zeros(64, 87)],
  },
  ListCreated: { sized: sizedByLists(["addresses"], 0, 96, listCreated) },
  ListUpdated: { sized: sizedByLists(["additions", "removals"], 116, 64, listUpdated) },
};

// The row of VotePassed for the code at bytes 314 and 315 of its data. Data that ends before
// the code has a wrong length, by point 3 of ADR-118.
function votePassedIn(bytes: Uint8Array): Row {
  if (bytes.length < 316) throw new Refused("length");
  const code = toHex(bytes.subarray(314, 316));
  if (!Object.hasOwn(votePassedRows, code)) throw new Refused("unknown-code");
  return votePassedRows[code];
}

// The row of QuickLanded for the number of lines in bytes 320 to 351 of its data, by point 3 of
// ADR-119. Data that ends before that number has a wrong length, and so has a number that 162
// does not divide. No line and more than 32 are a wrong number of lines, also in data that is
// whole for them.
function quickLandedIn(bytes: Uint8Array): Row {
  if (bytes.length < 352) throw new Refused("length");
  const lengthOfLines = toNumber(bytes.subarray(320, 352));
  if (lengthOfLines % 162n !== 0n) throw new Refused("length");
  const n = lengthOfLines / 162n;
  if (n < 1n || n > 32n) throw new Refused("line-count");
  return quickLanded(Number(n));
}

// The row of a name. For payExit the kind of the exit entry says which one, never the bytes.
// For VotePassed the action code of the input does, and for QuickLanded its number of lines.
// A row that is made for a size has the one that `from` holds or asks for: the event data, or
// the fields of an input.
function rowOf(name: string, from: Uint8Array | Fields, entryKind?: bigint, actionCode?: string, lines?: number): Row {
  const named = names[name];
  if ("sized" in named) return named.sized.row(from instanceof Uint8Array ? named.sized.found(from) : named.sized.asked(from));
  if ("lines" in named) {
    if (lines === undefined) throw new Stop("field lines is missing in input");
    return named.lines(lines);
  }
  if ("codes" in named) {
    if (actionCode === undefined || !Object.hasOwn(named.codes, actionCode)) throw new Stop("actionCode in input is a value that the ADR rules out");
    return named.codes[actionCode];
  }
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
// with the reason of ADR-117, ADR-118, ADR-119 or ADR-122. Every other byte may have any value.
// For VotePassed the code in the bytes says which row counts, for QuickLanded the length of its
// lines, for DataPosted the length of the data and for a list event its length field.
export function readName(name: string, bytes: Uint8Array, entryKind?: bigint): void {
  const row = name === "VotePassed" ? votePassedIn(bytes) : name === "QuickLanded" ? quickLandedIn(bytes) : rowOf(name, bytes, entryKind);
  if (bytes.length !== row.bytes) throw new Refused("length");
  for (const { from, to, holds, reason } of fixedIn(row, bytes)) {
    if (!holds(toNumber(bytes.subarray(from, to + 1)), bytes)) throw new Refused(reason);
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
  // Point 3 of ADR-119: a request has the kind 1 and a claim the kind 2.
  ForcedRevealed: (value) => (value("kind") !== 1n ? "kind in input is not 1 for ForcedRevealed" : undefined),
  ExitRevealed: (value) => (value("kind") !== 2n ? "kind in input is not 2 for ExitRevealed" : undefined),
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
  // changedByte: one byte that ADR-117, ADR-118, ADR-119 or ADR-122 fixes gets another value. A call has no such byte.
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
  // ADR-119 leaves open which reason the length of another number of lines has in the same data.
  if (name === "QuickLanded" && at >= 320 && at <= 351 && toNumber(faulty.subarray(320, 352)) % 162n === 0n) {
    throw new Stop("changedByte in input makes the length of lines another multiple of 162");
  }
  // The choices on SIE-685: so does ADR-122 for another length of whole addresses, under which
  // the state hash no longer fits either.
  const named = names[name];
  const field = "sized" in named ? named.sized.lengthField : undefined;
  if (field !== undefined && at >= field.at && at < field.at + 32 && field.formed(toNumber(faulty.subarray(field.at, field.at + 32)))) {
    throw new Stop("changedByte in input makes the length that of another number of addresses");
  }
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
  let actionCode: string | undefined;
  if (name === "VotePassed") {
    if (!Object.hasOwn(own, "actionCode")) throw new Stop("field actionCode is missing in input");
    actionCode = toHex(hexOf(own.actionCode, "actionCode", "input"));
  }
  let lines: number | undefined;
  if (name === "QuickLanded" && Object.hasOwn(own, "lines")) lines = listOf(own.lines, "lines").length;
  // The README: a batch without a line or of more than 32 is built whole and names no fault.
  const wholeBatch = lines !== undefined && (lines < 1 || lines > 32);
  if (wholeBatch && fault !== undefined) throw new Stop(`${fault} stands in a case of QuickLanded without 1 to 32 lines`);
  // So is a list without an address or with an address that is not 20 bytes.
  const ofName = names[name];
  const wholeList = "sized" in ofName && ofName.sized.whole !== undefined && ofName.sized.whole(own);
  if (wholeList && fault !== undefined) throw new Stop(`${fault} stands in a case of ${name} without an address or with an address that is not 20 bytes`);
  const whole = wholeBatch || wholeList;
  const row = rowOf(name, own, entryKind, actionCode, lines);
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

  if (fault === undefined && !whole) {
    return row.event === undefined ? { bytes: toHex(good) } : { bytes: toHex(good), topic: toHex(keccak256(ascii(row.event))) };
  }
  const faulty = fault === undefined ? good : withFault(name, row, good, fault, fields[fault]);
  try {
    readName(name, faulty, entryKind);
  } catch (error) {
    if (error instanceof Refused) return { bytes: toHex(faulty), refused: error.message };
    throw error;
  }
  throw new Stop("the ADR names no refusal for the bytes with this fault");
}
