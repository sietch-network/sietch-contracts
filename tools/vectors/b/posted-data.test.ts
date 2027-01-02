import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { workOut } from "./cases.ts";
import { keccak256 } from "./hashes.ts";
import { Stop } from "./layouts.ts";

// Round 3: the posted data 0x0701, the order hash 0x0803 and the node name 0x0806. What the test
// expects is typed from sections 0, 5, 8, 9 and 13 of the interface ADR, from points 6 and 7 of
// ADR-113 and from the README, apart from the program's tables.
//
// No assertion here may print bytes or a result that the program worked out: the log of a run is
// public. Such values are compared with assert.ok and a message that names the case.
//
// The ADR does not say who refuses rows in a wrong order, the markers of a merge in a wrong order,
// or a line with share 0 or a wrong fee in posted data. No test here tries one of them.

type Fields = Record<string, any>;
type Case = { id: string; label: string; input: Fields; refused?: string; madeFrom?: string };

const here = import.meta.dirname;
const vectors = join(here, "../../../vectors");
const casesOf = (name: string): Case[] => JSON.parse(readFileSync(join(vectors, name), "utf8")).cases;
// The cases wait in a file of their own until they stand at the end of inputs.json.
const ofInputs = casesOf("inputs.json");
const waiting = existsSync(join(vectors, "inputs-posted-data.json")) ? casesOf("inputs-posted-data.json") : [];
const threeLabels = ["0x0701", "0x0803", "0x0806"];
const ofFile = [...ofInputs, ...waiting].filter((c) => threeLabels.includes(c.label));

const hex = (bytes: Uint8Array): string => "0x" + Buffer.from(bytes).toString("hex");
const fromHex = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text.slice(2), "hex"));
const joined = (...parts: Uint8Array[]): Uint8Array => Uint8Array.from(Buffer.concat(parts));
// Section 0: a number is big-endian and fills its field.
const packed = (value: bigint, bytes: number): Uint8Array => fromHex("0x" + value.toString(16).padStart(2 * bytes, "0"));
const valueBytes = (value: string, bytes: number): Uint8Array => (value.startsWith("0x") ? fromHex(value) : packed(BigInt(value), bytes));
const bytesIn = (text: string): number => (text.length - 2) / 2;
const bytes32 = (byte: string): string => "0x" + byte.repeat(32);
const otherLastDigit = (text: string): string => text.slice(0, -1) + (parseInt(text.slice(-1), 16) ^ 1).toString(16);

// ---- What the test expects.

// Field, offset, bytes.
type Layout = [name: string, offset: number, bytes: number][];

// Section 8: the header, 78 bytes with its label. The input does not give the number of rows.
const header: Layout = [
  ["interfaceVersion", 2, 2],
  ["generation", 4, 2],
  ["restartNumber", 6, 8],
  ["rootHeight", 14, 8],
  ["parentRootHash", 22, 32],
  ["firstSietchBlockNumber", 54, 8],
  ["lastSietchBlockNumber", 62, 8],
  ["numberOfRows", 70, 8],
];

// Section 5: a line, 162 bytes with its label. Section 8 takes its 160 bytes behind the label.
const line: Layout = [
  ["withdrawalTag", 2, 32],
  ["marker", 34, 32],
  ["share", 66, 12],
  ["asset", 78, 8],
  ["receiver", 86, 20],
  ["quickFee", 106, 12],
  ["payoutTip", 118, 12],
  ["changeNoteHash", 130, 32],
];
const lineFrom = (at: number): Layout => line.map(([name, offset, bytes]) => [name, at + offset - 2, bytes]);

// Section 8: each row with the total of its table. The offsets count from the row type.
const rowOf: Record<string, { total: number; fields: Layout }> = {
  "0x0001": { total: 50, fields: [["sietchBlockNumber", 2, 8], ["sietchBlockHash", 10, 32], ["ethereumBlockNumber", 42, 8]] },
  "0x0002": { total: 98, fields: [["marker", 2, 32], ["noteHash0", 34, 32], ["noteHash1", 66, 32]] },
  "0x0003": { total: 98, fields: [["lowerMarker", 2, 32], ["higherMarker", 34, 32], ["noteHash", 66, 32]] },
  "0x0004": { total: 164, fields: [["linePart", 2, 2], ...lineFrom(4)] },
  "0x0005": { total: 172, fields: [["linePart", 2, 2], ["batchNumber", 4, 8], ...lineFrom(12)] },
  "0x0006": { total: 42, fields: [["depositNumber", 2, 8], ["noteHash", 10, 32]] },
  "0x0007": { total: 44, fields: [["queue", 2, 2], ["requestNumber", 4, 8], ["marker", 12, 32]] },
  "0x0008": { total: 52, fields: [["restartNumber", 2, 8], ["batchNumber", 10, 8], ["lineIndex", 18, 2], ["lineId", 20, 32]] },
};
const rowTypes = Object.keys(rowOf);

// A layout behind the 2 bytes it starts with: a label or a row type.
function filled(start: string, layout: Layout, values: Fields, total: number): Uint8Array {
  const bytes = new Uint8Array(total);
  bytes.set(fromHex(start), 0);
  let end = 2;
  for (const [name, offset, width] of layout) {
    const part = valueBytes(values[name], width);
    assert.equal(part.length, width, `${start}: ${name} has the bytes of its field`);
    assert.equal(offset, end, `${start}: ${name} follows the field before it`);
    bytes.set(part, offset);
    end += width;
  }
  assert.equal(end, total, `${start}: the fields fill the total`);
  return bytes;
}

// Section 8: the header, which counts the rows, then all rows in the order given.
function expectedBytes(label: string, input: Fields): Uint8Array {
  if (label === "0x0803") return filled(label, [["parentBlockHash", 2, 32], ["transactionHash", 34, 32]], input, 66);
  if (label === "0x0806") return filled(label, [["linkKey", 2, 2592]], input, 2594);
  const rows = input.rows.map((row: Fields) => filled(row.rowType, rowOf[row.rowType].fields, row, rowOf[row.rowType].total));
  return joined(filled(label, header, { ...input, numberOfRows: String(rows.length) }, 78), ...rows);
}

// Where row number `index` starts.
const rowAt = (input: Fields, index: number): number => input.rows.slice(0, index).reduce((at: number, row: Fields) => at + rowOf[row.rowType].total, 78);

// ---- What the program gives for one case, from its label and input alone.

const work = (label: string, input: Fields): Fields => workOut(label, structuredClone(input));

function isGood(what: string, label: string, input: Fields): Fields {
  const worked = work(label, input);
  assert.equal(worked.refused, undefined, what);
  assert.deepEqual(Object.keys(worked), ["bytes", "result"], what);
  const expected = expectedBytes(label, input);
  assert.ok(worked.bytes === hex(expected), `${what}: bytes`);
  assert.ok(worked.result === hex(keccak256(expected)), `${what}: result`);
  return worked;
}

function isRefused(what: string, label: string, input: Fields, reason: string): void {
  const worked = work(label, input);
  assert.equal(worked.refused, reason, what);
  assert.deepEqual(Object.keys(worked), ["refused"], what);
}

function stopsWith(what: string, label: string, input: Fields, message: string): void {
  let stopped: unknown;
  try {
    work(label, input);
  } catch (error) {
    stopped = error;
  }
  assert.ok(stopped instanceof Stop, `${what}: the program stops`);
  assert.equal(stopped.message, message, what);
}

// The input of a case of the files, as a copy.
function inputOf(id: string): Fields {
  const found = [...ofFile, ...ofInputs].find((c) => c.id === id);
  assert.ok(found, `${id} is in the files`);
  return structuredClone(found.input);
}
function changed(id: string, change: (input: Fields) => void): Fields {
  const input = inputOf(id);
  change(input);
  return input;
}

const all = "posted-data-all-different";
const firstRoot = "posted-data-first-root";
const noRows = "posted-data-no-rows";
const orderHash = "order-hash-parent-1-transaction-1";
const nodeName = "node-name";

// The only row of a type in the case with one row of each type.
const placeOf = (rowType: string): number => inputOf(all).rows.findIndex((row: Fields) => row.rowType === rowType);
const inRow = (rowType: string, change: (row: Fields) => void): Fields => changed(all, (input) => change(input.rows[placeOf(rowType)]));
const withValue = (rowType: string, name: string, value: unknown): Fields => inRow(rowType, (row) => (row[name] = value));

// ---- Running the program on cases, in a folder of its own.

function run(cases: unknown[]): { status: number | null; stdout: string; stderr: string; text: string } {
  const folder = mkdtempSync(join(tmpdir(), "vectors-b-posted-data-"));
  try {
    const output = join(folder, "output.json");
    writeFileSync(join(folder, "labels.json"), readFileSync(join(vectors, "labels.json")));
    writeFileSync(join(folder, "inputs.json"), JSON.stringify({ interfaceVersion: "0x0100", cases }));
    const ran = spawnSync(process.execPath, [join(here, "main.ts"), output, folder], { encoding: "utf8" });
    return { status: ran.status, stdout: ran.stdout, stderr: ran.stderr, text: existsSync(output) ? readFileSync(output, "utf8") : "" };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

const outputOf = (cases: unknown[]): string => JSON.stringify({ interfaceVersion: "0x0100", cases }, null, 2) + "\n";

// ---- The cases of the file.

test("the files have 31 cases of the three labels, 10 of them good, and one good case has a row of each of the eight types", () => {
  const count = (good: boolean): number[] => threeLabels.map((label) => ofFile.filter((c) => c.label === label && (c.refused === undefined) === good).length);
  assert.equal(ofFile.length, 31);
  assert.deepEqual(count(true), [3, 6, 1]);
  assert.deepEqual(count(false), [17, 2, 2]);
  assert.deepEqual(inputOf(all).rows.map((row: Fields) => row.rowType).sort(), rowTypes);
});

test("each of the 10 good cases of the file has the bytes and the result that the test puts together field by field, and nothing else", () => {
  const good = ofFile.filter((c) => c.refused === undefined);
  assert.equal(good.length, 10);
  for (const c of good) isGood(c.id, c.label, c.input);
});

test("each of the 21 refused cases of the file is refused with the reason that the file names", () => {
  const refused = ofFile.filter((c) => c.refused !== undefined);
  assert.equal(refused.length, 21);
  for (const c of refused) isRefused(c.id, c.label, c.input, c.refused!);
});

test("the program writes the 31 cases with what each gives by its label and input, and counts them", () => {
  const ran = run(ofFile);
  assert.deepEqual([ran.status, ran.stderr, ran.stdout], [0, "", "31 cases: 10 good, 21 refused\n"]);
  assert.ok(ran.text === outputOf(ofFile.map(({ id, label, input }) => ({ id, label, input, ...work(label, input) }))), "the output is that of each case alone");
});

test("without refused and madeFrom and with other ids the output is the same apart from the ids, and a refused and a madeFrom that are wrong change nothing", () => {
  const own = run(ofFile);
  assert.deepEqual([own.status, own.stderr], [0, ""]);

  const neutral = run(ofFile.map(({ label, input }, i) => ({ id: `case-${i}`, label, input })));
  assert.deepEqual([neutral.status, neutral.stderr], [0, ""]);
  const renamed = JSON.parse(own.text);
  for (const [i, c] of renamed.cases.entries()) c.id = `case-${i}`;
  assert.ok(neutral.text === outputOf(renamed.cases), "the output differs only in the ids");

  const misleading = run(ofFile.map(({ id, label, input, refused }) => ({ id, label, input, refused: refused === "length" ? "leftover" : "length", madeFrom: orderHash })));
  assert.deepEqual([misleading.status, misleading.stderr], [0, ""]);
  assert.ok(misleading.text === own.text, "the output is the same");
});

// ---- The header and the rows.

test("the header has 78 bytes, and each of the eight rows has the total of its table and starts with its row type", () => {
  const head = isGood("no rows", "0x0701", inputOf(noRows));
  assert.equal(bytesIn(head.bytes), 78);
  assert.ok(head.bytes.startsWith("0x0701"), "the label");
  // The rows are added one by one, and each makes the bytes longer by its total.
  const totals: Record<string, number> = {};
  let end = 78;
  for (const [index, { rowType }] of inputOf(all).rows.entries()) {
    const { bytes } = isGood(`the rows up to ${rowType}`, "0x0701", changed(all, (input) => (input.rows = input.rows.slice(0, index + 1))));
    assert.ok(bytes.slice(2 + 2 * end, 2 + 2 * (end + 2)) === rowType.slice(2), `${rowType}: the row type`);
    totals[rowType] = bytesIn(bytes) - end;
    end = bytesIn(bytes);
  }
  assert.deepEqual(totals, { "0x0001": 50, "0x0002": 98, "0x0003": 98, "0x0004": 164, "0x0005": 172, "0x0006": 42, "0x0007": 44, "0x0008": 52 });
});

test("each field of the header stands at its offset", () => {
  const input = inputOf(all);
  const bytes = fromHex(isGood(all, "0x0701", input).bytes);
  const at = (from: number, to: number): string => hex(bytes.subarray(from, to));
  assert.ok(at(2, 4) === "0x0100", "interface version at 2");
  assert.ok(BigInt(at(4, 6)) === BigInt(input.generation), "generation at 4");
  assert.ok(BigInt(at(6, 14)) === BigInt(input.restartNumber), "restart number at 6");
  assert.ok(BigInt(at(14, 22)) === BigInt(input.rootHeight), "root height at 14");
  assert.ok(at(22, 54) === input.parentRootHash, "parent root hash at 22");
  assert.ok(BigInt(at(54, 62)) === BigInt(input.firstSietchBlockNumber), "first Sietch block at 54");
  assert.ok(BigInt(at(62, 70)) === BigInt(input.lastSietchBlockNumber), "last Sietch block at 62");
  assert.ok(BigInt(at(70, 78)) === 8n, "number of rows at 70");
});

// Another value that stays good.
const otherValue = (name: string, value: string): string => {
  const others: Fields = { linePart: "0x0102", queue: "1", quickFee: "34000", payoutTip: "5600" };
  return others[name] ?? (value.startsWith("0x") ? otherLastDigit(value) : String(BigInt(value) ^ 1n));
};

test("one changed byte or number in each field of the header and of each row changes the bytes of that field and no other, and the result", () => {
  const base = isGood(all, "0x0701", inputOf(all));
  const tried: string[] = [];
  const changesOnly = (what: string, at: number, width: number, value: string, input: Fields): void => {
    const worked = isGood(what, "0x0701", input);
    const expected = fromHex(base.bytes);
    expected.set(valueBytes(value, width), at);
    assert.ok(worked.bytes === hex(expected), `${what}: the bytes at ${at}`);
    assert.ok(worked.bytes !== base.bytes && worked.result !== base.result, `${what}: bytes and result differ`);
    tried.push(what);
  };
  for (const [name, offset, width] of header) {
    // There is one interface version, and the program counts the rows. Both have their own tests.
    if (["interfaceVersion", "numberOfRows"].includes(name)) continue;
    const value = otherValue(name, inputOf(all)[name]);
    changesOnly(`header, ${name}`, offset, width, value, changed(all, (input) => (input[name] = value)));
  }
  for (const [index, row] of inputOf(all).rows.entries()) {
    for (const [name, offset, width] of rowOf[row.rowType].fields) {
      const value = otherValue(name, row[name]);
      changesOnly(`row ${row.rowType}, ${name}`, rowAt(inputOf(all), index) + offset, width, value, changed(all, (input) => (input.rows[index][name] = value)));
    }
  }
  // By hand from section 8: 6 of the header, then the fields behind the type of each row.
  assert.equal(tried.length, 6 + 3 + 3 + 3 + 9 + 10 + 2 + 3 + 4);
});

test("the program counts the rows in 8 bytes: none, one, and numbers on both sides of 256", () => {
  for (const n of [0, 1, 2, 255, 256, 257, 300]) {
    const block = { rowType: "0x0001", sietchBlockNumber: "8", sietchBlockHash: bytes32("cd"), ethereumBlockNumber: "1000" };
    const deposits = Array.from({ length: Math.max(n - 1, 0) }, (_, i) => ({ rowType: "0x0006", depositNumber: String(i + 1), noteHash: bytes32("ab") }));
    const rows = n === 0 ? [] : [block, ...deposits];
    const worked = isGood(`${n} rows`, "0x0701", changed(noRows, (input) => (input.rows = rows)));
    assert.equal(bytesIn(worked.bytes), n === 0 ? 78 : 78 + 50 + 42 * (n - 1), `${n} rows`);
    assert.ok(BigInt("0x" + worked.bytes.slice(2 + 2 * 70, 2 + 2 * 78)) === BigInt(n), `${n} rows: their number`);
  }
});

test("the rows stand in the order given: a transfer and a merge of one block that change places give other bytes, and the two payments keep the order of their messages", () => {
  const input = inputOf(firstRoot);
  const at = input.rows.findIndex((row: Fields) => row.rowType === "0x0002");
  assert.equal(input.rows[at + 1].rowType, "0x0003");
  const swapped = structuredClone(input);
  [swapped.rows[at], swapped.rows[at + 1]] = [input.rows[at + 1], input.rows[at]];
  const [one, other] = [isGood(firstRoot, "0x0701", input), isGood("transfer and merge swapped", "0x0701", swapped)];
  assert.ok(one.bytes !== other.bytes && one.result !== other.result, "bytes and result differ");
  // ADR-113 point 7: the payment of reserve 3 stands before that of reserve 0.
  const numbers = input.rows.filter((row: Fields) => row.rowType === "0x0006").map((row: Fields) => BigInt(row.depositNumber));
  assert.deepEqual(numbers.slice(4, 6), [2n ** 48n + 2n ** 32n * 3n + 1n, 2n ** 48n + 1n]);
});

test("the codes of section 8 are worked out: each part in a Slow and in a Quick line, and each queue", () => {
  for (const rowType of ["0x0004", "0x0005"]) {
    for (const part of ["0x0101", "0x0102", "0x0202"]) isGood(`${rowType}, part ${part}`, "0x0701", withValue(rowType, "linePart", part));
  }
  for (const queue of ["1", "2"]) isGood(`queue ${queue}`, "0x0701", withValue("0x0007", "queue", queue));
});

// ---- Refusals of posted data, one fault each.

test("each hex field of the header and of each row that is one byte short or long is refused as length, the version, a row type and a part too", () => {
  let tried = 0;
  const bothWays = (what: string, value: string, to: (other: string) => Fields): void => {
    isRefused(`${what}, short`, "0x0701", to(value.slice(0, -2)), "length");
    isRefused(`${what}, long`, "0x0701", to(value + "00"), "length");
    tried++;
  };
  const input = inputOf(all);
  for (const name of ["interfaceVersion", "parentRootHash"]) bothWays(name, input[name], (other) => changed(all, (input) => (input[name] = other)));
  for (const row of input.rows) {
    for (const [name, value] of Object.entries(row) as [string, string][]) {
      if (value.startsWith("0x")) bothWays(`row ${row.rowType}, ${name}`, value, (other) => withValue(row.rowType, name, other));
    }
  }
  // By hand: 2 in the header, a type in each of 8 rows, then the hashes, the parts and the receivers.
  assert.equal(tried, 2 + 8 + 1 + 3 + 3 + 5 + 5 + 1 + 1 + 1);
});

test("another interface version is refused as version", () => {
  for (const version of ["0x0000", "0x0001", "0x000a", "0x0101", "0x0200", "0xffff"]) {
    isRefused(version, "0x0701", changed(all, (input) => (input.interfaceVersion = version)), "version");
  }
});

test("a row type that the ADR does not have is refused as unknown-code around the fields of each of the eight rows, and does not stop the program", () => {
  for (const rowType of rowTypes) {
    for (const code of ["0x0000", "0x0009", "0x000a", "0x0100", "0x0101", "0x0800", "0x8001", "0xffff"]) {
      isRefused(`${rowType} as ${code}`, "0x0701", withValue(rowType, "rowType", code), "unknown-code");
    }
  }
});

test("a part other than the three of section 8 and a queue other than 1 and 2 are refused as unknown-code", () => {
  for (const rowType of ["0x0004", "0x0005"]) {
    for (const part of ["0x0000", "0x0001", "0x0002", "0x0100", "0x0103", "0x0201", "0x0203", "0x0301", "0x0302", "0xffff"]) {
      isRefused(`${rowType}, part ${part}`, "0x0701", withValue(rowType, "linePart", part), "unknown-code");
    }
  }
  for (const queue of ["0", "3", "256", "512", "65535"]) isRefused(`queue ${queue}`, "0x0701", withValue("0x0007", "queue", queue), "unknown-code");
});

test("a share that does not fit the 12 bytes of an amount is refused as amount, and the largest that fits is worked out", () => {
  for (const rowType of ["0x0004", "0x0005"]) {
    isGood(`${rowType}, share 2^96 - 1`, "0x0701", withValue(rowType, "share", String(2n ** 96n - 1n)));
    isRefused(`${rowType}, share 2^96`, "0x0701", withValue(rowType, "share", String(2n ** 96n)), "amount");
  }
});

// Point 6 of ADR-113: the first and the last number of a deposit, of a released entry and of a
// payment from a reserve, with a reserve below 2^15 and a sequence number from 1 to 2^32 - 1.
const two32 = 2n ** 32n;
const two48 = 2n ** 48n;
const ofReserve = (reserve: bigint): [first: bigint, last: bigint] => [two48 + two32 * reserve + 1n, two48 + two32 * reserve + two32 - 1n];

test("a deposit number at each end of the three ranges of point 6 of ADR-113 is worked out", () => {
  const ends = [1n, two32 - 1n, two32 + 1n, 2n ** 33n - 1n, ...[0n, 1n, 32766n, 32767n].flatMap(ofReserve)];
  // The ends that the ADR writes out.
  assert.deepEqual([ends[1], ends[2], ends[3], ends[4], ends.at(-1)], [4294967295n, 4294967297n, 8589934591n, 281474976710657n, 422212465065983n]);
  for (const number of ends) isGood(`number ${number}`, "0x0701", withValue("0x0006", "depositNumber", String(number)));
});

test("a deposit number just outside each end of the ranges, sequence number 0 of a reserve and everything behind the last reserve are refused as deposit-number", () => {
  const outside = [0n, two32, 2n ** 33n, 2n ** 40n - 1n, 2n ** 40n + 2n ** 39n, two48 - 1n, two48, two48 + two32, two48 + two32 * 32767n, two48 + 2n ** 47n, two48 + 2n ** 47n + 1n, 2n ** 64n - 1n, 2n ** 64n, 2n ** 64n + 1n];
  for (const number of outside) isRefused(`number ${number}`, "0x0701", withValue("0x0006", "depositNumber", String(number)), "deposit-number");
});

test("a number of rows above the real one is refused as length and one below it as leftover, up to the largest that 8 bytes hold", () => {
  const withNumber = (id: string, number: bigint): Fields => changed(id, (input) => (input.numberOfRows = String(number)));
  for (const number of [9n, 10n, 256n, 2n ** 32n + 8n, 2n ** 53n + 1n, 2n ** 63n, 2n ** 64n - 2n, 2n ** 64n - 1n]) isRefused(`${number} for 8 rows`, "0x0701", withNumber(all, number), "length");
  for (const number of [0n, 1n, 7n]) isRefused(`${number} for 8 rows`, "0x0701", withNumber(all, number), "leftover");
  for (const number of [1n, 2n ** 64n - 1n]) isRefused(`${number} for no rows`, "0x0701", withNumber(noRows, number), "length");
});

test("one byte or more behind the last row is refused as leftover, also where the bytes are a whole row and where there is no row", () => {
  const row = hex(filled("0x0006", rowOf["0x0006"].fields, { depositNumber: "1", noteHash: bytes32("ab") }, 42));
  for (const id of [all, noRows]) {
    for (const extra of ["0x00", "0xff", "0x0000", row]) {
      isRefused(`${id}, ${bytesIn(extra)} more bytes`, "0x0701", changed(id, (input) => (input.extraBytes = extra)), "leftover");
    }
  }
});

// ---- Stops of posted data. Each comes before any value can refuse the case.

// The same input as it is, and with a version that would be refused.
const alsoRefused = (what: string, input: Fields, message: string): void => {
  stopsWith(what, "0x0701", input, message);
  stopsWith(`${what}, beside another version`, "0x0701", { ...input, interfaceVersion: "0x0101" }, message);
};

test("posted data stops without any one of its fields and with a field that it does not have, in the header and in each row", () => {
  let tried = 0;
  for (const name of Object.keys(inputOf(all))) {
    const input = inputOf(all);
    delete input[name];
    stopsWith(`without ${name}`, "0x0701", input, `field ${name} is missing in input`);
    tried++;
  }
  for (const row of inputOf(all).rows) {
    const { rowType } = row;
    for (const name of Object.keys(row)) {
      alsoRefused(`row ${rowType} without ${name}`, inRow(rowType, (row) => delete row[name]), `field ${name} is missing in rows`);
      tried++;
    }
    alsoRefused(`row ${rowType} with a colour`, inRow(rowType, (row) => (row.colour = "1")), "unknown field colour in rows");
  }
  // By hand: 8 at the top with rows, then the type of each of 8 rows and the fields behind it.
  assert.equal(tried, 8 + 8 + 3 + 3 + 3 + 9 + 10 + 2 + 3 + 4);
  alsoRefused("a colour", changed(all, (input) => (input.colour = "1")), "unknown field colour in input");
});

test("posted data stops on a field that stands in the wrong place: of a row in the header, of the header in a row, of another row, and the two fault fields in a row", () => {
  alsoRefused("a row type at the top", changed(all, (input) => (input.rowType = "0x0001")), "unknown field rowType in input");
  alsoRefused("a marker at the top", changed(all, (input) => (input.marker = bytes32("11"))), "unknown field marker in input");
  const misplaced: [rowType: string, name: string, value: unknown][] = [
    ["0x0001", "rootHeight", "1"],
    ["0x0002", "noteHash", bytes32("11")],
    ["0x0003", "marker", bytes32("11")],
    ["0x0004", "batchNumber", "1"],
    ["0x0005", "lineIndex", "1"],
    ["0x0006", "asset", "0"],
    ["0x0007", "lineId", bytes32("11")],
    ["0x0008", "linePart", "0x0101"],
    ["0x0008", "numberOfRows", "9"],
    ["0x0008", "extraBytes", "0xff"],
    ["0x0008", "rows", []],
  ];
  for (const [rowType, name, value] of misplaced) alsoRefused(`row ${rowType} with ${name}`, withValue(rowType, name, value), `unknown field ${name} in rows`);
});

test("a row of an unknown type stops the program if its fields are not those of one of the eight rows", () => {
  const message = "a row of an unknown type in rows has the fields of none of the eight rows";
  for (const rowType of rowTypes) {
    const unknown = (change: (row: Fields) => void): Fields => inRow(rowType, (row) => change(Object.assign(row, { rowType: "0x0009" })));
    alsoRefused(`${rowType} as 0x0009 with a colour`, unknown((row) => (row.colour = "1")), message);
    // A Quick line without its batch number has the fields of a Slow line.
    for (const name of rowOf[rowType].fields.map(([name]) => name).filter((name) => name !== "batchNumber")) {
      alsoRefused(`${rowType} as 0x0009 without ${name}`, unknown((row) => delete row[name]), message);
    }
  }
  alsoRefused("a row of an unknown type alone", inRow("0x0008", (row) => {
    for (const name of Object.keys(row)) delete row[name];
    row.rowType = "0x0009";
  }), message);
  // Its values are read like those of a known row.
  alsoRefused("a line ID in upper case under 0x0009", inRow("0x0008", (row) => Object.assign(row, { rowType: "0x0009", lineId: bytes32("AB") })), "lineId in rows is not lower-case hex");
});

test("the two fault fields stop the program where they name no one fault: the real number of rows, no extra bytes, and both at once", () => {
  alsoRefused("the real number of rows", changed(all, (input) => (input.numberOfRows = "8")), "numberOfRows in input is the number of rows");
  alsoRefused("the real number of no rows", changed(noRows, (input) => (input.numberOfRows = "0")), "numberOfRows in input is the number of rows");
  alsoRefused("empty extraBytes", changed(all, (input) => (input.extraBytes = "0x")), "extraBytes in input is empty");
  alsoRefused("both", changed(all, (input) => Object.assign(input, { numberOfRows: "9", extraBytes: "0xff" })), "both numberOfRows and extraBytes in input");
});

test("posted data stops on a value that is not of its form", () => {
  const top = (name: string, value: unknown): Fields => changed(all, (input) => (input[name] = value));
  for (const number of [2n ** 64n, 2n ** 64n + 8n]) alsoRefused(`${number} rows`, top("numberOfRows", String(number)), "numberOfRows in input does not fit 8 bytes");
  alsoRefused("numberOfRows in hex", top("numberOfRows", "0x09"), "numberOfRows in input is not a whole number in decimal text");
  alsoRefused("numberOfRows as a number", top("numberOfRows", 9), "numberOfRows in input is not a whole number in decimal text");
  alsoRefused("extraBytes in upper case", top("extraBytes", "0xFF"), "extraBytes in input is not lower-case hex");
  alsoRefused("extraBytes of half a byte", top("extraBytes", "0x0"), "extraBytes in input is not lower-case hex");
  alsoRefused("rows that are no list", top("rows", { 0: inputOf(all).rows[0] }), "rows is not a list");
  alsoRefused("a row that is no object", top("rows", ["0x0001"]), "rows is not an object");
  alsoRefused("a generation of 3 bytes", top("generation", "65536"), "generation in input does not fit 2 bytes");
  alsoRefused("a row type as a number", withValue("0x0008", "rowType", "8"), "rowType in rows is not lower-case hex");
  alsoRefused("a row type in upper case", withValue("0x0008", "rowType", "0x000A"), "rowType in rows is not lower-case hex");
  alsoRefused("a row type that is no text", withValue("0x0008", "rowType", ["0x0008"]), "rowType in rows is not lower-case hex");
  alsoRefused("a part in decimal", withValue("0x0004", "linePart", "257"), "linePart in rows is not lower-case hex");
  alsoRefused("a deposit number in hex", withValue("0x0006", "depositNumber", "0x01"), "depositNumber in rows is not a whole number in decimal text");
  alsoRefused("a queue of 3 bytes", withValue("0x0007", "queue", "65536"), "queue in rows does not fit 2 bytes");
  alsoRefused("a line index of 3 bytes", withValue("0x0008", "lineIndex", "65536"), "lineIndex in rows does not fit 2 bytes");
});

// ---- The order hash.

const transactions = [1, 2, 3];
const ofParent = (parent: number): Fields[] => transactions.map((i) => inputOf(`order-hash-parent-${parent}-transaction-${i}`));

test("sorted by result, the three transactions stand in another order under each parent, and neither is the order of their hashes, forwards or backwards", () => {
  const places = (values: string[]): number[] => values.map((value, i) => ({ value, i })).sort((a, b) => (BigInt(a.value) < BigInt(b.value) ? -1 : 1)).map(({ i }) => i);
  const [one, other] = [1, 2].map(ofParent);
  const hashes = one.map((input) => input.transactionHash);
  assert.deepEqual(other.map((input) => input.transactionHash), hashes, "the same three transactions");
  assert.equal(new Set([...one, ...other].map((input) => input.parentBlockHash)).size, 2, "two parents");
  const byHash = places(hashes).join();
  const byResult = [one, other].map((inputs) => places(inputs.map((input) => isGood("order hash", "0x0803", input).result)).join());
  assert.ok(byResult[0] !== byResult[1], "another order under each parent");
  for (const order of byResult) assert.ok(order !== byHash && order !== byHash.split(",").reverse().join(), "not the order of the transaction hashes");
});

test("an order hash has 66 bytes, and one changed byte in each of its two hashes changes the bytes at the expected place", () => {
  const base = isGood(orderHash, "0x0803", inputOf(orderHash));
  assert.equal(bytesIn(base.bytes), 66);
  for (const [name, offset] of [["parentBlockHash", 2], ["transactionHash", 34]] as [string, number][]) {
    const value = otherLastDigit(inputOf(orderHash)[name]);
    const worked = isGood(`another ${name}`, "0x0803", changed(orderHash, (input) => (input[name] = value)));
    const expected = fromHex(base.bytes);
    expected.set(fromHex(value), offset);
    assert.ok(worked.bytes === hex(expected), `${name}: the bytes at ${offset}`);
    assert.ok(worked.result !== base.result, `${name}: another result`);
  }
});

test("an order hash with a hash that is one byte short or long is refused as length, and it stops without a field and with an unknown one", () => {
  for (const name of ["parentBlockHash", "transactionHash"]) {
    const value = inputOf(orderHash)[name];
    for (const other of [value.slice(0, -2), value + "00"]) isRefused(`${name} of ${bytesIn(other)} bytes`, "0x0803", changed(orderHash, (input) => (input[name] = other)), "length");
    stopsWith(`without ${name}`, "0x0803", changed(orderHash, (input) => delete input[name]), `field ${name} is missing in input`);
  }
  stopsWith("a colour", "0x0803", changed(orderHash, (input) => (input.colour = "1")), "unknown field colour in input");
});

// ---- The node name.

test("a node name has 2,594 bytes, and one changed byte of the link key changes the bytes at the expected place", () => {
  const base = isGood(nodeName, "0x0806", inputOf(nodeName));
  assert.equal(bytesIn(base.bytes), 2594);
  const key = fromHex(inputOf(nodeName).linkKey);
  for (const at of [0, 1295, 2591]) {
    const other = key.slice();
    other[at] ^= 1;
    const worked = isGood(`another byte ${at}`, "0x0806", { linkKey: hex(other) });
    const expected = fromHex(base.bytes);
    expected[2 + at] ^= 1;
    assert.ok(worked.bytes === hex(expected), `byte ${at} of the link key at ${2 + at}`);
    assert.ok(worked.result !== base.result, `byte ${at}: another result`);
  }
});

test("the node name of a link key is the one at offset 92 of the key record 0x050b with that link key", () => {
  const record = ofInputs.find((c) => c.label === "0x050b" && c.refused === undefined)!;
  const name = isGood("the link key of a key record", "0x0806", { linkKey: record.input.linkKey }).result;
  assert.ok(work("0x050b", record.input).bytes.slice(2 + 2 * 92, 2 + 2 * 124) === name.slice(2), `${record.id}: the node name`);
});

test("a link key that is one byte short or long is refused as length, and a node name stops without it and with an unknown field", () => {
  const key = inputOf(nodeName).linkKey;
  for (const other of [key.slice(0, -2), key + "00", "0x"]) isRefused(`${bytesIn(other)} bytes`, "0x0806", { linkKey: other }, "length");
  stopsWith("without linkKey", "0x0806", {}, "field linkKey is missing in input");
  stopsWith("a colour", "0x0806", changed(nodeName, (input) => (input.colour = "1")), "unknown field colour in input");
});
