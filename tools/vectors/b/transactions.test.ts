import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { workOut } from "./cases.ts";
import { keccak256 } from "./hashes.ts";
import { Stop } from "./layouts.ts";

// Round 3: the transaction hash 0x0801 with its statement, the proof hash 0x0802 and the numbers
// of 0x0108. What the test expects is typed from sections 5 and 11 of the interface ADR, from
// points 1 and 6 of ADR-113, from the README and from the comment "Checked before the hand-out"
// on SIE-702, apart from the program's tables.
//
// No assertion here may print bytes, a result or a statement that the program worked out: the
// log of a run is public. Such values are compared with assert.ok and a message that names the case.

type Fields = Record<string, any>;
type Case = { id: string; label: string; input: Fields; refused?: string; madeFrom?: string };

const here = import.meta.dirname;
const vectors = join(here, "../../../vectors");
const casesOf = (name: string): Case[] => JSON.parse(readFileSync(join(vectors, name), "utf8")).cases;
const ofInputs = casesOf("inputs.json");
const publishedBefore = ["number-deposit-0001", "number-deposit-last"];
const ofFile = ofInputs.filter((c) => ["0x0801", "0x0802"].includes(c.label) || (c.label === "0x0108" && !publishedBefore.includes(c.id)));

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

// A field by its path: a name at the top of the input, or lines.<index>.<name> inside a line.
function holderOf(input: Fields, path: string): [Fields, string] {
  const names = path.split(".");
  const name = names.pop()!;
  return [names.reduce((at, step) => at[step], input), name];
}
const valueAt = (input: Fields, path: string): string => {
  const [holder, name] = holderOf(input, path);
  return holder[name];
};

// Field, offset in the body, bytes, and the ADR's column "Public value?".
type Row = [path: string, offset: number, bytes: number, publicValue: "yes" | "no"];
// Section 11: every body starts with these 38 bytes.
const everyBody: Row[] = [
  ["interfaceVersion", 0, 2, "no"],
  ["typeCode", 2, 2, "no"],
  ["generation", 4, 2, "yes"],
  ["noteTreeRoot", 6, 32, "yes"],
];
// Section 5: field, offset in a line with its label, bytes.
const lineFields: [name: string, offset: number, bytes: number][] = [
  ["withdrawalTag", 2, 32],
  ["marker", 34, 32],
  ["share", 66, 12],
  ["asset", 78, 8],
  ["receiver", 86, 20],
  ["quickFee", 106, 12],
  ["payoutTip", 118, 12],
  ["changeNoteHash", 130, 32],
];
// Section 11: "Line without its label: bytes 2 to 161 of section 5", all 8 fields public.
const lineAt = (index: number, at: number): Row[] => lineFields.map(([name, offset, bytes]) => [`lines.${index}.${name}`, at + offset - 2, bytes, "yes"]);

// Section 11: the bytes of the body, of what is hashed with the label, and the fields of each type
// behind the first 38 bytes. Point 1 of ADR-113: the statement of a transfer and of a merge has
// 178 bytes, that of a withdrawal 230 or 390, and the fee is the rate times 8 for a transfer and
// times 1 for a merge.
type Type = { body: number; hashed: number; statement: number; rates?: bigint; own: Row[] };
const typeOf: Record<string, Type> = {
  "0x0001": {
    body: 390,
    hashed: 392,
    statement: 178,
    rates: 8n,
    own: [["marker", 38, 32, "yes"], ["noteHash0", 70, 32, "yes"], ["noteHash1", 102, 32, "yes"], ["message0", 134, 128, "no"], ["message1", 262, 128, "no"]],
  },
  "0x0002": {
    body: 262,
    hashed: 264,
    statement: 178,
    rates: 1n,
    own: [["lowerMarker", 38, 32, "yes"], ["higherMarker", 70, 32, "yes"], ["noteHash", 102, 32, "yes"], ["message", 134, 128, "no"]],
  },
  "0x0003": { body: 326, hashed: 328, statement: 230, own: [...lineAt(0, 38), ["message", 198, 128, "no"]] },
  "0x0004": { body: 486, hashed: 488, statement: 390, own: [...lineAt(0, 38), ...lineAt(1, 198), ["message", 358, 128, "no"]] },
};
const typeCodes = Object.keys(typeOf);
const rowsOf = (input: Fields): Row[] => [...everyBody, ...typeOf[input.typeCode].own];

// ADR-113 point 1: the rate is at most 10^22 units.
const highestRate = 10n ** 22n;

type Expected = { bytes: Uint8Array; result: Uint8Array; statement?: Uint8Array };

// Section 11: the body field by field, the transaction hash over the label and the body, and the
// statement: the first 38 bytes of the body at the same offsets, the transaction hash at 38, the
// type's own public values in body order at 70 and, by point 1 of ADR-113, the SIETCH fee at 166.
function expectedTransaction(input: Fields): Expected {
  const type = typeOf[input.typeCode];
  const body = new Uint8Array(type.body);
  const shown: Uint8Array[] = [];
  let end = 0;
  for (const [path, offset, bytes, publicValue] of rowsOf(input)) {
    const part = valueBytes(valueAt(input, path), bytes);
    assert.equal(part.length, bytes, `${path} has the bytes of its field`);
    assert.equal(offset, end, `${path} follows the field before it`);
    body.set(part, offset);
    end += bytes;
    if (offset >= 38 && publicValue === "yes") shown.push(part);
  }
  assert.equal(end, type.body, "the fields fill the body");
  const bytes = joined(fromHex("0x0801"), body);
  assert.equal(bytes.length, type.hashed);
  const result = keccak256(bytes);

  const own = joined(...shown);
  const statement = new Uint8Array(type.statement);
  statement.set(body.subarray(0, 38), 0);
  statement.set(result, 38);
  statement.set(own, 70);
  if (type.rates === undefined) assert.equal(70 + own.length, type.statement, "the public values end the statement");
  else {
    assert.equal(70 + own.length, 166, "the fee follows the public values");
    statement.set(packed(BigInt(input.unitsPerCredit) * type.rates, 12), 166);
    assert.equal(166 + 12, type.statement, "the fee ends the statement");
  }
  return { bytes, result, statement };
}

// Section 11: the length of the Plonky3 proof (4), the proof, the length of the Longfellow proof
// (4), the proof. The proof hash covers all of them behind the label.
function expectedProof(input: Fields): Expected {
  const [plonky3, longfellow] = [fromHex(input.plonky3Proof), fromHex(input.longfellowProof)];
  const bytes = joined(fromHex("0x0802"), packed(BigInt(plonky3.length), 4), plonky3, packed(BigInt(longfellow.length), 4), longfellow);
  return { bytes, result: keccak256(bytes) };
}

// ADR-113 point 6: label (2), generation (2), asset (8), number (8), 20 bytes.
function expectedNumber(input: Fields): Expected {
  const bytes = joined(fromHex("0x0108"), packed(BigInt(input.generation), 2), packed(BigInt(input.asset), 8), packed(BigInt(input.depositNumber), 8));
  assert.equal(bytes.length, 20);
  return { bytes, result: keccak256(bytes) };
}

const expectedOf: Record<string, (input: Fields) => Expected> = { "0x0801": expectedTransaction, "0x0802": expectedProof, "0x0108": expectedNumber };

// ---- What the program gives for one case, from its label and input alone.

const work = (label: string, input: Fields): Fields => workOut(label, structuredClone(input));

function isGood(what: string, label: string, input: Fields): Fields {
  const worked = work(label, input);
  assert.equal(worked.refused, undefined, what);
  const expected = expectedOf[label](input);
  assert.deepEqual(Object.keys(worked), ["bytes", "result", ...(expected.statement ? ["statement"] : [])], what);
  assert.ok(worked.bytes === hex(expected.bytes), `${what}: bytes`);
  assert.ok(worked.result === hex(expected.result), `${what}: result`);
  if (expected.statement) assert.ok(worked.statement === hex(expected.statement), `${what}: statement`);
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
  const found = ofFile.find((c) => c.id === id) ?? ofInputs.find((c) => c.id === id);
  assert.ok(found, `${id} is in the files`);
  return structuredClone(found.input);
}
function changed(id: string, change: (input: Fields) => void): Fields {
  const input = inputOf(id);
  change(input);
  return input;
}

// One good case of each type with a change note, and the two withdrawals without one.
const baseOf: Record<string, string> = {
  "0x0001": "transaction-transfer",
  "0x0002": "transaction-merge",
  "0x0003": "transaction-withdrawal-1-note",
  "0x0004": "transaction-withdrawal-2-notes",
};
const bases = Object.values(baseOf);
const withdrawals = ["transaction-withdrawal-1-note", "transaction-withdrawal-2-notes"];
const noChange = ["transaction-withdrawal-1-note-no-change", "transaction-withdrawal-2-notes-no-change"];

// ---- Running the program on cases, in a folder of its own.

type Ran = { status: number | null; stdout: string; stderr: string; text: string };

function run(cases: unknown[] | undefined): Ran {
  const folder = mkdtempSync(join(tmpdir(), "vectors-b-transactions-"));
  try {
    const output = join(folder, "output.json");
    const args = [join(here, "main.ts"), output];
    // Without cases the program reads the inputs.json of the repository.
    if (cases !== undefined) {
      writeFileSync(join(folder, "labels.json"), readFileSync(join(vectors, "labels.json")));
      writeFileSync(join(folder, "inputs.json"), JSON.stringify({ interfaceVersion: "0x0100", cases }));
      args.push(folder);
    }
    const ran = spawnSync(process.execPath, args, { encoding: "utf8" });
    return { status: ran.status, stdout: ran.stdout, stderr: ran.stderr, text: existsSync(output) ? readFileSync(output, "utf8") : "" };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

const outputOf = (cases: unknown[]): string => JSON.stringify({ interfaceVersion: "0x0100", cases }, null, 2) + "\n";

// ---- The tables and the cases of the file.

test("the test's own tables fill the body of each of the four types, and give the sizes of section 11 and of point 1 of ADR-113", () => {
  assert.deepEqual(typeCodes, ["0x0001", "0x0002", "0x0003", "0x0004"]);
  assert.deepEqual(typeCodes.map((code) => [typeOf[code].body, typeOf[code].hashed, typeOf[code].statement]), [[390, 392, 178], [262, 264, 178], [326, 328, 230], [486, 488, 390]]);
  for (const [code, type] of Object.entries(typeOf)) {
    let offset = 0;
    for (const [path, at, bytes] of [...everyBody, ...type.own]) {
      assert.equal(at, offset, `${code}: ${path}`);
      offset += bytes;
    }
    assert.equal(offset, type.body, code);
    assert.equal(type.hashed, type.body + 2, code);
    const shown = type.own.filter(([, , , publicValue]) => publicValue === "yes").reduce((sum, [, , bytes]) => sum + bytes, 0);
    // Section 11: 96 for a transfer, 96 for a merge, 160 or 320 for a withdrawal.
    assert.equal(shown, { "0x0001": 96, "0x0002": 96, "0x0003": 160, "0x0004": 320 }[code], code);
    assert.equal(type.statement, 70 + shown + (type.rates === undefined ? 0 : 12), code);
  }
});

test("the file has 46 cases of the three labels, 15 of them good, and a good case of each type with and without what the type may leave out", () => {
  const count = (label: string, good: boolean): number => ofFile.filter((c) => c.label === label && (c.refused === undefined) === good).length;
  assert.equal(ofFile.length, 46);
  assert.deepEqual([count("0x0801", true), count("0x0802", true), count("0x0108", true)], [7, 2, 6]);
  assert.deepEqual([count("0x0801", false), count("0x0802", false), count("0x0108", false)], [24, 3, 4]);
  for (const id of [...bases, ...noChange, "transaction-transfer-highest-rate"]) {
    assert.ok(ofFile.some((c) => c.id === id && c.refused === undefined), id);
  }
  for (const [code, id] of Object.entries(baseOf)) assert.equal(inputOf(id).typeCode, code, id);
});

test("each of the 15 good cases of the file has the bytes, the result and, for a transaction, the statement that the test puts together field by field", () => {
  const good = ofFile.filter((c) => c.refused === undefined);
  assert.equal(good.length, 15);
  for (const c of good) isGood(c.id, c.label, c.input);
});

test("each of the 31 refused cases of the file is refused with the reason that the file names", () => {
  const refused = ofFile.filter((c) => c.refused !== undefined);
  assert.equal(refused.length, 31);
  for (const c of refused) isRefused(c.id, c.label, c.input, c.refused!);
});

test("a good case of each type has the body, the hashed bytes and the statement of the sizes that the ADR gives", () => {
  const sizes: [id: string, hashed: number, statement: number][] = [
    ["transaction-transfer", 392, 178],
    ["transaction-transfer-highest-rate", 392, 178],
    ["transaction-merge", 264, 178],
    ["transaction-withdrawal-1-note", 328, 230],
    ["transaction-withdrawal-1-note-no-change", 328, 230],
    ["transaction-withdrawal-2-notes", 488, 390],
    ["transaction-withdrawal-2-notes-no-change", 488, 390],
  ];
  assert.deepEqual(sizes.map(([id]) => id), ofFile.filter((c) => c.label === "0x0801" && c.refused === undefined).map((c) => c.id));
  for (const [id, hashed, statement] of sizes) {
    const worked = work("0x0801", inputOf(id));
    assert.equal(bytesIn(worked.bytes), hashed, `${id}: hashed bytes`);
    // The body is what is hashed behind the 2 bytes of the label.
    assert.ok(worked.bytes.startsWith("0x0801"), `${id}: the label`);
    assert.equal(bytesIn(worked.result), 32, `${id}: transaction hash`);
    assert.equal(bytesIn(worked.statement), statement, `${id}: statement`);
  }
});

test("the program writes the 46 cases with what each gives by its label and input, statement directly after result in a good transaction and nowhere else, and counts them", () => {
  const ran = run(ofFile);
  assert.deepEqual([ran.status, ran.stderr, ran.stdout], [0, "", "46 cases: 15 good, 31 refused\n"]);
  const expected = ofFile.map(({ id, label, input }) => ({ id, label, input, ...work(label, input) }));
  assert.ok(ran.text === outputOf(expected), "the output is that of each case alone");
  for (const [i, c] of (JSON.parse(ran.text).cases as Fields[]).entries()) {
    const given = ofFile[i];
    const after = given.refused !== undefined ? ["refused"] : ["bytes", "result", ...(given.label === "0x0801" ? ["statement"] : [])];
    assert.deepEqual(Object.keys(c), ["id", "label", "input", ...after], given.id);
    assert.equal(c.refused, given.refused, given.id);
  }
});

test("without refused and madeFrom and with other ids the output is the same apart from the ids, and a refused and a madeFrom that are wrong change nothing", () => {
  const own = run(ofFile);
  assert.deepEqual([own.status, own.stderr], [0, ""]);

  const neutral = run(ofFile.map(({ label, input }, i) => ({ id: `case-${i}`, label, input })));
  assert.deepEqual([neutral.status, neutral.stderr], [0, ""]);
  const renamed = JSON.parse(own.text);
  for (const [i, c] of renamed.cases.entries()) c.id = `case-${i}`;
  assert.ok(neutral.text === outputOf(renamed.cases), "the output differs only in the ids");

  // A good case is called refused, and a refused case gets another reason and another case to be made of.
  const misleading = run(ofFile.map(({ id, label, input, refused }) => ({ id, label, input, refused: refused === "length" ? "leftover" : "length", madeFrom: "number-deposit-0001" })));
  assert.deepEqual([misleading.status, misleading.stderr], [0, ""]);
  assert.ok(misleading.text === own.text, "the output is the same");
});

test("the published cases come out byte for byte as before", () => {
  const ran = run(undefined);
  assert.deepEqual([ran.status, ran.stderr], [0, ""]);
  const file = JSON.parse(readFileSync(join(vectors, "sietch-vectors.json"), "utf8"));
  assert.equal(file.cases.length, ofInputs.length);
  assert.ok(ran.text === outputOf(file.cases), "the output is the cases of sietch-vectors.json");
});

// ---- The SIETCH fee of point 1 of ADR-113.

const feeOf = (worked: Fields): string => "0x" + worked.statement.slice(2 + 2 * 166);
const withRate = (id: string, rate: bigint): Fields => changed(id, (input) => (input.unitsPerCredit = String(rate)));

test("two transfers that differ in unitsPerCredit alone have the same bytes and the same result, and statements that differ in the fee alone", () => {
  const [one, other] = [inputOf("transaction-transfer"), inputOf("transaction-transfer-highest-rate")];
  assert.notEqual(one.unitsPerCredit, other.unitsPerCredit);
  assert.deepEqual({ ...one, unitsPerCredit: other.unitsPerCredit }, other);
  const [first, second] = [isGood("transaction-transfer", "0x0801", one), isGood("transaction-transfer-highest-rate", "0x0801", other)];
  assert.ok(first.bytes === second.bytes, "the same bytes");
  assert.ok(first.result === second.result, "the same result");
  assert.ok(first.statement.slice(0, 2 + 2 * 166) === second.statement.slice(0, 2 + 2 * 166), "the same statement up to the fee");
  assert.ok(feeOf(first) !== feeOf(second), "another fee");
});

test("the fee is the rate eight times for a transfer and once for a merge, in 12 bytes, also at the highest rate, where it needs more than 8 bytes", () => {
  assert.equal(inputOf("transaction-transfer-highest-rate").unitsPerCredit, String(highestRate));
  // 8 x 10^22 is above 2^64 and below 2^96.
  assert.ok(8n * highestRate >= 2n ** 64n && 8n * highestRate < 2n ** 96n);
  for (const rate of [0n, 1n, 2n ** 61n, 2n ** 64n - 1n, 2n ** 64n, highestRate - 1n, highestRate]) {
    const transfer = isGood(`a transfer at the rate ${rate}`, "0x0801", withRate("transaction-transfer", rate));
    const merge = isGood(`a merge at the rate ${rate}`, "0x0801", withRate("transaction-merge", rate));
    assert.ok(feeOf(transfer) === hex(packed(8n * rate, 12)), `a transfer at the rate ${rate}: eight times`);
    assert.ok(feeOf(merge) === hex(packed(rate, 12)), `a merge at the rate ${rate}: once`);
  }
});

test("a withdrawal has no fee in its statement and no unitsPerCredit, and a transfer and a merge stop without one", () => {
  for (const id of [...withdrawals, ...noChange]) {
    stopsWith(id, "0x0801", changed(id, (input) => (input.unitsPerCredit = "1")), "unknown field unitsPerCredit in input");
  }
  for (const id of ["transaction-transfer", "transaction-merge"]) {
    stopsWith(id, "0x0801", changed(id, (input) => delete input.unitsPerCredit), "field unitsPerCredit is missing in input");
  }
});

test("a rate above 10^22 stops the program, and so does one that is no decimal number", () => {
  for (const id of ["transaction-transfer", "transaction-merge"]) {
    for (const rate of [highestRate + 1n, 8n * highestRate, 2n ** 96n - 1n]) {
      stopsWith(`${id} at the rate ${rate}`, "0x0801", withRate(id, rate), `unitsPerCredit in input is above ${highestRate}`);
    }
    stopsWith(`${id} at the rate 2^96`, "0x0801", withRate(id, 2n ** 96n), "unitsPerCredit in input does not fit 12 bytes");
    for (const rate of ["", "01", "0x01", "-1", "1.0"]) {
      stopsWith(`${id} at the rate ${rate}`, "0x0801", changed(id, (input) => (input.unitsPerCredit = rate)), "unitsPerCredit in input is not a whole number in decimal text");
    }
  }
});

// ---- Every field of every type.

// Another value that stays good. One more leaves a fee or a tip with three significant digits,
// so each gets ten times as much, which is still below the share in every good case of the file.
const otherValue = (path: string, value: string): string => {
  if (value.startsWith("0x")) return otherLastDigit(value);
  return /\.(quickFee|payoutTip)$/.test(path) ? value + "0" : String(BigInt(value) + 1n);
};
// The statement without the transaction hash at 38 to 69.
const besideTheHash = (statement: string): string => statement.slice(0, 2 + 2 * 38) + statement.slice(2 + 2 * 70);

test("every field of every type changed by itself gives other bytes and another result, and changes the statement beside the transaction hash only if the ADR calls it a public value", () => {
  const counts: number[] = [];
  for (const id of bases) {
    const base = isGood(id, "0x0801", inputOf(id));
    let count = 0;
    for (const [path, , , publicValue] of rowsOf(inputOf(id))) {
      // Another version is refused and another code is another type. Both have their tests below.
      if (path === "interfaceVersion" || path === "typeCode") continue;
      const input = inputOf(id);
      // Section 11: asset and change note hash are the same in both lines, so they change in both.
      const together = /\.(asset|changeNoteHash)$/.test(path) ? input.lines.map((_: Fields, i: number) => path.replace(/\d+/, String(i))) : [path];
      for (const one of together) {
        const [holder, name] = holderOf(input, one);
        holder[name] = otherValue(one, holder[name]);
      }
      const what = `${id}, another ${path}`;
      const worked = isGood(what, "0x0801", input);
      assert.ok(worked.bytes !== base.bytes, `${what}: other bytes`);
      assert.ok(worked.result !== base.result, `${what}: another result`);
      assert.equal(besideTheHash(worked.statement) !== besideTheHash(base.statement), publicValue === "yes", `${what}: the statement beside the transaction hash`);
      assert.ok(worked.statement !== base.statement, `${what}: the transaction hash in the statement`);
      count++;
    }
    counts.push(count);
  }
  // By hand: generation and note tree root in each type, then 5 fields of a transfer, 4 of a
  // merge, 8 of a line and 1 message, and 8 of each of two lines and 1 message.
  assert.deepEqual(counts, [2 + 5, 2 + 4, 2 + 8 + 1, 2 + 16 + 1]);
});

test("the messages are the only fields that the ADR does not call public behind the first 38 bytes", () => {
  const hashedOnly = (code: string): string[] => typeOf[code].own.filter(([, , , publicValue]) => publicValue === "no").map(([path]) => path);
  assert.deepEqual(typeCodes.map(hashedOnly), [["message0", "message1"], ["message"], ["message"], ["message"]]);
});

test("each proof changed by itself gives other bytes and another result, and so does a byte moved between the two proofs, which only the lengths tell apart", () => {
  const id = "proof-two-short-proofs";
  const base = isGood(id, "0x0802", inputOf(id));
  const others: [string, Fields][] = [
    ["another byte in the Plonky3 proof", changed(id, (input) => (input.plonky3Proof = otherLastDigit(input.plonky3Proof)))],
    ["another byte in the Longfellow proof", changed(id, (input) => (input.longfellowProof = otherLastDigit(input.longfellowProof)))],
    ["the two proofs in the other order", changed(id, (input) => ([input.plonky3Proof, input.longfellowProof] = [input.longfellowProof, input.plonky3Proof]))],
    [
      "the last byte of the Plonky3 proof as the first of the Longfellow proof",
      changed(id, (input) => {
        input.longfellowProof = "0x" + input.plonky3Proof.slice(-2) + input.longfellowProof.slice(2);
        input.plonky3Proof = input.plonky3Proof.slice(0, -2);
      }),
    ],
    ["no Plonky3 proof", changed(id, (input) => (input.plonky3Proof = "0x"))],
    ["no Longfellow proof", changed(id, (input) => (input.longfellowProof = "0x"))],
    ["no proof at all", changed(id, (input) => Object.assign(input, { plonky3Proof: "0x", longfellowProof: "0x" }))],
  ];
  const seen = new Set<string>([base.result]);
  for (const [what, input] of others) {
    const worked = isGood(what, "0x0802", input);
    assert.ok(worked.bytes !== base.bytes, `${what}: other bytes`);
    assert.ok(!seen.has(worked.result), `${what}: a result of its own`);
    seen.add(worked.result);
  }
  // Two lengths of 4 bytes behind the label, and nothing else.
  assert.equal(bytesIn(work("0x0802", others.at(-1)![1]).bytes), 10);
});

// ---- Refusals of a transaction, one changed field each.

// The lines of the good cases: the first has a quick fee of 12,000 and a tip of 3,400.
const inLine = (id: string, index: number, change: (line: Fields) => void): Fields => changed(id, (input) => change(input.lines[index]));
const two96 = 2n ** 96n;

const refusing: [reason: string, what: string, input: Fields][] = [];
const refuse = (reason: string, what: string, input: Fields): void => void refusing.push([reason, what, input]);

// A type code that is none of the four, around the fields of each type: the program comes to the
// reason and does not stop at the names of the fields. 0x0100 has the bytes of 0x0001 in the other order.
for (const id of [...bases, ...noChange]) {
  for (const code of ["0x0000", "0x0005", "0x0100", "0x0400", "0x8001", "0xffff"]) {
    refuse("unknown-code", `${id}, type code ${code}`, changed(id, (input) => (input.typeCode = code)));
  }
  // The comment on SIE-702: a type code that is not 2 bytes long has a wrong length.
  for (const code of ["0x", "0x01", "0x000001", "0x000100"]) {
    refuse("length", `${id}, type code ${code}`, changed(id, (input) => (input.typeCode = code)));
  }
  // Section 0 point 7: 0x000a is the version of a draft. 0x0001 has the bytes of 0x0100 in the other order.
  for (const version of ["0x000a", "0x0101", "0x0001", "0x0000", "0xffff"]) {
    refuse("version", `${id}, interface version ${version}`, changed(id, (input) => (input.interfaceVersion = version)));
  }
}
// Every hex field of every type, at the top of the input and in each line, one byte shorter and
// one byte longer: the body has not the length of its type.
let hexFields = 0;
for (const id of [...bases, ...noChange]) {
  for (const [path] of rowsOf(inputOf(id))) {
    const value = valueAt(inputOf(id), path);
    if (!value.startsWith("0x")) continue;
    hexFields++;
    const to = (other: string): Fields =>
      changed(id, (input) => {
        const [holder, name] = holderOf(input, path);
        holder[name] = other;
      });
    refuse("length", `${id}, short ${path}`, to(value.slice(0, -2)));
    refuse("length", `${id}, long ${path}`, to(value + "00"));
  }
}

// Section 11: the first marker of a merge is lower than the second, and the first line of a
// two-note withdrawal has the lower marker. The markers are compared as whole 32-byte values.
const ordered: [what: string, lower: string, higher: string][] = [
  ["markers that differ in the last byte alone", "0x" + "ab".repeat(31) + "00", "0x" + "ab".repeat(31) + "01"],
  ["markers that differ in the first byte alone", "0x00" + "ab".repeat(31), "0x01" + "ab".repeat(31)],
  ["a lower marker with the higher last byte", "0x00" + "ff".repeat(31), "0x01" + "00".repeat(31)],
  ["a lower marker with the higher last byte behind an equal first byte", "0x77" + "00".repeat(30) + "ff", "0x77" + "00".repeat(29) + "0100"],
  ["markers on both sides of the highest bit", "0x7f" + "ff".repeat(31), "0x80" + "00".repeat(31)],
  ["the lowest and the highest marker", bytes32("00"), bytes32("ff")],
];
type Markers = [id: string, set: (input: Fields, first: string, second: string) => void];
const markersOf: Markers[] = [
  ["transaction-merge", (input, first, second) => Object.assign(input, { lowerMarker: first, higherMarker: second })],
  ...["transaction-withdrawal-2-notes", "transaction-withdrawal-2-notes-no-change"].map((id): Markers => [
    id,
    (input, first, second) => {
      input.lines[0].marker = first;
      input.lines[1].marker = second;
    },
  ]),
];
for (const [id, set] of markersOf) {
  for (const [what, lower, higher] of ordered) {
    refuse("order", `${id}, ${what}, the higher one first`, changed(id, (input) => set(input, higher, lower)));
    refuse("order", `${id}, ${what}, the lower one twice`, changed(id, (input) => set(input, lower, lower)));
    refuse("order", `${id}, ${what}, the higher one twice`, changed(id, (input) => set(input, higher, higher)));
  }
}

// Section 11: asset and change note hash are the same in both lines.
for (const index of [0, 1]) {
  for (const id of ["transaction-withdrawal-2-notes", "transaction-withdrawal-2-notes-no-change"]) {
    refuse("lines-differ", `${id}, another asset in line ${index}`, inLine(id, index, (line) => (line.asset = "2")));
    refuse("lines-differ", `${id}, asset 0 in line ${index}`, inLine(id, index, (line) => (line.asset = "0")));
    refuse("lines-differ", `${id}, the highest asset in line ${index}`, inLine(id, index, (line) => (line.asset = String(2n ** 64n - 1n))));
    refuse("lines-differ", `${id}, another change note hash in line ${index}`, inLine(id, index, (line) => (line.changeNoteHash = otherLastDigit(line.changeNoteHash))));
    refuse("lines-differ", `${id}, another first byte of the change note hash in line ${index}`, inLine(id, index, (line) => (line.changeNoteHash = "0xff" + line.changeNoteHash.slice(4))));
  }
  refuse("lines-differ", `a change note in line ${index} alone`, inLine("transaction-withdrawal-2-notes", 1 - index, (line) => (line.changeNoteHash = bytes32("00"))));
}

// Section 11: without a change note the message is 128 zero bytes. Every byte of it counts.
for (const id of noChange) {
  for (let at = 0; at < 128; at++) {
    for (const byte of at === 0 || at === 127 ? ["01", "80", "ff"] : ["01"]) {
      refuse("message-not-zero", `${id}, byte ${at} of the message is 0x${byte}`, changed(id, (input) => (input.message = "0x" + "00".repeat(at) + byte + "00".repeat(127 - at))));
    }
  }
  refuse("message-not-zero", `${id}, the message of a case with a change note`, changed(id, (input) => (input.message = inputOf("transaction-withdrawal-1-note").message)));
}

// Section 5, in the one line of a withdrawal of 1 note and in each line of a withdrawal of 2.
const linesOf: [id: string, index: number][] = [
  ["transaction-withdrawal-1-note", 0],
  ["transaction-withdrawal-1-note-no-change", 0],
  ["transaction-withdrawal-2-notes", 0],
  ["transaction-withdrawal-2-notes", 1],
  ["transaction-withdrawal-2-notes-no-change", 0],
  ["transaction-withdrawal-2-notes-no-change", 1],
];
for (const [id, index] of linesOf) {
  const line = inputOf(id).lines[index];
  const inThis = (reason: string, what: string, change: (line: Fields) => void): void => refuse(reason, `${id}, ${what} in line ${index}`, inLine(id, index, change));
  inThis("share-zero", "share 0 without fee and tip", (line) => Object.assign(line, { share: "0", quickFee: "0", payoutTip: "0" }));
  inThis("fee-above-share", "fee and tip one above the share", (line) => Object.assign(line, { share: "15399", quickFee: "12000", payoutTip: "3400" }));
  inThis("fee-above-share", "a fee one above the share, without a tip", (line) => Object.assign(line, { share: "11999", quickFee: "12000", payoutTip: "0" }));
  inThis("fee-above-share", "a tip one above the share, without a fee", (line) => Object.assign(line, { share: "3399", quickFee: "0", payoutTip: "3400" }));
  for (const name of ["quickFee", "payoutTip"]) {
    for (const digits of ["101", "123", "12300"]) inThis("digits", `${name} ${digits}`, (line) => (line[name] = digits));
    inThis("amount", `${name} 2^96`, (line) => (line[name] = String(two96)));
  }
  inThis("amount", "share 2^96", (line) => (line.share = String(two96)));
  // The digits tried stay below the share beside the fee or the tip that the line has.
  assert.ok(BigInt(line.share) >= 12300n + BigInt(line.quickFee) + BigInt(line.payoutTip), `${id}: the share of line ${index}`);
}

test("a transaction with one fault is refused with the reason of that fault, in the first line as in the second", () => {
  // By hand, the hex fields: 3 at the start of every body, then 5 of a transfer, 4 of a merge,
  // and 4 in each line and 1 message in the two withdrawals of 1 note and in the two of 2 notes.
  assert.equal(hexFields, 3 + 5 + (3 + 4) + 2 * (3 + 4 + 1) + 2 * (3 + 8 + 1));
  // By hand: 6 + 4 + 5 codes and versions in each of 6 cases; each hex field short and long; 3
  // for each of 6 pairs of markers in 3 cases; 5 in each of 2 lines of 2 cases and 1 more for
  // each line; 126 + 3 + 3 + 1 messages in each of 2 cases; 1 + 3 + 2 x 4 + 1 in each of 6 lines.
  assert.equal(refusing.length, 6 * 15 + 2 * hexFields + 3 * 6 * 3 + (2 * 2 * 5 + 2) + 2 * 133 + 6 * 13);
  for (const id of [...bases, ...noChange]) isGood(id, "0x0801", inputOf(id));
  for (const [reason, what, input] of refusing) isRefused(what, "0x0801", input, reason);
  for (const reason of ["length", "unknown-code", "version", "order", "lines-differ", "message-not-zero", "share-zero", "fee-above-share", "digits"]) {
    assert.ok(refusing.some(([found]) => found === reason), `${reason} is tried`);
  }
});

test("markers in rising order are worked out, whichever bytes they differ in", () => {
  for (const [id, set] of markersOf) {
    for (const [what, lower, higher] of ordered) isGood(`${id}, ${what}`, "0x0801", changed(id, (input) => set(input, lower, higher)));
  }
});

test("a message that is not zero is refused only where no line has a change note: with one, a zero message and any other are worked out", () => {
  for (const id of withdrawals) {
    isGood(`${id}, a zero message beside a change note`, "0x0801", changed(id, (input) => (input.message = "0x" + "00".repeat(128))));
  }
  for (const id of noChange) {
    const message = inputOf("transaction-withdrawal-1-note").message;
    const input = changed(id, (input) => {
      input.message = message;
      for (const line of input.lines) line.changeNoteHash = "0x" + "00".repeat(31) + "01";
    });
    isGood(`${id}, a message beside a change note hash of 1`, "0x0801", input);
  }
  // A transfer and a merge show no change note, and their messages may hold anything.
  for (const [id, names] of [["transaction-transfer", ["message0", "message1"]], ["transaction-merge", ["message"]]] as [string, string[]][]) {
    for (const name of names) isGood(`${id}, a zero ${name}`, "0x0801", changed(id, (input) => (input[name] = "0x" + "00".repeat(128))));
  }
});

test("a line at the edge of its rules is worked out in each line: a share of 1, fee and tip that are the whole share, and the largest share", () => {
  for (const [id, index] of linesOf) {
    const inThis = (what: string, change: (line: Fields) => void): Fields => isGood(`${id}, ${what} in line ${index}`, "0x0801", inLine(id, index, change));
    inThis("share 1 without fee and tip", (line) => Object.assign(line, { share: "1", quickFee: "0", payoutTip: "0" }));
    inThis("fee and tip that are the share", (line) => Object.assign(line, { share: "15400", quickFee: "12000", payoutTip: "3400" }));
    inThis("the largest share", (line) => (line.share = String(two96 - 1n)));
  }
});

// ---- Stops of a transaction.

test("a transaction stops without any one of its fields and with a field that its type does not have, at the top and inside a line", () => {
  let tried = 0;
  for (const id of [...bases, ...noChange]) {
    const input = inputOf(id);
    for (const name of Object.keys(input)) {
      // Without its type code a transaction has no type, and the program stops at that field.
      stopsWith(`${id} without ${name}`, "0x0801", changed(id, (input) => delete input[name]), `field ${name} is missing in input`);
      tried++;
    }
    stopsWith(`${id} with a colour`, "0x0801", changed(id, (input) => (input.colour = "1")), "unknown field colour in input");
    for (const index of (input.lines ?? []).keys()) {
      for (const name of Object.keys(input.lines[index])) {
        stopsWith(`${id} without ${name} in line ${index}`, "0x0801", inLine(id, index, (line) => delete line[name]), `field ${name} is missing in lines`);
        tried++;
      }
      stopsWith(`${id} with a colour in line ${index}`, "0x0801", inLine(id, index, (line) => (line.colour = "1")), "unknown field colour in lines");
    }
  }
  // By hand: 4 fields of every type in 6 cases, 6 more of a transfer and 5 of a merge, then lines
  // and message in 4 withdrawals, and 8 fields in each of their 6 lines.
  assert.equal(tried, 6 * 4 + 6 + 5 + 4 * 2 + 6 * 8);
  // The fields of another type.
  const fieldsOfOther: [id: string, name: string, value: string][] = [
    ["transaction-transfer", "message", "0x" + "00".repeat(128)],
    ["transaction-transfer", "lowerMarker", bytes32("11")],
    ["transaction-merge", "marker", bytes32("11")],
    ["transaction-merge", "noteHash0", bytes32("11")],
    ["transaction-withdrawal-1-note", "marker", bytes32("11")],
    ["transaction-withdrawal-2-notes", "noteHash", bytes32("11")],
  ];
  for (const [id, name, value] of fieldsOfOther) {
    stopsWith(`${id} with ${name}`, "0x0801", changed(id, (input) => (input[name] = value)), `unknown field ${name} in input`);
  }
  stopsWith("a transfer with lines", "0x0801", changed("transaction-transfer", (input) => (input.lines = [])), "unknown field lines in input");
});

test("a withdrawal stops with another number of lines than its type has, and with lines that are no list", () => {
  const line = inputOf("transaction-withdrawal-2-notes").lines[1];
  for (const id of ["transaction-withdrawal-1-note", "transaction-withdrawal-1-note-no-change"]) {
    stopsWith(`${id} without a line`, "0x0801", changed(id, (input) => (input.lines = [])), "the number of lines is not 1");
    stopsWith(`${id} with 2 lines`, "0x0801", changed(id, (input) => input.lines.push(line)), "the number of lines is not 1");
    stopsWith(`${id} with a line that is no list`, "0x0801", changed(id, (input) => (input.lines = input.lines[0])), "lines is not a list");
  }
  for (const id of ["transaction-withdrawal-2-notes", "transaction-withdrawal-2-notes-no-change"]) {
    stopsWith(`${id} without a line`, "0x0801", changed(id, (input) => (input.lines = [])), "the number of lines is not 2");
    stopsWith(`${id} with 1 line`, "0x0801", changed(id, (input) => input.lines.pop()), "the number of lines is not 2");
    stopsWith(`${id} with 3 lines`, "0x0801", changed(id, (input) => input.lines.push({ ...line, marker: bytes32("ff") })), "the number of lines is not 2");
    stopsWith(`${id} with lines that are no list`, "0x0801", changed(id, (input) => (input.lines = { 0: input.lines[0], 1: input.lines[1] })), "lines is not a list");
  }
  stopsWith("a line that is no object", "0x0801", changed("transaction-withdrawal-1-note", (input) => (input.lines = ["0x00"])), "lines is not an object");
});

test("a transaction stops on a value that is not of its form, also around a type code that is none of the four", () => {
  for (const id of bases) {
    const to = (name: string, value: unknown): Fields => changed(id, (input) => (input[name] = value));
    stopsWith(`${id}, a generation of 3 bytes`, "0x0801", to("generation", "65536"), "generation in input does not fit 2 bytes");
    stopsWith(`${id}, a generation in hex`, "0x0801", to("generation", "0x8000"), "generation in input is not a whole number in decimal text");
    stopsWith(`${id}, a root in upper case`, "0x0801", to("noteTreeRoot", "0x" + "AB".repeat(32)), "noteTreeRoot in input is not lower-case hex");
    stopsWith(`${id}, a type code as a number`, "0x0801", to("typeCode", "1"), "typeCode in input is not lower-case hex");
    stopsWith(`${id}, a type code in upper case`, "0x0801", to("typeCode", "0x000A"), "typeCode in input is not lower-case hex");
    stopsWith(`${id}, a type code that is no text`, "0x0801", to("typeCode", ["0x0001"]), "typeCode in input is not lower-case hex");
    // The four fields of every type are read under any type code.
    for (const name of ["interfaceVersion", "generation", "noteTreeRoot"]) {
      const unknown = changed(id, (input) => {
        input.typeCode = "0x0005";
        delete input[name];
      });
      stopsWith(`${id}, type code 0x0005 without ${name}`, "0x0801", unknown, `field ${name} is missing in input`);
    }
    stopsWith(`${id}, type code 0x0005 and a generation of 3 bytes`, "0x0801", changed(id, (input) => Object.assign(input, { typeCode: "0x0005", generation: "65536" })), "generation in input does not fit 2 bytes");
  }
  stopsWith("an input that is a list", "0x0801", [], "input is not an object");
});

// ---- The proof part.

const proofs = "proof-two-short-proofs";
const withFault = (name: string, value: string, id = proofs): Fields => changed(id, (input) => (input[name] = value));

test("a length that is not that of its proof is refused as length, whatever number of 4 bytes it is", () => {
  const real: Record<string, number> = { plonky3Length: bytesIn(inputOf(proofs).plonky3Proof), longfellowLength: bytesIn(inputOf(proofs).longfellowProof) };
  assert.deepEqual(real, { plonky3Length: 5, longfellowLength: 3 });
  for (const [name, length] of Object.entries(real)) {
    for (const other of [0n, 1n, BigInt(length) - 1n, BigInt(length) + 1n, 256n * BigInt(length), 2n ** 24n * BigInt(length), 2n ** 32n - 1n]) {
      isRefused(`${name} ${other}`, "0x0802", withFault(name, String(other)), "length");
    }
  }
  // The length of the other proof, and a length beside a proof without bytes.
  isRefused("plonky3Length 3", "0x0802", withFault("plonky3Length", "3"), "length");
  isRefused("longfellowLength 5", "0x0802", withFault("longfellowLength", "5"), "length");
  isRefused("plonky3Length 1 without a proof", "0x0802", changed(proofs, (input) => Object.assign(input, { plonky3Proof: "0x", plonky3Length: "1" })), "length");
  isRefused("longfellowLength 1 without a proof", "0x0802", changed(proofs, (input) => Object.assign(input, { longfellowProof: "0x", longfellowLength: "1" })), "length");
  isRefused("plonky3Length 299", "0x0802", withFault("plonky3Length", "299", "proof-300-bytes"), "length");
});

test("one byte or more behind the Longfellow proof is refused as leftover", () => {
  for (const extra of ["0x00", "0xff", "0x0000", "0x" + "ab".repeat(300)]) {
    isRefused(`${bytesIn(extra)} more bytes`, "0x0802", withFault("extraBytes", extra), "leftover");
    isRefused(`${bytesIn(extra)} more bytes behind 300`, "0x0802", withFault("extraBytes", extra, "proof-300-bytes"), "leftover");
  }
  isRefused("a byte behind no proof at all", "0x0802", { plonky3Proof: "0x", longfellowProof: "0x", extraBytes: "0x00" }, "leftover");
});

test("the proof part stops on a fault field that names no fault: a length that is the real one, and no extra bytes", () => {
  stopsWith("the real plonky3Length", "0x0802", withFault("plonky3Length", "5"), "plonky3Length in input is the length of plonky3Proof");
  stopsWith("the real longfellowLength", "0x0802", withFault("longfellowLength", "3"), "longfellowLength in input is the length of longfellowProof");
  stopsWith("the real plonky3Length of 300", "0x0802", withFault("plonky3Length", "300", "proof-300-bytes"), "plonky3Length in input is the length of plonky3Proof");
  stopsWith("plonky3Length 0 without a proof", "0x0802", changed(proofs, (input) => Object.assign(input, { plonky3Proof: "0x", plonky3Length: "0" })), "plonky3Length in input is the length of plonky3Proof");
  stopsWith("empty extraBytes", "0x0802", withFault("extraBytes", "0x"), "extraBytes in input is empty");
});

test("the proof part stops on more than one fault field, on a length that does not fit 4 bytes and on a field that is missing, unknown or not of its form", () => {
  const faults: Fields = { plonky3Length: "4", longfellowLength: "4", extraBytes: "0xff" };
  const several = "more than one of plonky3Length, longfellowLength and extraBytes in input";
  for (const left of Object.keys(faults)) {
    const { [left]: _, ...two } = faults;
    stopsWith(`the fault fields without ${left}`, "0x0802", { ...inputOf(proofs), ...two }, several);
  }
  stopsWith("all three fault fields", "0x0802", { ...inputOf(proofs), ...faults }, several);
  for (const name of ["plonky3Length", "longfellowLength"]) {
    for (const length of [2n ** 32n, 2n ** 64n]) stopsWith(`${name} ${length}`, "0x0802", withFault(name, String(length)), `${name} in input does not fit 4 bytes`);
    stopsWith(`${name} in hex`, "0x0802", withFault(name, "0x04"), `${name} in input is not a whole number in decimal text`);
  }
  for (const name of ["plonky3Proof", "longfellowProof"]) {
    stopsWith(`without ${name}`, "0x0802", changed(proofs, (input) => delete input[name]), `field ${name} is missing in input`);
    stopsWith(`${name} in upper case`, "0x0802", withFault(name, "0xAB"), `${name} in input is not lower-case hex`);
    stopsWith(`${name} of half a byte`, "0x0802", withFault(name, "0x0"), `${name} in input is not lower-case hex`);
  }
  stopsWith("extraBytes in upper case", "0x0802", withFault("extraBytes", "0xFF"), "extraBytes in input is not lower-case hex");
  stopsWith("a colour", "0x0802", withFault("colour", "1"), "unknown field colour in input");
  stopsWith("the statement as a field", "0x0802", withFault("statement", "0x00"), "unknown field statement in input");
});

// ---- The number of a note in 0x0108, by point 6 of ADR-113 and the comment on SIE-702.

const deposit = "number-deposit-0001";
const numbered = (number: bigint, asset: bigint): Fields => changed(deposit, (input) => Object.assign(input, { depositNumber: String(number), asset: String(asset) }));
const two32 = 2n ** 32n;
const two48 = 2n ** 48n;
const firstOfReserve = (reserve: bigint): bigint => two48 + two32 * reserve + 1n;
const lastOfReserve = (reserve: bigint): bigint => two48 + two32 * reserve + two32 - 1n;

// Both ends of each of the three ranges, and what stands inside them.
const deposits = [1n, 2n, two32 - 2n, two32 - 1n];
const entries = [two32 + 1n, two32 + 2n, 2n ** 33n - 2n, 2n ** 33n - 1n];
const payments = [firstOfReserve(0n), lastOfReserve(0n), firstOfReserve(1n), lastOfReserve(1n), firstOfReserve(32766n), lastOfReserve(32766n), firstOfReserve(32767n), lastOfReserve(32767n)];
// The number just outside each end, the range kept free for pay, sequence number 0 of a reserve,
// and everything behind the last reserve.
const inNoRange = [
  0n,
  two32,
  2n ** 33n,
  2n ** 33n + 1n,
  2n ** 40n - 1n,
  2n ** 40n,
  2n ** 40n + 1n,
  2n ** 40n + 2n ** 39n - 1n,
  2n ** 40n + 2n ** 39n,
  two48 - 1n,
  two48,
  two48 + two32,
  two48 + two32 * 2n,
  two48 + two32 * 32767n,
  two48 + 2n ** 47n,
  two48 + 2n ** 47n + 1n,
  2n ** 49n + 1n,
  2n ** 63n,
  2n ** 64n - 1n,
  2n ** 64n,
  2n ** 64n + 1n,
];
const assets = [1n, 2n, 2n ** 63n, 2n ** 64n - 1n];

test("the ends of the three ranges are the numbers that point 6 of ADR-113 writes out", () => {
  assert.deepEqual([deposits.at(-1), entries[0], entries.at(-1)], [4294967295n, 4294967297n, 8589934591n]);
  assert.deepEqual([2n ** 40n, 2n ** 40n + 2n ** 39n - 1n], [1099511627776n, 1649267441663n]);
  assert.deepEqual([payments[0], payments.at(-1)], [281474976710657n, 422212465065983n]);
  // The last number of the last reserve is 2^48 + 2^47 - 1, and reserve r + 1 starts two numbers behind the end of reserve r.
  assert.equal(lastOfReserve(32767n), two48 + 2n ** 47n - 1n);
  assert.equal(firstOfReserve(1n), lastOfReserve(0n) + 2n);
});

test("a deposit number from 1 to 2^32 - 1 is worked out with the asset of its vault and refused as asset with asset 0", () => {
  for (const number of deposits) {
    for (const asset of assets) isGood(`deposit ${number}, asset ${asset}`, "0x0108", numbered(number, asset));
    isRefused(`deposit ${number}, asset 0`, "0x0108", numbered(number, 0n), "asset");
  }
});

test("the number of a released entry, 2^32 + 1 to 2^33 - 1, and of a payment of each reserve, with a sequence number from 1 to 2^32 - 1, is worked out with asset 0 and refused as asset with another", () => {
  for (const number of [...entries, ...payments]) {
    isGood(`number ${number}, asset 0`, "0x0108", numbered(number, 0n));
    for (const asset of assets) isRefused(`number ${number}, asset ${asset}`, "0x0108", numbered(number, asset), "asset");
  }
});

test("a number in none of the three ranges is refused as deposit-number whatever the asset is: the ends, the range kept free for pay, sequence number 0 of a reserve and all behind the last reserve", () => {
  for (const number of inNoRange) {
    for (const asset of [0n, ...assets]) isRefused(`number ${number}, asset ${asset}`, "0x0108", numbered(number, asset), "deposit-number");
  }
});

test("the program stops on an asset that does not fit 8 bytes, whatever the number is", () => {
  for (const number of [deposits[0], entries[0], payments[0], inNoRange[0]]) {
    stopsWith(`number ${number}, asset 2^64`, "0x0108", numbered(number, 2n ** 64n), "asset in input does not fit 8 bytes");
  }
  stopsWith("a number in hex", "0x0108", changed(deposit, (input) => (input.depositNumber = "0x01")), "depositNumber in input is not a whole number in decimal text");
  for (const name of ["generation", "asset", "depositNumber"]) {
    stopsWith(`without ${name}`, "0x0108", changed(deposit, (input) => delete input[name]), `field ${name} is missing in input`);
  }
});

test("the deposit leaf, the deposit tree and the deposit record keep their limit: 2^32 + 1 and the first number of a reserve are refused there", () => {
  for (const number of [two32 + 1n, firstOfReserve(0n)]) {
    const to = (input: Fields): void => void (input.depositNumber = String(number));
    isRefused(`a leaf 0x0409 with the number ${number}`, "0x0409", changed("deposit-leaf-0001", to), "deposit-number");
    isRefused(`a record 0x0601 with the number ${number}`, "0x0601", changed("deposit-with-pack", (input) => Object.assign(input, { depositNumber: String(number), asset: "0" })), "deposit-number");
    isRefused(`a tree 0x040a with a leaf at ${number}`, "0x040a", changed("deposits-root-1", (input) => to(input.leaves[0])), "deposit-number");
  }
  // 2^32 - 1 is still the last number there.
  assert.equal(work("0x0409", changed("deposit-leaf-0001", (input) => (input.depositNumber = String(two32 - 1n)))).refused, undefined);
});
