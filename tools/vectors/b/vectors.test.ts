import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { test, type TestContext } from "node:test";
import { keccak256, shake256 } from "./hashes.ts";
import { knownAnswers } from "./known-answers.ts";

const here = import.meta.dirname;

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const ramp = (length: number): Uint8Array => Uint8Array.from({ length }, (_, i) => i % 256);

test("the known answers are the ten that were chosen", () => {
  assert.deepEqual(
    knownAnswers.map((a) => a.name),
    [
      "keccak256 ramp 0",
      "keccak256 ramp 135",
      "keccak256 ramp 136",
      "keccak256 ramp 137",
      "shake256 ramp 0 read 126",
      "shake256 ramp 135 read 126",
      "shake256 ramp 136 read 126",
      "shake256 ramp 137 read 126",
      "shake256 ramp 0 read 137",
      "shake256 ramp 136 read 300",
    ],
  );
  for (const a of knownAnswers) {
    const [hash, , rampLength, , outputLength = "32"] = a.name.split(" ");
    assert.deepEqual([a.hash, a.rampLength, a.outputLength], [hash, Number(rampLength), Number(outputLength)], a.name);
    assert.equal(a.hex.length, 2 * a.outputLength, a.name);
  }
});

for (const a of knownAnswers) {
  test(`known answer: ${a.name}`, () => {
    const input = ramp(a.rampLength);
    const output = a.hash === "keccak256" ? keccak256(input) : shake256(input, a.outputLength);
    assert.equal(hex(output), a.hex);
  });
}

function copyOfFolder(t: TestContext): string {
  const copy = mkdtempSync(join(tmpdir(), "vectors-b-"));
  t.after(() => rmSync(copy, { recursive: true, force: true }));
  cpSync(here, copy, { recursive: true, filter: (source) => basename(source) !== "node_modules" });
  return copy;
}

const runProgram = (folder: string) => spawnSync(process.execPath, ["main.ts"], { cwd: folder, encoding: "utf8" });
const filesOf = (folder: string): string[] => readdirSync(folder, { recursive: true, encoding: "utf8" }).sort();

test("the program exits 0 when every known answer is right", () => {
  const run = runProgram(here);
  assert.deepEqual([run.status, run.stderr], [0, ""]);
});

for (const name of ["keccak256 ramp 136", "shake256 ramp 137 read 126"]) {
  test(`the program stops on a changed known answer: ${name}`, (t) => {
    const copy = copyOfFolder(t);
    symlinkSync(join(here, "node_modules"), join(copy, "node_modules"));
    // The unchanged copy runs clean, so the failure below is not a missing package.
    const clean = runProgram(copy);
    assert.deepEqual([clean.status, clean.stderr], [0, ""]);

    const head = knownAnswers.find((a) => a.name === name)!.hex.slice(0, 16);
    const file = join(copy, "known-answers.ts");
    const text = readFileSync(file, "utf8");
    assert.equal(text.split(head).length, 2, "the answer's first digits are in the file once");
    writeFileSync(file, text.replace(head, (head[0] === "0" ? "1" : "0") + head.slice(1)));

    const before = filesOf(copy);
    const run = runProgram(copy);
    assert.deepEqual([run.status, run.stderr], [1, `known answer wrong: ${name}\n`]);
    assert.deepEqual(filesOf(copy), before);
  });
}

// Every module a .ts file of the folder asks for, node_modules left out.
function importsOf(folder: string): { file: string; module: string | undefined }[] {
  const found = [];
  for (const file of filesOf(folder)) {
    if (!file.endsWith(".ts") || file.split(sep).includes("node_modules")) continue;
    const text = readFileSync(join(folder, file), "utf8");
    for (const m of text.matchAll(/\bfrom\s*["']([^"']+)["']/g)) found.push({ file, module: m[1] });
    for (const m of text.matchAll(/\bimport\s*["']([^"']+)["']/g)) found.push({ file, module: m[1] });
    // A dynamic one whose argument is not a plain string has no module to judge and is foreign.
    for (const m of text.matchAll(/\bimport\s*\(\s*(?:["']([^"']+)["']\s*\))?/g)) found.push({ file, module: m[1] });
  }
  return found;
}

function foreignImportsOf(folder: string): string[] {
  const allowed = (file: string, module: string | undefined): boolean => {
    if (module === undefined) return false;
    if (module === "@noble/hashes" || module.startsWith("@noble/hashes/") || module.startsWith("node:")) return true;
    if (!module.startsWith("./") && !module.startsWith("../")) return false;
    const inFolder = relative(folder, resolve(folder, dirname(file), module));
    return !inFolder.startsWith("..") && !isAbsolute(inFolder);
  };
  return importsOf(folder)
    .filter(({ file, module }) => !allowed(file, module))
    .map(({ file, module }) => `${file}: ${module}`);
}

test("the folder's files ask only for @noble/hashes, node: modules and each other", () => {
  const modules = importsOf(here).map(({ file, module }) => `${file}: ${module}`);
  for (const expected of ["hashes.ts: @noble/hashes/sha3.js", "main.ts: ./known-answers.ts", "vectors.test.ts: node:test"]) {
    assert.ok(modules.includes(expected), `the search finds ${expected}`);
  }
  assert.deepEqual(foreignImportsOf(here), []);
});

// Put together here so that the search does not find this file's own lines.
const keyword = ["imp", "ort"].join("");
const q = JSON.stringify;
const outside = "../outside.ts";
const foreignLines: [string, string, string][] = [
  ["a file outside the folder", `${keyword} { x } from ${q(outside)};`, outside],
  ["a file outside the folder by a detour", `${keyword} { x } from ${q("./../../b/" + outside)};`, "./../../b/" + outside],
  ["another package", `${keyword} { x } from ${q("left-pad")};`, "left-pad"],
  ["a package with a name that starts alike", `${keyword} { x } from ${q("@noble/hashes-like")};`, "@noble/hashes-like"],
  ["a Node module without its prefix", `${keyword} { readFileSync } from ${q("fs")};`, "fs"],
  ["a re-export", `export { x } from ${q(outside)};`, outside],
  ["a bare one", `${keyword} ${q(outside)};`, outside],
  ["a dynamic one", `await ${keyword}(${q(outside)});`, outside],
  ["a dynamic one that is not a plain string", `await ${keyword}(["..", "outside.ts"].join("/"));`, "undefined"],
];

for (const [what, line, module] of foreignLines) {
  test(`the search catches a foreign module: ${what}`, (t) => {
    const copy = copyOfFolder(t);
    assert.deepEqual(foreignImportsOf(copy), []);
    appendFileSync(join(copy, "hashes.ts"), `${line}\n`);
    assert.deepEqual(foreignImportsOf(copy), [`hashes.ts: ${module}`]);
  });
}
