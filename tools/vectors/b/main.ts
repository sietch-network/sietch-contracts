import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { workOut } from "./cases.ts";
import { keccak256, shake256 } from "./hashes.ts";
import { knownAnswers } from "./known-answers.ts";
import { differenceFrom } from "./labels.ts";
import { Stop } from "./layouts.ts";

function stop(message: string): never {
  console.error(message);
  process.exit(1);
}

// Every known answer is worked out before anything else runs. The first wrong one stops the program.
for (const answer of knownAnswers) {
  const input = Uint8Array.from({ length: answer.rampLength }, (_, i) => i % 256);
  const output = answer.hash === "keccak256" ? keccak256(input) : shake256(input, answer.outputLength);
  if (Buffer.from(output).toString("hex") !== answer.hex) stop(`known answer wrong: ${answer.name}`);
}

// Without an argument only the known answers are checked. With one, the cases of the repository
// are worked out and written to that path. A second one names another folder to read them from.
const [output, folder = join(import.meta.dirname, "../../../vectors"), ...more] = process.argv.slice(2);
if (more.length > 0) stop("usage: main.ts [output file [folder with labels.json and inputs.json]]");

function fileOf(name: string): any {
  try {
    return JSON.parse(readFileSync(join(folder, name), "utf8"));
  } catch {
    stop(`${name}: cannot be read as JSON`);
  }
}

if (output !== undefined) {
  // The program's own table is compared with labels.json before the first case.
  const difference = differenceFrom(fileOf("labels.json"));
  if (difference !== undefined) stop(difference);

  const inputs = fileOf("inputs.json");
  if (inputs?.interfaceVersion !== "0x0100") stop("inputs.json: the interface version is not 0x0100");
  if (!Array.isArray(inputs.cases)) stop("inputs.json: no list of cases");

  // refused, failure and madeFrom of a case are never read, and its id is only copied and named.
  const cases = inputs.cases.map((given: any, index: number) => {
    if (typeof given?.id !== "string") stop(`the case at index ${index} has no id`);
    const { id, label, input } = given;
    try {
      return { id, label, input, ...workOut(label, input) };
    } catch (error) {
      if (error instanceof Stop) stop(`case ${id}: ${error.message}`);
      throw error;
    }
  });

  // Written once, after the last case, so that a stop leaves no file behind.
  writeFileSync(output, JSON.stringify({ interfaceVersion: "0x0100", cases }, null, 2) + "\n");
  const refused = cases.filter((worked: object) => "refused" in worked).length;
  console.log(`${cases.length} cases: ${cases.length - refused} good, ${refused} refused`);
}
