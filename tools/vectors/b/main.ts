import { keccak256, shake256 } from "./hashes.ts";
import { knownAnswers } from "./known-answers.ts";

// Every known answer is worked out before anything else runs. The first wrong one stops the program.
for (const answer of knownAnswers) {
  const input = Uint8Array.from({ length: answer.rampLength }, (_, i) => i % 256);
  const output = answer.hash === "keccak256" ? keccak256(input) : shake256(input, answer.outputLength);
  if (Buffer.from(output).toString("hex") !== answer.hex) {
    console.error(`known answer wrong: ${answer.name}`);
    process.exit(1);
  }
}
