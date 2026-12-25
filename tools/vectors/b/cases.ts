import { keccak256, shake256 } from "./hashes.ts";
import { labels } from "./labels.ts";
import { layouts, reader, Refused, Stop, toHex, toNumber } from "./layouts.ts";
import { isZero, treeReader, trees, zero } from "./trees.ts";

export type Worked = { bytes?: string; result: string; keyIndex?: string; path?: string } | { refused: string };

// Bytes read from SHAKE256, typed from section 12 of the interface ADR.
const shakeOutput: Record<string, number> = { "0x0901": 32, "0x0902": 32, "0x0903": 34 };

// Works out one case from its label and input alone. A refusal is a result. A case that cannot
// be worked out throws a Stop.
export function workOut(label: unknown, input: unknown): Worked {
  const known = labels.find((own) => own.number === label);
  if (known === undefined) throw new Stop(`unknown label ${String(label)}`);
  const { number, hash } = known;
  if (layouts[number] === undefined) throw new Stop(`label ${number} is not worked out in this round`);

  let work: () => Worked;
  if (trees[number] !== undefined && typeof input === "object" && input !== null && Object.hasOwn(input, "leaves")) {
    work = treeReader(number, input);
  } else {
    const read = reader(number, input, "input");
    work = () => {
      const bytes = read();
      // The empty rule holds for one node as it does in a tree: no bytes, a zero result.
      if (trees[number] !== undefined && isZero(bytes.subarray(2))) return { result: toHex(zero) };
      const result = hash === "keccak256" ? keccak256(bytes) : shake256(bytes, shakeOutput[number]);
      const worked = { bytes: toHex(bytes), result: toHex(result) };
      // keyIndex is the number in the first two bytes of the output.
      return number === "0x0903" ? { ...worked, keyIndex: String(toNumber(result.subarray(0, 2))) } : worked;
    };
  }
  try {
    return work();
  } catch (error) {
    if (error instanceof Refused) return { refused: error.message };
    throw error;
  }
}
