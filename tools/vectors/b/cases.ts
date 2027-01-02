import { keccak256, shake256 } from "./hashes.ts";
import { labels } from "./labels.ts";
import { chainReader, concat, labelBytes, layouts, reader, Refused, reserveLabels, Stop, toHex, toNumber } from "./layouts.ts";
import { names, workOutName, type WorkedName } from "./names.ts";
import { postedDataReader } from "./posted-data.ts";
import { transactionReader } from "./transactions.ts";
import { isZero, treeReader, trees, zero } from "./trees.ts";

export type Worked =
  | { bytes?: string; result: string; keyIndex?: string; signed?: string; statement?: string; path?: string }
  | { refused: string; failure?: string }
  | WorkedName;

// Bytes read from SHAKE256, typed from section 12 of the interface ADR.
const shakeOutput: Record<string, number> = { "0x0901": 32, "0x0902": 32, "0x0903": 34 };

// The messages that are signed, typed from sections 3, 4 and 9 of the interface ADR, from point 3
// of ADR-113 for the three messages of a reserve, and from the README for 0xff01. Both schemes
// sign 40 bytes: ASCII SIETCH, the label of the message and the Keccak-256 of the full message.
// Nobody signs a first list 0x050d or the name and keys 0xff03.
const signedLabels = ["0x0501", "0x0502", "0x0504", "0x0505", "0x0506", "0x0507", "0x0508", "0x0509", "0x050b", "0x050c", "0x050e", ...reserveLabels, "0xff01", "0xff02"];
const signedBytes = (label: string, hash: Uint8Array): Uint8Array => concat([Buffer.from("SIETCH", "ascii"), labelBytes(label), hash]);

// Works out one case from its label and input alone. A refusal is a result. A case that cannot
// be worked out throws a Stop. An event, the sanctions question and a call have their name in
// place of a label number.
export function workOut(label: unknown, input: unknown): Worked {
  if (typeof label === "string" && Object.hasOwn(names, label)) return workOutName(label, input);
  const known = labels.find((own) => own.number === label);
  if (known === undefined) throw new Stop(`unknown label ${String(label)}`);
  const { number, hash } = known;
  if (layouts[number] === undefined) throw new Stop(`label ${number} is not worked out in this round`);

  let work: () => Worked;
  if (trees[number] !== undefined && typeof input === "object" && input !== null && Object.hasOwn(input, "leaves")) {
    work = treeReader(number, input);
  } else if (number === "0x0801") {
    // The README: a good transaction also has its statement, directly after the result.
    const read = transactionReader(input, "input");
    work = () => {
      const { bytes, statement } = read();
      return { bytes: toHex(bytes), result: toHex(keccak256(bytes)), statement: toHex(statement) };
    };
  } else {
    // The README: a case of 0x0702 is one step, or a chain, which has blobs.
    const isChain = number === "0x0702" && typeof input === "object" && input !== null && Object.hasOwn(input, "blobs");
    const read = isChain ? chainReader(input, "input") : number === "0x0701" ? postedDataReader(input, "input") : reader(number, input, "input");
    work = () => {
      const bytes = read();
      // The empty rule holds for one node as it does in a tree: no bytes, a zero result.
      if (trees[number] !== undefined && isZero(bytes.subarray(2))) return { result: toHex(zero) };
      const result = hash === "keccak256" ? keccak256(bytes) : shake256(bytes, shakeOutput[number]);
      const worked = { bytes: toHex(bytes), result: toHex(result) };
      // keyIndex is the number in the first two bytes of the output.
      if (number === "0x0903") return { ...worked, keyIndex: String(toNumber(result.subarray(0, 2))) };
      return signedLabels.includes(number) ? { ...worked, signed: toHex(signedBytes(number, result)) } : worked;
    };
  }
  try {
    return work();
  } catch (error) {
    if (!(error instanceof Refused)) throw error;
    // Point 3 of ADR-113, for a message of a reserve: only bytes that run out make it one that
    // cannot be decoded, which is a wrong length here. Every other mistake makes it invalid.
    if (reserveLabels.includes(number)) return { refused: error.message, failure: error.message === "length" ? "undecodable" : "invalid" };
    return { refused: error.message };
  }
}
