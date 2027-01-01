import { keccak256 } from "./hashes.ts";
import { bigEndian, concat, hex, labelBytes, layouts, listOf, objectOf, partsOf, reader, Refused, Stop, toNumber, type Field, type Fields } from "./layouts.ts";

// Section 11 of the interface ADR: a line of a withdrawal stands in the body without its label.
// Each is read as a line 0x0302 is, with the rules of section 5. A type has 1 line or 2.
const linesOf = (count: number): Field => ({
  name: "lines",
  bytes: 160 * count,
  made: {
    of: ["lines"],
    read: (fields) => {
      const lines = listOf(fields.lines, "lines");
      if (lines.length !== count) throw new Stop(`the number of lines is not ${count}`);
      const readers = lines.map((line) => reader("0x0302", line, "lines"));
      return () => concat(readers.map((read) => read().subarray(2)));
    },
  },
});
const message = (name: string): Field => hex(name, 128);
// Point 1 of ADR-113: the SIETCH fee rate is at most 10^22 units. It is in no field of the body.
const rate: Field = { name: "unitsPerCredit", bytes: 12, most: 10n ** 22n };

// Section 11: the first marker of a merge is lower than the second. Each has its 32 bytes here.
function mergeRules({ lowerMarker, higherMarker }: Fields): void {
  if (BigInt(lowerMarker as string) >= BigInt(higherMarker as string)) throw new Refused("order");
}

// Section 11: the first line of two has the lower marker, and asset and change note hash are the
// same in both. Without a change note the message is 128 zero bytes. The lines have been read,
// so a number is decimal text without leading zeros and a hash has its 32 bytes.
function withdrawalRules({ lines, message }: Fields): void {
  const [first, second] = lines as Fields[];
  if (second !== undefined) {
    if (BigInt(first.marker as string) >= BigInt(second.marker as string)) throw new Refused("order");
    if (first.asset !== second.asset || first.changeNoteHash !== second.changeNoteHash) throw new Refused("lines-differ");
  }
  if (BigInt(first.changeNoteHash as string) === 0n && BigInt(message as string) !== 0n) throw new Refused("message-not-zero");
}

// Typed from section 11 of the interface ADR and point 1 of ADR-113, one row for each type code:
// the public values behind the 38 bytes that every body starts with, the messages, which reach
// the statement through the transaction hash alone, how many times the rate is the SIETCH fee
// in the statement of a transfer and of a merge, and the plain checks of the type.
type Type = { shown: Field[]; messages: Field[]; rates?: bigint; rules?: (fields: Fields) => void };
const types: Record<string, Type> = {
  "0x0001": { shown: [hex("marker"), hex("noteHash0"), hex("noteHash1")], messages: [message("message0"), message("message1")], rates: 8n },
  "0x0002": { shown: [hex("lowerMarker"), hex("higherMarker"), hex("noteHash")], messages: [message("message")], rates: 1n, rules: mergeRules },
  "0x0003": { shown: [linesOf(1)], messages: [message("message")], rules: withdrawalRules },
  "0x0004": { shown: [linesOf(2)], messages: [message("message")], rules: withdrawalRules },
};

// Reads a transaction. Every stop happens here, before any refusal. The function that comes back
// refuses, or gives the bytes that are hashed, label included, and the statement: the 38 bytes
// that start the body, the transaction hash, the public values of the type and, for a transfer
// and a merge, the fee in 12 bytes.
export function transactionReader(input: unknown, where: string): () => { bytes: Uint8Array; statement: Uint8Array } {
  const head = layouts["0x0801"];
  const fields = objectOf(input, where);
  const type = typeof fields.typeCode === "string" && Object.hasOwn(types, fields.typeCode) ? types[fields.typeCode] : undefined;
  if (type === undefined) {
    // The README: a case with a type code that is none of the four has the fields of the case
    // that it is made of, whatever its type is. So only the fields of every type are read.
    const ofEveryType = Object.fromEntries(Object.entries(fields).filter(([name]) => head.some((field) => field.name === name)));
    const parts = partsOf(head, ofEveryType, where);
    return () => {
      parts.read();
      throw new Refused("unknown-code");
    };
  }
  const { shown, messages, rates, rules } = type;
  const parts = partsOf([...head, ...shown, ...messages, ...(rates === undefined ? [] : [rate])], fields, where);
  return () => {
    const read = parts.read();
    rules?.(parts.fields);
    const ownFrom = head.length;
    const bytes = concat([labelBytes("0x0801"), ...read.slice(0, ownFrom + shown.length + messages.length)]);
    const fee = rates === undefined ? [] : [bigEndian(toNumber(read.at(-1)!) * rates, 12)];
    const statement = concat([...read.slice(0, ownFrom), keccak256(bytes), ...read.slice(ownFrom, ownFrom + shown.length), ...fee]);
    return { bytes, statement };
  };
}
