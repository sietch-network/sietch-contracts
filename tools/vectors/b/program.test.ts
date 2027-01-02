import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { after, test, type TestContext } from "node:test";
import { workOut } from "./cases.ts";
import { keccak256, shake256 } from "./hashes.ts";
import { differenceFrom, labels } from "./labels.ts";
import { actions, layouts, readReserve, Refused, Stop } from "./layouts.ts";
import { names, readName } from "./names.ts";
import { readPath } from "./trees.ts";

// No assertion here may print bytes or a result that the program worked out: the log of a
// run is public. Such values are compared with assert.ok and a message that names the case.

type Fields = Record<string, any>;
type Case = { id: string; label: string; input: Fields; refused?: string; failure?: string; madeFrom?: string };
type Worked = Case & { bytes?: string; result?: string; keyIndex?: string; signed?: string; path?: string; topic?: string };

const here = import.meta.dirname;
const vectors = join(here, "../../../vectors");
const labelsText = readFileSync(join(vectors, "labels.json"), "utf8");
const casesOf = (name: string): Case[] => JSON.parse(readFileSync(join(vectors, name), "utf8")).cases;
// The cases of inputs.json and, behind them, those that wait in inputs-next.json, in
// inputs-transactions.json, in inputs-round-2b.json, in inputs-events-calls.json, in
// inputs-reserves.json, in inputs-strict-events.json, in inputs-blob-chain.json, in
// inputs-root-vote-events.json, in inputs-payment-events.json, in inputs-last-events.json and in
// inputs-posted-data.json while these files are there.
const waiting = ["inputs-next.json", "inputs-transactions.json", "inputs-round-2b.json", "inputs-events-calls.json", "inputs-reserves.json", "inputs-strict-events.json", "inputs-blob-chain.json", "inputs-root-vote-events.json", "inputs-payment-events.json", "inputs-last-events.json", "inputs-posted-data.json"].flatMap((name) => (existsSync(join(vectors, name)) ? casesOf(name) : []));
const given: { cases: Case[] } = { cases: [...casesOf("inputs.json"), ...waiting] };

const hex = (bytes: Uint8Array): string => "0x" + Buffer.from(bytes).toString("hex");
const fromHex = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text.slice(2), "hex"));
const zero = new Uint8Array(32);
const isZero = (bytes: Uint8Array): boolean => bytes.every((byte) => byte === 0);

// ---- What the test expects, typed from sections 1 to 7, 9 and 12 of the interface ADR, from
// points 2 to 4 of ADR-113, from ADR-114 and from SIE-311 rules 3 and 16.

// Bytes with the label, for the labels that are worked out, and null where section 1 gives no
// single number.
const lengthOf: Record<string, number | null> = {
  "0x0101": 129,
  "0x0102": 34,
  "0x0103": 66,
  "0x0104": 130,
  "0x0105": 66,
  "0x0106": 36,
  "0x0107": 66,
  "0x0108": 20,
  "0x0201": 36,
  "0x0202": 130,
  "0x0301": 162,
  "0x0302": 162,
  "0x0303": null,
  "0x0304": 118,
  "0x0401": 76,
  "0x0402": 130,
  "0x0403": 52,
  "0x0404": 130,
  "0x0405": 34,
  "0x0406": 130,
  "0x0407": 14,
  "0x0408": 130,
  "0x0409": 50,
  "0x040a": 130,
  "0x0501": 564,
  "0x0502": 190,
  "0x0503": 1442,
  "0x0504": 98,
  "0x0505": 88,
  "0x0506": 86,
  "0x0507": 90,
  "0x0508": null,
  "0x0509": 66,
  "0x050b": 5372,
  "0x050c": 118,
  "0x050d": null,
  "0x050e": null,
  "0x050f": 198,
  "0x0510": null,
  "0x0511": 100,
  "0x0601": 203,
  "0x0602": 225,
  "0x0701": null,
  "0x0702": 66,
  "0x0801": null,
  "0x0802": null,
  "0x0803": 66,
  "0x0806": 2594,
  "0x0901": 46,
  "0x0902": 44,
  "0x0903": 34,
  "0xff01": 79,
  "0xff02": 69,
  "0xff03": null,
};

// Section 1, for the labels without a single length: the bytes that every message of the label
// has. 0x0303 adds 162 for each line, 0x0508 the own values of its code, 0x050d and 0x050e 20 for
// each address, 0x0510 32 for each key and 0xff03 the network name. Section 11: 0x0801 adds the
// fields of its type to the 38 bytes that every body starts with, and 0x0802 its two proofs, each
// behind its length. Section 8: 0x0701 adds its rows to the 78 bytes of its header.
const fixedBytes: Record<string, number> = { "0x0303": 2, "0x0508": 76, "0x050d": 2, "0x050e": 116, "0x0510": 89, "0x0701": 78, "0x0801": 40, "0x0802": 2, "0xff03": 5343 };

// The transaction hash and the proof hash have their layouts, and every test of their cases, in
// transactions.test.ts. The posted data has them in posted-data.test.ts.
const inTransactionsTest = ["0x0701", "0x0801", "0x0802"];

// Field, offset, bytes.
type Layout = [name: string, offset: number, bytes: number][];
const node: Layout = [["child0", 2, 32], ["child1", 34, 32], ["child2", 66, 32], ["child3", 98, 32]];
// Section 5: a line and a tag differ in their first hash alone.
const lineOrTag = (firstHash: string): Layout => [
  [firstHash, 2, 32],
  ["marker", 34, 32],
  ["share", 66, 12],
  ["asset", 78, 8],
  ["receiver", 86, 20],
  ["quickFee", 106, 12],
  ["payoutTip", 118, 12],
  ["changeNoteHash", 130, 32],
];
// Section 9: each signed message starts with the interface version and the chain ID.
const signedHead: Layout = [["interfaceVersion", 2, 2], ["chainId", 4, 32]];
// Point 3 of ADR-113: the common head of the three messages of a SIETCH reserve. The network
// hash stands where the other signed messages have the chain ID.
const reserveLabels = ["0x050f", "0x0510", "0x0511"];
const reserveHead: Layout = [
  ["interfaceVersion", 2, 2],
  ["networkHash", 4, 32],
  ["generation", 36, 2],
  ["reserve", 38, 2],
  ["sequenceNumber", 40, 8],
  ["previousMessageHash", 48, 32],
  ["endTime", 80, 8],
];
// Section 9: a network name of n bytes, and every field behind it n bytes further.
const nameAndKeys = (n: number): Layout => [
  ["nameLength", 2, 1],
  ["networkName", 3, n],
  ["bridgeKey", 3 + n, 40],
  ["backupBridgeKey", 43 + n, 32],
  ["votingKeyMlDsa", 75 + n, 2592],
  ["votingKeySlhDsa", 2667 + n, 64],
  ["linkKey", 2731 + n, 2592],
  ["ethereumAccount", 5323 + n, 20],
];
const layoutOf: Record<string, Layout> = {
  "0x0101": [
    ["keyRoot", 2, 32],
    ["spendSecretHash", 34, 32],
    ["randomness", 66, 32],
    ["keyIndex", 98, 2],
    ["amount", 100, 12],
    ["asset", 112, 8],
    ["feeCredits", 120, 8],
    ["version", 128, 1],
  ],
  "0x0102": [["spendSecret", 2, 32]],
  "0x0103": [["noteHash", 2, 32], ["number", 34, 32]],
  "0x0104": node,
  "0x0105": [["oneTimeKey", 2, 32], ["number", 34, 32]],
  "0x0106": [["marker", 2, 32], ["outputIndex", 34, 2]],
  "0x0107": [["lowerMarker", 2, 32], ["higherMarker", 34, 32]],
  "0x0108": [["generation", 2, 2], ["asset", 4, 8], ["depositNumber", 12, 8]],
  "0x0201": [["generation", 2, 2], ["oneTimeKey", 4, 32]],
  "0x0202": node,
  "0x0301": lineOrTag("oneTimeKey"),
  "0x0302": lineOrTag("withdrawalTag"),
  // Nothing but the lines, each with its label 0x0302.
  "0x0303": [],
  "0x0304": [["oneTimeKey", 2, 32], ["noteHash", 34, 32], ["owner", 66, 20], ["salt", 86, 32]],
  "0x0401": [["marker", 2, 32], ["kind", 34, 2], ["reference", 36, 8], ["lineId", 44, 32]],
  "0x0402": node,
  "0x0403": [["lineId", 2, 32], ["restartNumber", 34, 8], ["batchNumber", 42, 8], ["lineIndex", 50, 2]],
  "0x0404": node,
  "0x0405": [["lineId", 2, 32]],
  "0x0406": node,
  "0x0407": [["requestNumber", 2, 8], ["queue", 10, 2], ["answer", 12, 2]],
  "0x0408": node,
  "0x0409": [["depositNumber", 2, 8], ["noteLeaf", 10, 32], ["position", 42, 8]],
  "0x040a": node,
  "0x0501": [
    ...signedHead,
    ["rootContract", 36, 20],
    ["generation", 56, 2],
    ["kind", 58, 2],
    ["rootHeight", 60, 8],
    ["parentRootHash", 68, 32],
    ["restartNumber", 100, 8],
    ["ethereumBlockNumber", 108, 8],
    ["ethereumBlockHash", 116, 32],
    ["ethereumBlockTime", 148, 8],
    ["lastSietchBlockNumber", 156, 8],
    ["lastSietchBlockHash", 164, 32],
    ["notesInTree", 196, 8],
    ["noteTreeRoot", 204, 32],
    ["spendLabelTreeRoot", 236, 32],
    ["disputedTreeRoot", 268, 32],
    ["withdrawalLinesRoot", 300, 32],
    ["numberOfLines", 332, 8],
    ["requestAnswersRoot", 340, 32],
    ["lastNormalRequestAnswered", 372, 8],
    ["lastReopenedPlaceAnswered", 380, 8],
    ["highestDepositCovered", 388, 8],
    ["depositTreeRoot", 396, 32],
    ["dataHash", 428, 32],
    ["blobChain", 460, 32],
    ["dataLength", 492, 8],
    ["signingSetHash", 500, 32],
    ["nextSetHash", 532, 32],
  ],
  // numberOfLines and hashOfLines are not in the inputs: the test works them out below.
  "0x0502": [
    ...signedHead,
    ["rootContract", 36, 20],
    ["generation", 56, 2],
    ["restartNumber", 58, 8],
    ["batchNumber", 66, 8],
    ["taggingBlockNumber", 74, 8],
    ["taggingBlockHash", 82, 32],
    ["deadline", 114, 8],
    ["signingSetHash", 122, 32],
    ["numberOfLines", 154, 2],
    ["hashOfLines", 156, 32],
    ["landingPart", 188, 2],
  ],
  // For seats 0 to 19 the leanSPHINCS key, then the SLH-DSA key.
  "0x0503": Array.from({ length: 20 }, (_, seat): Layout => [
    [`leanSphincsKey ${seat}`, 2 + 72 * seat, 40],
    [`slhDsaKey ${seat}`, 42 + 72 * seat, 32],
  ]).flat(),
  "0x0504": [...signedHead, ["rootContract", 36, 20], ["generation", 56, 2], ["newSetHash", 58, 32], ["actionNumber", 90, 8]],
  "0x0505": [
    ...signedHead,
    ["rootContract", 36, 20],
    ["generation", 56, 2],
    ["newGeneration", 58, 2],
    ["newRootContract", 60, 20],
    ["actionNumber", 80, 8],
  ],
  "0x0506": [...signedHead, ["generation", 36, 2], ["restartNumber", 38, 8], ["sietchBlockNumber", 46, 8], ["sietchBlockHash", 54, 32]],
  "0x0507": [...signedHead, ["rootContract", 36, 20], ["generation", 56, 2], ["rootHash", 58, 32]],
  // The fields that all actions share. The own values of each code stand in actionOf.
  "0x0508": [...signedHead, ["contract", 36, 20], ["generation", 56, 2], ["actionCode", 58, 2], ["actionNumber", 60, 8], ["endDate", 68, 8]],
  "0x0509": [...signedHead, ["contract", 36, 20], ["generation", 56, 2], ["actionNumber", 58, 8]],
  // nodeName is not in the inputs: the test works it out below.
  "0x050b": [
    ...signedHead,
    ["rootContract", 36, 20],
    ["generation", 56, 2],
    ["newSetHash", 58, 32],
    ["seat", 90, 2],
    ["nodeName", 92, 32],
    ["votingKeyMlDsa", 124, 2592],
    ["votingKeySlhDsa", 2716, 64],
    ["linkKey", 2780, 2592],
  ],
  "0x050c": [...signedHead, ["feePot", 36, 20], ["generation", 56, 2], ["slhDsaKey", 58, 32], ["payAddress", 90, 20], ["messageNumber", 110, 8]],
  // Nothing but the addresses, 20 bytes each.
  "0x050d": [],
  // The two numbers are not in the inputs: the test counts them below. The additions follow at
  // offset 116 and the removals behind them.
  "0x050e": [
    ...signedHead,
    ["listContract", 36, 20],
    ["updateNumber", 56, 8],
    ["fileDate", 64, 8],
    ["dayMade", 72, 8],
    ["stateHashBefore", 80, 32],
    ["numberOfAdditions", 112, 2],
    ["numberOfRemovals", 114, 2],
  ],
  // Point 3 of ADR-113. Where an input gives the message before it, the test works out its
  // hash below. numberOfKeys is not in a good input: the test counts the keys below, and they
  // follow at offset 89.
  "0x050f": [...reserveHead, ["amount", 88, 12], ["keyRoot", 100, 32], ["spendSecretHash", 132, 32], ["randomness", 164, 32], ["keyIndex", 196, 2]],
  "0x0510": [...reserveHead, ["numberOfKeys", 88, 1]],
  "0x0511": [...reserveHead, ["unitsPerCredit", 88, 12]],
  // noteHash is not in the inputs: the test works it out below.
  "0x0601": [
    ["generation", 2, 2],
    ["depositNumber", 4, 8],
    ["asset", 12, 8],
    ["keyRoot", 20, 32],
    ["spendSecretHash", 52, 32],
    ["randomness", 84, 32],
    ["keyIndex", 116, 2],
    ["amountReceived", 118, 12],
    ["amountCredited", 130, 12],
    ["feeCredits", 142, 8],
    ["version", 150, 1],
    ["highestFeeAccepted", 151, 2],
    ["feeCharged", 153, 2],
    ["ethereumBlockNumber", 155, 8],
    ["ethereumBlockTime", 163, 8],
    ["noteHash", 171, 32],
  ],
  "0x0602": [
    ["generation", 2, 2],
    ["kind", 4, 1],
    ["recordNumber", 5, 8],
    ["asset", 13, 8],
    ["marker", 21, 32],
    ["noteHash", 53, 32],
    ["position", 85, 8],
    ["amount", 93, 12],
    ["alreadyTaken", 105, 12],
    ["owner", 117, 20],
    ["receiver", 137, 20],
    ["sealTime", 157, 8],
    ["revealBlock", 165, 8],
    ["revealTime", 173, 8],
    ["gasDeposit", 181, 12],
    ["rootHash", 193, 32],
  ],
  // Section 8: the header. numberOfRows is not in a good input, and the rows follow at offset 78.
  "0x0701": [
    ["interfaceVersion", 2, 2],
    ["generation", 4, 2],
    ["restartNumber", 6, 8],
    ["rootHeight", 14, 8],
    ["parentRootHash", 22, 32],
    ["firstSietchBlockNumber", 54, 8],
    ["lastSietchBlockNumber", 62, 8],
    ["numberOfRows", 70, 8],
  ],
  // Section 8, "Blob chain": the previous value, then the versioned hash of the blob.
  "0x0702": [["previousValue", 2, 32], ["versionedHash", 34, 32]],
  // Section 11: every body starts with these 38 bytes.
  "0x0801": [["interfaceVersion", 2, 2], ["typeCode", 4, 2], ["generation", 6, 2], ["noteTreeRoot", 8, 32]],
  // Nothing but the two proofs, each behind its length.
  "0x0802": [],
  // Section 13: the hash of the parent block, then the transaction hash.
  "0x0803": [["parentBlockHash", 2, 32], ["transactionHash", 34, 32]],
  "0x0806": [["linkKey", 2, 2592]],
  "0x0901": [["seed", 2, 32], ["generation", 34, 2], ["addressNumber", 36, 8], ["keyIndex", 44, 2]],
  "0x0902": [["seed", 2, 32], ["generation", 34, 2], ["addressNumber", 36, 8]],
  "0x0903": [["payerSecret", 2, 32]],
  // SIE-311 rule 16 gives the fields and their bytes in this order.
  "0xff01": [...signedHead, ["seat", 36, 2], ["keyType", 38, 1], ["publicKey", 39, 32], ["date", 71, 8]],
  "0xff02": [["interfaceVersion", 2, 2], ["kind", 4, 1], ["randomNumber", 5, 32], ["nameAndKeysHash", 37, 32]],
  // nameLength is not in the inputs: the test counts it below. Here the name has no bytes.
  "0xff03": nameAndKeys(0),
};

// Section 9, and point 4 of ADR-113 for 0x001c: the own values of each action code from offset 76,
// and the total of its row.
const actionOf: Record<string, { total: number; own: Layout }> = {
  "0x0001": { total: 84, own: [["lengthInSeconds", 76, 8]] },
  "0x0002": { total: 76, own: [] },
  "0x0003": { total: 84, own: [["holdActionNumber", 76, 8]] },
  "0x0004": { total: 76, own: [] },
  "0x0005": { total: 76, own: [] },
  "0x0006": { total: 76, own: [] },
  "0x0007": { total: 76, own: [] },
  "0x0008": { total: 108, own: [["rootHash", 76, 32]] },
  "0x0009": { total: 92, own: [["currentRestartNumber", 76, 8], ["currentQuickNumber", 84, 8]] },
  "0x000a": { total: 98, own: [["newGeneration", 76, 2], ["newRootContract", 78, 20]] },
  "0x000b": { total: 142, own: [["seat", 76, 2], ["oldKey", 78, 32], ["backupKey", 110, 32]] },
  "0x000c": { total: 144, own: [["firstSeat", 76, 2], ["firstNewKey", 78, 32], ["secondSeat", 110, 2], ["secondNewKey", 112, 32]] },
  "0x000d": { total: 76, own: [] },
  "0x000e": { total: 86, own: [["cancelledActionCode", 76, 2], ["cancelledActionNumber", 78, 8]] },
  "0x000f": { total: 108, own: [["newSetHash", 76, 32]] },
  "0x0010": { total: 76, own: [] },
  "0x0011": { total: 76, own: [] },
  "0x0012": { total: 78, own: [["newFee", 76, 2]] },
  "0x0013": { total: 88, own: [["weiPerCredit", 76, 12]] },
  "0x0014": {
    total: 128,
    own: [["validatorWeiADay", 76, 12], ["watcherWeiADay", 88, 12], ["archiveWeiADay", 100, 12], ["lineEWeiADay", 112, 12], ["paidSeatsMap", 124, 4]],
  },
  "0x0015": { total: 96, own: [["address", 76, 20]] },
  "0x0016": { total: 128, own: [["token", 76, 20], ["tokenAmount", 96, 32]] },
  "0x0017": { total: 96, own: [["address", 76, 20]] },
  "0x0019": { total: 97, own: [["place", 76, 1], ["newAddress", 77, 20]] },
  "0x001a": { total: 104, own: [["address", 76, 20], ["updateNumber", 96, 8]] },
  "0x001b": { total: 128, own: [["newOracleContract", 76, 20], ["codeHash", 96, 32]] },
  "0x001c": { total: 88, own: [["newCap", 76, 12]] },
};
const actionCodes = Object.keys(actionOf);

// Section 9 and point 4 of ADR-113: twelve codes work at once, and 0x000e can name only a vote
// with one of the other fifteen, which mark their number.
const codesThatWait = ["0x0005", "0x0007", "0x000a", "0x000b", "0x000c", "0x000d", "0x000f", "0x0012", "0x0014", "0x0015", "0x0016", "0x0017", "0x0019", "0x001b", "0x001c"];

// Bytes read from SHAKE256. Every other label of this round is Keccak-256.
const shakeOutput: Record<string, number> = { "0x0901": 32, "0x0902": 32, "0x0903": 34 };

// The labels whose 40 signed bytes stand in the output, from sections 3, 4 and 9, from point 3
// of ADR-113 for the three messages of a reserve and from the README for 0xff01. Nobody signs a
// first list 0x050d or the name and keys 0xff03.
const signedLabels = ["0x0501", "0x0502", "0x0504", "0x0505", "0x0506", "0x0507", "0x0508", "0x0509", "0x050b", "0x050c", "0x050e", ...reserveLabels, "0xff01", "0xff02"];

// Number fields with a refusal reason of their own: the amounts, a deposit number and a position
// in the note tree. Any other number must fit its field. Section 0 point 4: an amount has 12
// bytes, so the gas deposit of a record and the wei and the cap of an action are amounts too.
const amounts = [
  "amount",
  "share",
  "quickFee",
  "payoutTip",
  "amountReceived",
  "amountCredited",
  "alreadyTaken",
  "gasDeposit",
  "weiPerCredit",
  "validatorWeiADay",
  "watcherWeiADay",
  "archiveWeiADay",
  "lineEWeiADay",
  "newCap",
];
const numbersWithReason = [...amounts, "depositNumber", "position"];

// Numbers that the ADR holds below what their field could take, with no refusal reason, by
// label: the landing part of section 4, the notes in the tree of section 3, and from section 9
// the seat of a key record, the place of action 0x0019 and the two days of a list update, which
// 86,400 divides. Another seat and another updateNumber have no such limit. One above stops the
// program. Point 3 of ADR-113: a reserve number is below 2^15, the sequence number 2^32 is
// refused, and only reserve 0 may send a fee rate.
const lastDay = ((2n ** 64n - 1n) / 86400n) * 86400n;
const ofAReserve = { reserve: 2n ** 15n - 1n, sequenceNumber: 2n ** 32n - 1n };
const highestOf: Record<string, Record<string, bigint>> = {
  "0x0501": { notesInTree: 2n ** 34n },
  "0x0502": { landingPart: 10000n },
  "0x0508": { place: 4n },
  "0x050b": { seat: 19n },
  "0x050e": { fileDate: lastDay, dayMade: lastDay },
  "0x050f": ofAReserve,
  "0x0510": ofAReserve,
  "0x0511": { ...ofAReserve, reserve: 0n },
};

// The codes and the note version that sections 2, 3, 6, 7 and 9 of the interface ADR name, and
// the key type of SIE-311 rule 3, by label: kind is another field in 0x0401, in 0x0501, in
// 0x0602 and in 0xff02. A number that fits the field and is not among them is refused with the
// reason.
const unknownCode = (...known: string[]) => ({ known, reason: "unknown-code" });
const noteVersion = { known: ["1"], reason: "version" };
const codesOf: Record<string, Record<string, { known: string[]; reason: string }>> = {
  "0x0101": { version: noteVersion },
  "0x0401": { kind: unknownCode("1", "2", "3") },
  "0x0407": { queue: unknownCode("1", "2"), answer: unknownCode("1", "2") },
  "0x0501": { kind: unknownCode("1", "2", "3", "4") },
  "0x0601": { version: noteVersion },
  "0x0602": { kind: unknownCode("1", "2") },
  "0xff01": { keyType: unknownCode("1", "2") },
  "0xff02": { kind: unknownCode("1", "2", "3", "4", "5") },
};

// Section 5: at most two significant digits in the decimal number.
const twoDigits = (value: string): boolean => value.replace(/0+$/, "").length <= 2;
const feeAndTip = ["quickFee", "payoutTip"];

// The reason that the ADR gives for one value of one field, where the value has the bytes of its
// field. Section 0 point 7: the interface version is 0x0100.
function reasonOf(label: string, name: string, value: string): string | undefined {
  const code = codesOf[label]?.[name];
  if (code !== undefined) return code.known.includes(value) ? undefined : code.reason;
  if (name === "interfaceVersion") return value === "0x0100" ? undefined : "version";
  if (["0x0301", "0x0302"].includes(label) && feeAndTip.includes(name)) return twoDigits(value) ? undefined : "digits";
  return undefined;
}

type Tree = { levels: number; place: string; pathBytes?: number; leafLabel?: string };
const treeOf: Record<string, Tree> = {
  "0x0104": { levels: 17, place: "position", pathBytes: 1632 },
  "0x0202": { levels: 8, place: "position", pathBytes: 768 },
  "0x0402": { levels: 128, place: "key" },
  "0x0404": { levels: 128, place: "key" },
  "0x0406": { levels: 11, place: "position", pathBytes: 1056 },
  "0x0408": { levels: 7, place: "position", pathBytes: 672, leafLabel: "0x0407" },
  "0x040a": { levels: 16, place: "depositNumber", pathBytes: 1536, leafLabel: "0x0409" },
};

// The values of a layout by its names, where they are not the fields of the input as given.
function valuesOf(label: string, input: Fields): Fields {
  if (label === "0x0107") {
    const [lowerMarker, higherMarker] = [input.firstMarker, input.secondMarker].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
    return { lowerMarker, higherMarker };
  }
  // Section 4: the number of the lines, and the hash 0x0303 of all of them.
  if (label === "0x0502") {
    const hashOfLines = hex(keccak256(expectedBytes("0x0303", { lines: input.lines })));
    return { ...input, numberOfLines: String(input.lines.length), hashOfLines };
  }
  if (label === "0x0503") {
    const keys = input.seats.flatMap((seat: Fields, i: number) => [[`leanSphincsKey ${i}`, seat.leanSphincsKey], [`slhDsaKey ${i}`, seat.slhDsaKey]]);
    return Object.fromEntries(keys);
  }
  // SIE-258 rule 5: the note of a deposit holds the amount credited, the credits and the note version.
  if (label === "0x0601") {
    const { keyRoot, spendSecretHash, randomness, keyIndex, amountCredited: amount, asset, feeCredits, version } = input;
    const note = { keyRoot, spendSecretHash, randomness, keyIndex, amount, asset, feeCredits, version };
    return { ...input, noteHash: hex(keccak256(expectedBytes("0x0101", note))) };
  }
  // Section 9: the node name is Keccak-256 of label 0x0806 and the link key.
  if (label === "0x050b") {
    return { ...input, nodeName: hex(keccak256(Uint8Array.from(Buffer.concat([fromHex("0x0806"), fromHex(input.linkKey)])))) };
  }
  if (label === "0x050d") return namedAddresses("address", input.addresses);
  if (label === "0x050e") {
    const numbers = { numberOfAdditions: String(input.additions.length), numberOfRemovals: String(input.removals.length) };
    return { ...input, ...numbers, ...namedAddresses("addition", input.additions), ...namedAddresses("removal", input.removals) };
  }
  if (label === "0xff03") return { ...input, nameLength: String(bytesOf(input.networkName)) };
  // Section 8: a chain starts with 32 zero bytes, and each blob in the order given is one step on
  // the value before it. The README: the bytes of a chain are those of its last step.
  if (label === "0x0702" && input.blobs !== undefined) {
    let previousValue = hex(zero);
    for (const { versionedHash } of input.blobs.slice(0, -1)) previousValue = hex(keccak256(expectedBytes(label, { previousValue, versionedHash })));
    return { previousValue, versionedHash: input.blobs.at(-1).versionedHash };
  }
  // Point 3 of ADR-113: the hash of the message before it is Keccak-256 of that whole message,
  // from its label to its last own value. The number of keys stands before the keys.
  if (reserveLabels.includes(label)) {
    const { messageBefore, newKeys, ...values } = input;
    if (messageBefore !== undefined) {
      const { messageLabel, ...message } = messageBefore;
      values.previousMessageHash = hex(keccak256(expectedBytes(messageLabel, message)));
    }
    if (label === "0x0510") Object.assign(values, { numberOfKeys: String(newKeys.length) }, namedKeys(newKeys));
    return values;
  }
  return input;
}

const bytesOf = (text: string): number => (text.length - 2) / 2;
const namedAddresses = (what: string, list: Fields[]): Fields => Object.fromEntries(list.map((entry, i) => [`${what} ${i}`, entry.address]));
const addressesAt = (what: string, offset: number, count: number): Layout =>
  Array.from({ length: count }, (_, i): Layout[number] => [`${what} ${i}`, offset + 20 * i, 20]);
const namedKeys = (list: Fields[]): Fields => Object.fromEntries(list.map((entry, i) => [`key ${i}`, entry.key]));

// The layout of one input. An action has the shared fields and the own values of its code, a list
// has its addresses behind the fixed fields, and the name of 0xff03 moves what stands behind it.
function layoutFor(label: string, input: Fields): Layout {
  if (label === "0x0508") return [...layoutOf[label], ...actionOf[input.actionCode].own];
  if (label === "0x050d") return addressesAt("address", 2, input.addresses.length);
  if (label === "0x050e") {
    const additions = input.additions.length;
    return [...layoutOf[label], ...addressesAt("addition", 116, additions), ...addressesAt("removal", 116 + 20 * additions, input.removals.length)];
  }
  if (label === "0x0510") return [...layoutOf[label], ...input.newKeys.map((_: Fields, i: number): Layout[number] => [`key ${i}`, 89 + 32 * i, 32])];
  if (label === "0xff03") return nameAndKeys(bytesOf(input.networkName));
  return layoutOf[label];
}

// Bytes with the label of one input. Section 1: 2 + 162 per line, 76 + own values, 2 + 20 per
// address, 116 + 20 per address and 5,343 + network name. Point 2 of ADR-113: 89 + 32 per key.
function lengthFor(label: string, input: Fields): number {
  if (label === "0x0303") return 2 + 162 * input.lines.length;
  if (label === "0x0508") return actionOf[input.actionCode].total;
  if (label === "0x050d") return 2 + 20 * input.addresses.length;
  if (label === "0x050e") return 116 + 20 * (input.additions.length + input.removals.length);
  if (label === "0x0510") return 89 + 32 * input.newKeys.length;
  if (label === "0xff03") return 5343 + bytesOf(input.networkName);
  return lengthOf[label]!;
}

function expectedBytes(label: string, input: Fields): Uint8Array {
  // Section 1: the label, then every line with its own label.
  if (label === "0x0303") {
    return Uint8Array.from(Buffer.concat([fromHex(label), ...input.lines.map((line: Fields) => expectedBytes("0x0302", line))]));
  }
  const bytes = new Uint8Array(lengthFor(label, input));
  bytes.set(fromHex(label), 0);
  const values = valuesOf(label, input);
  let end = 2;
  for (const [name, offset, width] of layoutFor(label, input)) {
    const value: string = values[name];
    const part = fromHex(value.startsWith("0x") ? value : "0x" + BigInt(value).toString(16).padStart(2 * width, "0"));
    assert.equal(part.length, width, `${label}: ${name} has the bytes of its field`);
    assert.equal(offset, end, `${label}: ${name} follows the field before it`);
    bytes.set(part, offset);
    end += width;
  }
  assert.equal(end, bytes.length, `${label}: the fields fill the length`);
  return bytes;
}

const expectedResult = (label: string, bytes: Uint8Array): Uint8Array =>
  label in shakeOutput ? shake256(bytes, shakeOutput[label]) : keccak256(bytes);

// Section 9: ASCII SIETCH (6), the label of the message (2), Keccak-256 of the full message (32).
const expectedSigned = (label: string, result: Uint8Array): string => "0x534945544348" + label.slice(2) + hex(result).slice(2);

// A path by key, typed from ADR-112: sibling n has its bit in byte 47 - floor(n / 8) of the map,
// with the value 2^(n mod 8), and the siblings whose bits are set follow the map in rising order.
function pathByKey(siblings: Uint8Array[], sent: boolean[]): Uint8Array {
  const map = new Uint8Array(48);
  for (const [n, bit] of sent.entries()) {
    if (bit) map[47 - Math.floor(n / 8)] |= 2 ** (n % 8);
  }
  return Uint8Array.from(Buffer.concat([map, ...siblings.filter((_, n) => sent[n])]));
}

const notZero = (siblings: Uint8Array[]): boolean[] => siblings.map((sibling) => !isZero(sibling));

type Expected = { bytes?: Uint8Array; result: Uint8Array; path?: Uint8Array; siblings?: Uint8Array[] };

// The tree from the leaves up, one level at a time.
function expectedTree(label: string, input: Fields): Expected {
  const tree = treeOf[label];
  let level = new Map<bigint, Uint8Array>();
  for (const leaf of input.leaves) {
    const value = leaf.leaf === undefined ? keccak256(expectedBytes(tree.leafLabel!, leaf)) : fromHex(leaf.leaf);
    level.set(BigInt(leaf[tree.place]), value);
  }
  const levels = [level];
  let bytes: Uint8Array | undefined;
  for (let l = 1; l <= tree.levels; l++) {
    const above = new Map<bigint, Uint8Array>();
    bytes = undefined;
    for (const parent of new Set([...level.keys()].map((index) => index / 4n))) {
      const four = [0n, 1n, 2n, 3n].map((child) => level.get(4n * parent + child) ?? zero);
      if (four.every(isZero)) continue;
      bytes = Uint8Array.from(Buffer.concat([fromHex(label), ...four]));
      above.set(parent, keccak256(bytes));
    }
    for (const listed of input.nodes ?? []) {
      if (Number(listed.level) === l) above.set(BigInt(listed.index), fromHex(listed.node));
    }
    levels.push(above);
    level = above;
  }
  const result = level.get(0n) ?? zero;
  if (input.pathOf === undefined) return { bytes, result };
  const siblings: Uint8Array[] = [];
  for (let l = 0; l < tree.levels; l++) {
    const own = BigInt(input.pathOf[tree.place]) / 4n ** BigInt(l);
    for (const child of [0n, 1n, 2n, 3n]) {
      const index = own - (own % 4n) + child;
      if (index !== own) siblings.push(levels[l].get(index) ?? zero);
    }
  }
  const path = tree.place === "key" ? pathByKey(siblings, notZero(siblings)) : Uint8Array.from(Buffer.concat(siblings));
  return { bytes, result, path, siblings };
}

function checkHashed(c: Worked): void {
  const bytes = expectedBytes(c.label, c.input);
  const result = expectedResult(c.label, bytes);
  assert.ok(c.bytes === hex(bytes), `${c.id}: bytes`);
  assert.ok(c.result === hex(result), `${c.id}: result`);
  if (c.label === "0x0903") assert.ok(c.keyIndex === String(result[0] * 256 + result[1]), `${c.id}: keyIndex`);
  const signed = signedLabels.includes(c.label);
  if (signed) assert.ok(c.signed === expectedSigned(c.label, result), `${c.id}: signed`);
  const after = [...(c.label === "0x0903" ? ["keyIndex"] : []), ...(signed ? ["signed"] : [])];
  assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "result", ...after], c.id);
}

function checkTree(c: Worked): void {
  const expected = expectedTree(c.label, c.input);
  if (expected.path && treeOf[c.label].place === "key") {
    const shown = fromHex(c.path ?? "0x");
    const setBits = [...shown.subarray(0, 48)].reduce((sum, byte) => sum + byte.toString(2).replaceAll("0", "").length, 0);
    assert.ok(shown.length === 48 + 32 * setBits, `${c.id}: the path has 48 bytes and 32 for each set bit`);
  } else if (expected.path) assert.equal(expected.path.length, treeOf[c.label].pathBytes, `${c.id}: length of the path`);
  assert.ok(c.bytes === (expected.bytes && hex(expected.bytes)), `${c.id}: bytes`);
  assert.ok(c.result === hex(expected.result), `${c.id}: result`);
  assert.ok(c.path === (expected.path && hex(expected.path)), `${c.id}: path`);
  assert.deepEqual(
    Object.keys(c),
    ["id", "label", "input", ...(expected.bytes ? ["bytes"] : []), "result", ...(expected.path ? ["path"] : [])],
    c.id,
  );
}

// One node whose four children are all zero. By the empty rule it is 32 zero bytes, and nothing is hashed.
const isEmptyNode = (c: Case): boolean => treeOf[c.label] !== undefined && node.every(([name]) => c.input[name] === hex(zero));

function checkEmptyNode(c: Worked): void {
  assert.deepEqual(Object.keys(c), ["id", "label", "input", "result"], c.id);
  assert.ok(c.result === hex(zero), `${c.id}: result`);
}

const check = (c: Worked): void => (c.input.leaves === undefined ? checkHashed(c) : checkTree(c));

// The README, "Messages of a SIETCH reserve", and SIE-556: which of the two kinds of ADR-113
// each reason of a reserve message is. A message whose bytes run out or are left over cannot be
// decoded. Any other mistake leaves it decoded and invalid.
const failureOf: Record<string, string> = { length: "undecodable", version: "invalid", "previous-hash": "invalid" };

// A refused case has its reason and nothing else behind the input. A refused message of a
// reserve also says, behind the reason, which of the two kinds it is.
function checkRefused(c: Worked, reason: string): void {
  assert.equal(c.refused, reason, c.id);
  if (!reserveLabels.includes(c.label)) {
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "refused"], c.id);
    return;
  }
  assert.ok(Object.hasOwn(failureOf, reason), `${c.id}: ${reason} is a reason of a reserve message`);
  assert.equal(c.failure, failureOf[reason], c.id);
  assert.deepEqual(Object.keys(c), ["id", "label", "input", "refused", "failure"], c.id);
}

// ---- Events, the sanctions question and three calls: what the test expects, typed from
// section 10 of the interface ADR, apart from the program's table. SIE-232 rule 10 and the README
// say how a fault is named and which reason it has.

const tenNames = ["Deposited", "RootRejected", "RootVoided", "RootDelayed", "PayoutRefused", "ExitEntry", "isSanctioned", "refundDeposit", "payExit", "collectDepositFee"];
const isName = (label: string): boolean => tenNames.includes(label);
// The four events of ADR-118. Their layouts and their tests stand apart from those of the ten names.
const fourNames = ["RootLanded", "RootConfirmed", "VotePassed", "BackupSwitched"];
// The seven events of ADR-119, which stand apart in the same way.
const sevenNames = ["QuickLanded", "Paid", "ForcedRevealed", "ExitRevealed", "RequestReopened", "ValidatorChangeScheduled", "ClosingStarted"];
// The eleven events of ADR-122, which stand apart in the same way.
const elevenNames = ["DataPosted", "RootFinished", "QuickRejected", "PaymentFailed", "Sealed", "KeyTakenOver", "VoteEnded", "ExitOpened", "PayAddressSet", "ListCreated", "ListUpdated"];
const isAnyName = (label: string): boolean => isName(label) || fourNames.includes(label) || sevenNames.includes(label) || elevenNames.includes(label);

// The first topic of an event is Keccak-256 of its name and the types of its values, as the ADR
// declares them. No value is indexed, so an event has no other topic.
const eventText: Record<string, string> = {
  Deposited: "Deposited(bytes,address)",
  RootRejected: "RootRejected(bytes32,uint64)",
  RootVoided: "RootVoided(bytes32,uint64)",
  RootDelayed: "RootDelayed(bytes32,uint8,uint8)",
  PayoutRefused: "PayoutRefused(uint8,bytes32,bytes32,address)",
  ExitEntry: "ExitEntry(bytes32,uint8,bytes32,uint96,uint64,uint64,address,address,uint64,bytes32,bytes32,bytes32,bytes32,uint8)",
};
// The question starts with the first 4 bytes of Keccak-256 of this text.
const questionText = "isSanctioned(address)";
const ascii = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, "ascii"));

// One value of a name: the field of the input or what else stands there, the offset at which it
// starts with its padding, the zero bytes in front of it and its own bytes. A value named by a
// label number is the line or the record of that label, with the label in front.
type Place = [name: string, offset: number, zeros: number, bytes: number];
type NameLayout = { total: number; places: Place[] };
const rootAndRestart: NameLayout = { total: 64, places: [["rootHash", 0, 0, 32], ["restartNumber", 32, 24, 8]] };
const nameLayouts: Record<string, NameLayout> = {
  // Where the record starts and its length are numbers of 32 bytes. 21 zero bytes end the data.
  Deposited: {
    total: 320,
    places: [["start of the record", 0, 0, 32], ["caller", 32, 12, 20], ["length of the record", 64, 0, 32], ["0x0601", 96, 0, 203], ["", 299, 21, 0]],
  },
  RootRejected: rootAndRestart,
  RootVoided: rootAndRestart,
  RootDelayed: { total: 96, places: [["rootHash", 0, 0, 32], ["ownerSeats", 32, 31, 1], ["watcherSeats", 64, 31, 1]] },
  PayoutRefused: { total: 128, places: [["route", 0, 31, 1], ["marker", 32, 0, 32], ["lineId", 64, 0, 32], ["receiver", 96, 12, 20]] },
  ExitEntry: {
    total: 448,
    places: [
      ["marker", 0, 0, 32],
      ["entryKind", 32, 31, 1],
      ["payHash", 64, 0, 32],
      ["amount", 96, 20, 12],
      ["age", 128, 24, 8],
      ["filedAt", 160, 24, 8],
      ["owner", 192, 12, 20],
      ["receiver", 224, 12, 20],
      ["withdrawalAge", 256, 24, 8],
      ["oldMarker1", 288, 0, 32],
      ["oldSpend1", 320, 0, 32],
      ["oldMarker2", 352, 0, 32],
      ["oldSpend2", 384, 0, 32],
      ["vault", 416, 31, 1],
    ],
  },
  isSanctioned: { total: 36, places: [["selector", 0, 0, 4], ["address", 4, 12, 20]] },
  refundDeposit: {
    total: 1055,
    places: [["0x0601", 0, 0, 203], ["oneTimeKey", 203, 0, 32], ["salt", 235, 0, 32], ["keyPath", 267, 0, 768], ["receiver", 1035, 0, 20]],
  },
  collectDepositFee: { total: 203, places: [["0x0601", 0, 0, 203]] },
};
// "What payExit takes": the marker, then a line, a record 0x0602 or a deposit record, by the kind
// of the exit entry. The kind itself is no part of the bytes.
const afterTheMarker = (label: string, total: number): NameLayout => ({ total, places: [["marker", 0, 0, 32], [label, 32, 0, total - 32]] });
const payExitLayouts: Record<string, NameLayout> = {
  "2": afterTheMarker("0x0302", 194),
  "3": afterTheMarker("0x0302", 194),
  "4": afterTheMarker("0x0602", 257),
  "5": afterTheMarker("0x0602", 257),
  "6": afterTheMarker("0x0601", 235),
};
const payExitKinds = Object.keys(payExitLayouts);
const nameLayoutOf = (label: string, input: Fields): NameLayout => (label === "payExit" ? payExitLayouts[input.entryKind] : nameLayouts[label]);

// The offsets of the zero bytes that stand in front of a value or end the data.
const paddingOf = (layout: NameLayout): number[] => layout.places.flatMap(([, offset, zeros]) => Array.from({ length: zeros }, (_, i) => offset + i));
// The four events of which SIE-232 rule 10 asks a published case for each padded value.
const fourEvents = ["RootRejected", "RootVoided", "RootDelayed", "ExitEntry"];

// Point 2 of ADR-117, typed apart from the program's table: what a strict reader finds fixed in
// the six events and the question. A row has the first and the last byte of a range, the reason
// for another value there, what the range may hold, read as one big-endian number, and a value
// for its first and one for its last byte that breaks the row in the good cases of the inputs.
// A row without `holds` is zero bytes. A row with `kind` counts for an exit entry of that kind
// alone, which is byte 63 of the data. Byte 95 of Deposited stands before the zero bytes in
// front of it: the second comment of 31 December 2026 on SIE-574 has it read first, so data
// with both wrong is refused as a length.
type FixedRow = { from: number; to: number; reason: string; holds?: (value: bigint) => boolean; wrong: [first: number, last: number]; kind?: number };
const zeroRow = (from: number, to: number): FixedRow => ({ from, to, reason: "padding", wrong: [0x01, 0xff] });
const fixedOf: Record<string, FixedRow[]> = {
  Deposited: [
    { from: 0, to: 31, reason: "padding", holds: (value) => value === 64n, wrong: [0x01, 0x60] },
    zeroRow(32, 43),
    { from: 95, to: 95, reason: "length", holds: (value) => value === 203n, wrong: [202, 204] },
    zeroRow(64, 94),
    { from: 96, to: 97, reason: "unknown-code", holds: (value) => value === 0x0601n, wrong: [0x07, 0x02] },
    { from: 100, to: 107, reason: "deposit-number", holds: (value) => value >= 1n && value <= 4294967295n, wrong: [0x01, 0x00] },
    { from: 246, to: 246, reason: "version", holds: (value) => value === 1n, wrong: [0x00, 0x02] },
    zeroRow(299, 319),
  ],
  RootRejected: [zeroRow(32, 55)],
  RootVoided: [zeroRow(32, 55)],
  RootDelayed: [zeroRow(32, 62), zeroRow(64, 94)],
  PayoutRefused: [zeroRow(0, 30), { from: 31, to: 31, reason: "unknown-code", holds: (value) => value >= 1n && value <= 6n, wrong: [0x00, 0x07] }, zeroRow(96, 107)],
  ExitEntry: [
    zeroRow(32, 62),
    { from: 63, to: 63, reason: "unknown-code", holds: (value) => value === 0n || (value >= 2n && value <= 6n), wrong: [0x01, 0x07] },
    zeroRow(96, 115),
    zeroRow(128, 151),
    zeroRow(160, 183),
    zeroRow(192, 203),
    zeroRow(224, 235),
    zeroRow(256, 279),
    { ...zeroRow(320, 343), kind: 4 },
    zeroRow(416, 446),
  ],
  isSanctioned: [{ from: 0, to: 3, reason: "unknown-code", holds: (value) => value === 0xdf592f7dn, wrong: [0x01, 0x01] }, zeroRow(4, 15)],
};
const strictNames = Object.keys(fixedOf);
// The rows that count for these bytes.
const rowsFor = (label: string, bytes: Uint8Array): FixedRow[] => (fixedOf[label] ?? []).filter((row) => row.kind === undefined || row.kind === bytes[63]);
const rowAt = (label: string, bytes: Uint8Array, at: number): FixedRow | undefined => rowsFor(label, bytes).find(({ from, to }) => at >= from && at <= to);
// The reason for which the ADR refuses the bytes of a name, or undefined where it takes them:
// another length, and then the first row that the bytes break. A call has its length alone.
function tableSays(label: string, input: Fields, bytes: Uint8Array): string | undefined {
  if (bytes.length !== nameLayoutOf(label, input).total) return "length";
  return rowsFor(label, bytes).find(({ from, to, holds = (value) => value === 0n }) => !holds(BigInt(hex(bytes.subarray(from, to + 1)))))?.reason;
}

// The four fields that name a fault.
const faultFields = ["extraBytes", "missingBytes", "recordLength", "changedByte"];
const withoutFault = (input: Fields): Fields => Object.fromEntries(Object.entries(input).filter(([name]) => !faultFields.includes(name)));

// The good bytes of a name, from the fields of its input without a fault.
function expectedOfName(label: string, input: Fields): Uint8Array {
  const { total, places } = nameLayoutOf(label, input);
  const fixed: Fields = { "start of the record": "64", "length of the record": "203", selector: hex(keccak256(ascii(questionText)).subarray(0, 4)) };
  const bytes = new Uint8Array(total);
  let end = 0;
  for (const [name, offset, zeros, width] of places) {
    assert.equal(offset, end, `${label}: ${name} follows the value before it`);
    end = offset + zeros + width;
    if (width === 0) continue;
    const value: string = name.startsWith("0x") ? hex(expectedBytes(name, input)) : (fixed[name] ?? input[name]);
    const part = fromHex(value.startsWith("0x") ? value : "0x" + BigInt(value).toString(16).padStart(2 * width, "0"));
    assert.equal(part.length, width, `${label}: ${name} has the bytes of its value`);
    bytes.set(part, offset + zeros);
  }
  assert.equal(end, total, `${label}: the values fill the length`);
  return bytes;
}

// The good bytes with the one fault that a field of the input names.
function withFault(good: Uint8Array, input: Fields): Uint8Array {
  if (input.extraBytes !== undefined) return Uint8Array.from(Buffer.concat([good, fromHex(input.extraBytes)]));
  if (input.missingBytes !== undefined) return good.slice(0, good.length - Number(input.missingBytes));
  const faulty = Uint8Array.from(good);
  // The length of the record is the number in the 32 bytes at offset 64 of Deposited.
  if (input.recordLength !== undefined) faulty.set(fromHex("0x" + BigInt(input.recordLength).toString(16).padStart(64, "0")), 64);
  if (input.changedByte !== undefined) faulty[Number(input.changedByte.offset)] = Number(input.changedByte.value);
  return faulty;
}

// A case of a name. Good: the bytes of its layout, and the topic if it is an event. With a fault:
// those bytes with the fault, and the reason that the ADR's table gives for them. A missing or
// an added byte is a wrong length there, as the README has it for its two fields.
function checkName(c: Worked): void {
  const faults = faultFields.filter((name) => Object.hasOwn(c.input, name));
  const good = expectedOfName(c.label, withoutFault(c.input));
  if (faults.length === 0) {
    const text = eventText[c.label];
    assert.ok(c.bytes === hex(good), `${c.id}: bytes`);
    if (text !== undefined) assert.ok(c.topic === hex(keccak256(ascii(text))), `${c.id}: topic`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", ...(text === undefined ? [] : ["topic"])], c.id);
    return;
  }
  assert.equal(faults.length, 1, `${c.id}: one fault`);
  const faulty = withFault(good, c.input);
  assert.ok(hex(faulty) !== hex(good), `${c.id}: the fault changes the bytes`);
  assert.ok(c.bytes === hex(faulty), `${c.id}: the bytes with the fault`);
  const reason = tableSays(c.label, c.input, faulty);
  assert.notEqual(reason, undefined, `${c.id}: the table refuses the bytes with the fault`);
  if (faults[0] === "extraBytes" || faults[0] === "missingBytes") assert.equal(reason, "length", c.id);
  // SIE-574: a length of the record with 203 in its last byte has its fault in the zero bytes.
  if (faults[0] === "recordLength") assert.equal(reason, BigInt(c.input.recordLength) % 256n === 203n ? "padding" : "length", c.id);
  assert.equal(c.refused, reason, c.id);
  assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "refused"], c.id);
}

// ---- Running the program.

type Ran = { status: number | null; stdout: string; stderr: string; written: string[]; text: string };

function runIn(folder: string, args: string[], program = here): Ran {
  mkdirSync(join(folder, "written"));
  const output = join(folder, "written", "output.json");
  const ran = spawnSync(process.execPath, [join(program, "main.ts"), output, ...args], { encoding: "utf8" });
  const written = readdirSync(join(folder, "written"));
  const text = written.length > 0 ? readFileSync(output, "utf8") : "";
  return { status: ran.status, stdout: ran.stdout, stderr: ran.stderr, written, text };
}

function temporaryFolder(t: TestContext): string {
  const folder = mkdtempSync(join(tmpdir(), "vectors-b-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  return folder;
}

// A run on a folder that holds these two files. A file given as undefined is left out.
function runWith(t: TestContext, files: { labels?: string; inputs?: string }): Ran {
  const folder = temporaryFolder(t);
  if (files.labels !== undefined) writeFileSync(join(folder, "labels.json"), files.labels);
  if (files.inputs !== undefined) writeFileSync(join(folder, "inputs.json"), files.inputs);
  return runIn(folder, [folder]);
}

const runOn = (t: TestContext, cases: unknown, labelsFile = labelsText): Ran =>
  runWith(t, { labels: labelsFile, inputs: JSON.stringify({ interfaceVersion: "0x0100", cases }) });

const stops = (ran: Ran, message: string): void =>
  assert.deepEqual([ran.status, ran.stderr, ran.written], [1, `${message}\n`, []]);

function workedOut(t: TestContext, cases: Case[]): Worked[] {
  const ran = runOn(t, cases);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [0, "", ["output.json"]]);
  return JSON.parse(ran.text).cases;
}

// Good cases that the test makes itself, for what the inputs have no case for.
const made: Case[] = [];

// A case of the inputs, or one made here, with nothing but its id, label and input.
function plain(id: string): Case {
  const found = given.cases.find((c) => c.id === id) ?? made.find((c) => c.id === id);
  assert.ok(found, `${id} is in the inputs or made here`);
  return { id, label: found.label, input: structuredClone(found.input) };
}

function changed(id: string, what: string, change: (c: Case) => void): Case {
  const c = plain(id);
  c.id = `${id}, ${what}`;
  change(c);
  return c;
}

const otherLastDigit = (text: string): string => text.slice(0, -1) + (parseInt(text.slice(-1), 16) ^ 1).toString(16);
const oneMore = (text: string): string => String(BigInt(text) + 1n);
// Another number that the ADR allows: one more, the next day for a day of a list update, and 0
// where the field already holds its highest.
function otherNumber(label: string, name: string, text: string): string {
  const highest = highestOf[label]?.[name];
  if (highest === lastDay) return String(BigInt(text) + 86400n);
  return highest !== undefined && BigInt(text) >= highest ? "0" : oneMore(text);
}
const bytes32 = (byte: string): string => "0x" + byte.repeat(32);
const colour = (fields: Fields): void => {
  fields.colour = "1";
};

const good = given.cases.filter((c) => c.refused === undefined);
const firstGood = (label: string, tree: boolean): Case => {
  const found = good.find((c) => c.label === label && (c.input.leaves !== undefined) === tree && (!tree || c.input.leaves.length > 0));
  assert.ok(found, `inputs.json has a good ${tree ? "tree" : "case"} of ${label}`);
  return plain(found.id);
};
const firstAction = (code: string): Case => {
  const found = good.find((c) => c.label === "0x0508" && c.input.actionCode === code);
  assert.ok(found, `the inputs have a good action ${code}`);
  return plain(found.id);
};
// One good case for each layout: the first of each label, and of an action the first of each code.
const firstOfEachLayout = (labels = Object.keys(lengthOf).filter((label) => !inTransactionsTest.includes(label))): Case[] =>
  labels.flatMap((label) => (label === "0x0508" ? actionCodes.map(firstAction) : [firstGood(label, false)]));
// The label of a case, and for an action its code too.
const layoutName = (c: Case): string => (c.label === "0x0508" ? `${c.label} ${c.input.actionCode}` : c.label);

// The run on the cases of both files, merged into a folder of their own that is the second argument.
const ownFolder = mkdtempSync(join(tmpdir(), "vectors-b-"));
after(() => rmSync(ownFolder, { recursive: true, force: true }));
writeFileSync(join(ownFolder, "labels.json"), labelsText);
writeFileSync(join(ownFolder, "inputs.json"), JSON.stringify({ interfaceVersion: "0x0100", cases: given.cases }));
const own = runIn(ownFolder, [ownFolder]);
const ownCases: Worked[] = own.text === "" ? [] : JSON.parse(own.text).cases;

// ---- The tables.

test("the test's own layouts fill each length of this round and cover every label in the inputs", () => {
  assert.deepEqual(Object.keys(layoutOf), Object.keys(lengthOf));
  for (const [label, layout] of Object.entries(layoutOf)) {
    let offset = 2;
    for (const [name, at, width] of layout) {
      assert.equal(at, offset, `${label}: ${name}`);
      offset += width;
    }
    // Nine labels have no single length: what follows their fixed bytes is not in this table.
    assert.equal(offset, lengthOf[label] ?? fixedBytes[label], label);
  }
  assert.deepEqual(Object.keys(lengthOf).filter((label) => lengthOf[label] === null), ["0x0303", "0x0508", "0x050d", "0x050e", "0x0510", "0x0701", "0x0801", "0x0802", "0xff03"]);
  assert.deepEqual(Object.keys(fixedBytes), ["0x0303", "0x0508", "0x050d", "0x050e", "0x0510", "0x0701", "0x0801", "0x0802", "0xff03"]);
  const inInputs = [...new Set(given.cases.map((c) => c.label))].sort();
  assert.deepEqual(inInputs.filter((label) => !isAnyName(label)), Object.keys(lengthOf).sort());
  assert.deepEqual(inInputs.filter(isName), [...tenNames].sort());
  assert.deepEqual(inInputs.filter((label) => fourNames.includes(label)), [...fourNames].sort());
  assert.deepEqual(inInputs.filter((label) => sevenNames.includes(label)), [...sevenNames].sort());
  assert.deepEqual(inInputs.filter((label) => elevenNames.includes(label)), [...elevenNames].sort());
  for (const label of Object.keys(treeOf)) assert.equal(layoutOf[label], node, label);
});

test("the test's own rows are those of the 27 action codes, and each fills its total from offset 76", () => {
  // Point 4 of ADR-113: 0x0001 to 0x0017 and 0x0019 to 0x001c. 0x0018 stays retired.
  const numbers = Array.from({ length: 0x1c }, (_, i) => i + 1).filter((number) => number !== 0x18);
  assert.equal(numbers.length, 27);
  assert.deepEqual(actionCodes, numbers.map((number) => "0x" + number.toString(16).padStart(4, "0")));
  for (const [code, { total, own }] of Object.entries(actionOf)) {
    let offset = fixedBytes["0x0508"];
    for (const [name, at, width] of own) {
      assert.equal(at, offset, `${code}: ${name}`);
      offset += width;
    }
    assert.equal(offset, total, code);
  }
  // Section 9 names the twelve codes that work at once. The other fifteen wait.
  const atOnce = ["0x0001", "0x0002", "0x0003", "0x0004", "0x0006", "0x0008", "0x0009", "0x000e", "0x0010", "0x0011", "0x0013", "0x001a"];
  assert.equal(codesThatWait.length, 15);
  assert.deepEqual([...atOnce, ...codesThatWait].sort(), actionCodes);
});

test("the widths in the program's layouts add up to the length of each label, or to its fixed bytes and one line, address, key or byte of name", () => {
  assert.deepEqual(Object.keys(layouts), Object.keys(lengthOf));
  // One line in 0x0303, one address in 0x050d, one addition and one removal in 0x050e, one key
  // in 0x0510 and one byte of name in 0xff03. An action has its own values in the rows of the codes.
  // A transaction has the fields of its type in transactions.ts, and a proof may have no bytes:
  // 0x0802 has its two lengths of 4 bytes. Posted data has its rows in posted-data.ts.
  const withOne: Record<string, number> = { "0x0303": 2 + 162, "0x0508": 76, "0x050d": 2 + 20, "0x050e": 116 + 20 + 20, "0x0510": 89 + 32, "0x0701": 78, "0x0801": 40, "0x0802": 2 + 4 + 4, "0xff03": 5343 + 1 };
  for (const [label, layout] of Object.entries(layouts)) {
    const bytes = layout.reduce((sum, field) => sum + field.bytes, 2);
    assert.equal(bytes, lengthOf[label] ?? withOne[label], label);
  }
});

test("the program has one row for each of the 27 action codes, with the names and the bytes of the test's own row", () => {
  assert.deepEqual(Object.keys(actions), actionCodes);
  for (const [code, row] of Object.entries(actions)) {
    assert.deepEqual(row.map((field) => [field.name, field.bytes]), actionOf[code].own.map(([name, , width]) => [name, width]), code);
    assert.equal(row.reduce((sum, field) => sum + field.bytes, 76), actionOf[code].total, code);
  }
});

test("the program's table has the three labels of the SIETCH reserves and not 0x0512", () => {
  const found = (number: string) => labels.find((label) => label.number === number);
  assert.deepEqual(found("0x050f"), { number: "0x050f", hash: "keccak256", length: 198 });
  assert.deepEqual(found("0x0510"), { number: "0x0510", hash: "keccak256", length: null });
  assert.deepEqual(found("0x0511"), { number: "0x0511", hash: "keccak256", length: 100 });
  assert.equal(found("0x0512"), undefined);
  assert.ok(!(JSON.parse(labelsText) as Fields[]).some((entry) => entry.number === "0x0512"));
});

test("the program's table has 75 labels, each once, with the lengths and hash functions typed here", () => {
  assert.equal(labels.length, 75);
  assert.equal(new Set(labels.map((label) => label.number)).size, 75);
  for (const label of labels) {
    assert.match(label.number, /^0x[0-9a-f]{4}$/);
    assert.equal(label.hash, /^0x09(0[1-9a-f]|1[0-3])$/.test(label.number) ? "shake256" : "keccak256", label.number);
    assert.ok(label.length === null || (Number.isInteger(label.length) && label.length > 2), label.number);
  }
  for (const [number, length] of Object.entries(lengthOf)) {
    assert.equal(labels.find((label) => label.number === number)?.length, length, number);
  }
});

test("the program's table is the same as labels.json", () => {
  assert.equal(differenceFrom(JSON.parse(labelsText)), undefined);
});

for (const [what, change, message] of [
  ["number", (entry: Fields) => (entry.number = "0xabcd"), (_: string) => "label 0xabcd: not in the program's table"],
  ["hash function", (entry: Fields) => (entry.hash = entry.hash === "keccak256" ? "shake256" : "keccak256"), (number: string) => `label ${number}: the hash function differs from labels.json`],
  ["length", (entry: Fields) => (entry.length = entry.length === null ? "66" : oneMore(entry.length)), (number: string) => `label ${number}: the length differs from labels.json`],
  ["length that is missing", (entry: Fields) => (entry.length = entry.length === null ? "" : null), (number: string) => `label ${number}: the length differs from labels.json`],
] as [string, (entry: Fields) => void, (number: string) => string][]) {
  test(`the table is compared with every label of the file: a changed ${what}`, () => {
    for (let i = 0; i < labels.length; i++) {
      const file = JSON.parse(labelsText);
      const number: string = file[i].number;
      change(file[i]);
      assert.equal(differenceFrom(file), message(number));
    }
  });
}

test("the table is compared with every label of the file: one removed, one twice", () => {
  for (let i = 0; i < labels.length; i++) {
    const file = JSON.parse(labelsText);
    const [removed] = file.splice(i, 1);
    assert.equal(differenceFrom(file), `label ${removed.number}: not in labels.json`);
    assert.equal(differenceFrom([...file, removed, removed]), `label ${removed.number}: twice in labels.json`);
  }
});

// ---- The repository's own cases.

test("with the output path as its only argument the program works out the inputs.json of the repository", (t) => {
  const ran = runIn(temporaryFolder(t), []);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [0, "", ["output.json"]]);
  const cases = ownCases.slice(0, given.cases.length - waiting.length);
  assert.ok(cases.length > 0 && own.status === 0, "the merged run has these cases");
  assert.ok(ran.text === JSON.stringify({ interfaceVersion: "0x0100", cases }, null, 2) + "\n", "the output is that of the same cases in the merged run");
});

test("every case of the files has a result or a refusal, a case of a name has bytes and no result, and the program counts them", () => {
  assert.deepEqual([own.status, own.stderr, own.written], [0, "", ["output.json"]]);
  assert.equal(ownCases.length, given.cases.length);
  for (const c of ownCases) {
    if (isAnyName(c.label)) assert.ok(c.bytes !== undefined && c.result === undefined, c.id);
    else assert.ok((c.result === undefined) !== (c.refused === undefined), c.id);
  }
  const refused = ownCases.filter((c) => c.refused !== undefined).length;
  assert.equal(own.stdout, `${ownCases.length} cases: ${ownCases.length - refused} good, ${refused} refused\n`);
});

test("the output has the interface version, the cases in the order of the inputs, an indent of 2 and a final newline", () => {
  const output = JSON.parse(own.text);
  assert.ok(own.text === JSON.stringify(output, null, 2) + "\n", "indent and final newline");
  assert.deepEqual(Object.keys(output), ["interfaceVersion", "cases"]);
  assert.equal(output.interfaceVersion, "0x0100");
  assert.deepEqual(
    ownCases.map(({ id, label, input }) => ({ id, label, input })),
    given.cases.map(({ id, label, input }) => ({ id, label, input })),
  );
  for (const [i, c] of ownCases.entries()) {
    assert.deepEqual(Object.keys(c.input), Object.keys(given.cases[i].input), c.id);
  }
});

test("the reason found is the one that the inputs name, with the failure that they name for a message of a reserve, and no good case is refused", () => {
  assert.equal(ownCases.length, given.cases.length);
  for (const [i, c] of ownCases.entries()) {
    assert.equal(c.refused, given.cases[i].refused, c.id);
    assert.equal(c.failure, given.cases[i].failure, c.id);
    if (c.refused === undefined) continue;
    // A refused case of a name shows its faulty bytes in front of the reason.
    if (isAnyName(c.label)) assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "refused"], c.id);
    else checkRefused(c, c.refused);
  }
});

test("every good case has the bytes of its layout, the length of its label and the hash of those bytes", () => {
  // The good cases of a name have no hash: they are checked with the ten names and the four events below.
  const cases = ownCases.filter((c) => c.refused === undefined && c.input.leaves === undefined && !isAnyName(c.label));
  assert.equal(cases.length, good.filter((c) => c.input.leaves === undefined && !isAnyName(c.label)).length);
  for (const c of cases) {
    if (isEmptyNode(c)) {
      checkEmptyNode(c);
      continue;
    }
    if (inTransactionsTest.includes(c.label)) continue;
    checkHashed(c);
    assert.equal((c.bytes!.length - 2) / 2, lengthFor(c.label, c.input), `${c.id}: length`);
    assert.equal((c.result!.length - 2) / 2, shakeOutput[c.label] ?? 32, `${c.id}: length of the result`);
    if (c.signed !== undefined) assert.equal((c.signed.length - 2) / 2, 40, `${c.id}: length of the signed bytes`);
  }
  for (const label of Object.keys(lengthOf)) {
    assert.ok(cases.some((c) => c.label === label && !isEmptyNode(c)), `the inputs have a good case of ${label}`);
  }
  for (const code of actionCodes) {
    assert.ok(cases.some((c) => c.label === "0x0508" && c.input.actionCode === code), `the inputs have a good action ${code}`);
  }
  for (const label of Object.keys(treeOf)) {
    assert.ok(cases.some((c) => c.label === label && isEmptyNode(c)), `the inputs have an empty node of ${label}`);
  }
});

test("every good tree has the root of its leaves and nodes, and the path that was asked", () => {
  const cases = ownCases.filter((c) => c.refused === undefined && c.input.leaves !== undefined);
  assert.equal(cases.length, good.filter((c) => c.input.leaves !== undefined).length);
  for (const c of cases) {
    checkTree(c);
    if (c.bytes !== undefined) assert.equal((c.bytes.length - 2) / 2, lengthOf[c.label], `${c.id}: length`);
    assert.equal(c.path !== undefined, c.input.pathOf !== undefined, `${c.id}: path`);
  }
  for (const label of ["0x0402", "0x0404"]) {
    assert.ok(cases.some((c) => c.label === label && c.path !== undefined), `the inputs have a good path by key of ${label}`);
  }
});

test("an empty tree of each kind has a root of 32 zero bytes and no bytes that were hashed", (t) => {
  const empty = Object.keys(treeOf).map((label) => ({ id: `empty ${label}`, label, input: { leaves: [] } }));
  for (const c of workedOut(t, empty)) {
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "result"], c.id);
    assert.ok(c.result === bytes32("00"), `${c.id}: result`);
  }
});

test("without refused and madeFrom and with other ids the output is the same apart from the ids", (t) => {
  for (const fault of faultFields) {
    assert.ok(given.cases.some((c) => isName(c.label) && Object.hasOwn(c.input, fault)), `the cases have a case of a name with ${fault}`);
  }
  const neutral = given.cases.map(({ label, input }, i) => ({ id: `case-${i}`, label, input }));
  const ran = runOn(t, neutral);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [0, "", ["output.json"]]);
  const expected = JSON.parse(own.text);
  for (const [i, c] of expected.cases.entries()) c.id = `case-${i}`;
  assert.ok(ran.text === JSON.stringify(expected, null, 2) + "\n", "the output differs only in the ids");
});

test("a refused and a madeFrom that are wrong change nothing in the output", (t) => {
  const misleading = given.cases.map(({ id, label, input }) => ({ id, label, input, refused: "seats", madeFrom: "note-0001" }));
  const ran = runOn(t, misleading);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [0, "", ["output.json"]]);
  assert.ok(ran.text === own.text, "the output is the same");
});

// ---- Changed inputs that stay good.

test("one changed byte or number in any field gives other bytes and another result, or the refusal that the ADR gives for the new value", (t) => {
  const cases: Case[] = [];
  const reasons: (string | undefined)[] = [];
  const refusals: string[] = [];
  for (const base of firstOfEachLayout()) {
    cases.push(base);
    reasons.push(undefined);
    // Every text of the input, also in each object of a list. A line in a list is a 0x0302.
    const each = (of: string, fields: Fields, at: (c: Case) => Fields, where: string): void => {
      for (const [name, value] of Object.entries(fields)) {
        if (Array.isArray(value)) {
          for (const i of value.keys()) each(name === "lines" ? "0x0302" : of, value[i], (c) => at(c)[name][i], `${name} ${i}: `);
          continue;
        }
        // Another action code is another layout and no changed value. The two pairs of codes
        // with the same bytes have their own test below.
        if (name === "actionCode") continue;
        // Only reserve 0 may send a fee rate, so its reserve has no other value.
        if (highestOf[of]?.[name] === 0n) continue;
        // One more leaves a fee or a tip with three digits or more, so each also gets ten times as much.
        const others = value.startsWith("0x") ? [otherLastDigit(value)] : [otherNumber(of, name, value)];
        if (reasonOf(of, name, others[0]) === "digits") others.push(value + "0");
        for (const other of others) {
          cases.push(changed(base.id, `${where}${name} changed to ${other.length} characters`, (c) => (at(c)[name] = other)));
          reasons.push(reasonOf(of, name, other));
          if (reasons.at(-1) !== undefined) refusals.push(`${layoutName(base)} ${name}: ${reasons.at(-1)}`);
        }
      }
    };
    each(base.label, base.input, (c) => c.input, "");
  }
  // By hand from the ADR. One more than version 1 is no note version. Another last digit of
  // 0x0100 is no interface version, in each of the fifteen signed messages that are not an action
  // and in an action of each of the 27 codes. One more than the fee or the tip of the first good
  // tag and line, and of the one line of the first good 0x0303 and 0x0502, has more than two
  // significant digits.
  assert.deepEqual(refusals.sort(), [
    "0x0101 version: version",
    "0x0301 payoutTip: digits",
    "0x0301 quickFee: digits",
    "0x0302 payoutTip: digits",
    "0x0302 quickFee: digits",
    "0x0303 payoutTip: digits",
    "0x0303 quickFee: digits",
    "0x0501 interfaceVersion: version",
    "0x0502 interfaceVersion: version",
    "0x0502 payoutTip: digits",
    "0x0502 quickFee: digits",
    "0x0504 interfaceVersion: version",
    "0x0505 interfaceVersion: version",
    "0x0506 interfaceVersion: version",
    "0x0507 interfaceVersion: version",
    ...actionCodes.map((code) => `0x0508 ${code} interfaceVersion: version`),
    "0x0509 interfaceVersion: version",
    "0x050b interfaceVersion: version",
    "0x050c interfaceVersion: version",
    "0x050e interfaceVersion: version",
    "0x050f interfaceVersion: version",
    "0x0510 interfaceVersion: version",
    "0x0511 interfaceVersion: version",
    "0x0601 version: version",
    "0xff01 interfaceVersion: version",
    "0xff02 interfaceVersion: version",
  ]);
  // The five keys of the first good new-keys message, and every field of a fee rate but its reserve.
  assert.equal(cases.filter((c) => c.id.includes("newKeys ")).length, 5);
  assert.deepEqual(cases.filter((c) => c.label === "0x0511" && c.id.includes(", ")).map((c) => c.id.split(", ")[1].split(" ")[0]).sort(), ["endTime", "generation", "interfaceVersion", "networkHash", "previousMessageHash", "sequenceNumber", "unitsPerCredit"]);
  // 2 keys in each of 20 seats, 8 fields in one line, and ten times the fee and the tip.
  assert.equal(cases.filter((c) => c.id.includes("seats ")).length, 40);
  assert.equal(cases.filter((c) => c.id.includes("lines 0: ")).length, 2 * (8 + 2));
  // The one address of the first good first list, and the one addition and the one removal of
  // the first good list update.
  for (const list of ["addresses", "additions", "removals"]) assert.equal(cases.filter((c) => c.id.includes(`${list} 0: `)).length, 1, list);
  // By hand from section 9: 6 shared fields beside the code in each of the 27 actions, and the
  // own values of the 19 codes that have any, 35 in all.
  const ownValues = [1, 1, 1, 2, 2, 3, 4, 2, 1, 1, 1, 5, 1, 2, 1, 2, 2, 2, 1];
  assert.deepEqual([ownValues.length, ownValues.reduce((sum, own) => sum + own)], [19, 35]);
  assert.equal(cases.filter((c) => c.label === "0x0508" && c.id.includes(", ")).length, 27 * 6 + 35);
  const worked = workedOut(t, cases);
  let base = worked[0];
  for (const [i, c] of worked.entries()) {
    if (reasons[i] !== undefined) {
      checkRefused(c, reasons[i]);
      continue;
    }
    checkHashed(c);
    if (!c.id.includes(", ")) base = c;
    else {
      assert.ok(c.id.startsWith(`${base.id}, `), c.id);
      assert.ok(c.bytes !== base.bytes && c.result !== base.result, `${c.id}: bytes and result differ`);
      assert.ok(c.signed === undefined || c.signed !== base.signed, `${c.id}: the signed bytes differ`);
    }
  }
});

test("the largest number that a field may hold is packed whole, or refused where the field holds a code or the version", (t) => {
  const cases: Case[] = [];
  const refusals: string[] = [];
  const reasons: (string | undefined)[] = [];
  for (const base of firstOfEachLayout()) {
    const { label } = base;
    for (const [name, , width] of layoutFor(label, base.input)) {
      if (base.input[name]?.startsWith("0x") !== false || numbersWithReason.includes(name)) continue;
      const largest = String(highestOf[label]?.[name] ?? 2n ** BigInt(8 * width) - 1n);
      cases.push(changed(base.id, `largest ${name}`, (c) => (c.input[name] = largest)));
      reasons.push(reasonOf(label, name, largest));
      if (reasons.at(-1) !== undefined) refusals.push(`${label} ${name}: ${reasons.at(-1)}`);
    }
  }
  // By hand from the tables of the ADR: the number fields of each label that the inputs give,
  // without the amounts, deposit numbers and positions. 21 up to 0x0902 before round 2a, then
  // 1 in a tag, 1 in a line, 14 in a root, 7 in a Quick batch, 3 + 4 + 4 + 2 + 3 in the
  // messages 0x0504 to 0x0509, 9 in a deposit record and 7 in a request or claim record, whose
  // gas deposit is an amount.
  const before2b = 21 + 1 + 1 + 14 + 7 + 3 + 4 + 4 + 2 + 3 + 9 + 7;
  // Round 2b. An action has 4 among its shared fields, in each of the 27 codes, and 13 among
  // the own values: 1 in 0x0001, 0x0003, 0x000a, 0x000b, 0x000e, 0x0012, 0x0016, 0x0019 and
  // 0x001a, 2 in 0x0009 and 0x000c. Then 3 in a key record, 3 in a pay address, 4 in a list
  // update, 4 in the test message of a key and 1 in that of a file.
  assert.equal(cases.filter((c) => c.label === "0x0508").length, 27 * 4 + 13);
  // Round 2c. The generation, the reserve, the sequence number and the end time in each of the
  // three messages of a reserve, then the key index of a payment and the units of a fee rate.
  // The amount of a payment is tried at the edge of its rule and with the stops, and the largest
  // reserve of a fee rate is 0.
  assert.deepEqual(reserveLabels.map((label) => cases.filter((c) => c.label === label).length), [5, 4, 5]);
  assert.equal(cases.length, before2b + 27 * 4 + 13 + 3 + 3 + 4 + 4 + 1 + 5 + 4 + 5);
  assert.deepEqual(refusals, [
    "0x0101 version: version",
    "0x0401 kind: unknown-code",
    "0x0407 queue: unknown-code",
    "0x0407 answer: unknown-code",
    "0x0501 kind: unknown-code",
    "0x0601 version: version",
    "0x0602 kind: unknown-code",
    "0xff01 keyType: unknown-code",
    "0xff02 kind: unknown-code",
  ]);
  for (const [i, c] of workedOut(t, cases).entries()) {
    if (reasons[i] === undefined) checkHashed(c);
    else checkRefused(c, reasons[i]);
  }
});

test("each kind, queue, answer, version and key type that the ADR and SIE-311 name is worked out", (t) => {
  const cases: Case[] = [];
  const fields: [string, string[]][] = [
    ["spend-label-leaf-slow", ["kind"]],
    ["answer-leaf-pay", ["queue", "answer"]],
    ["note-0001", ["version"]],
    ["root-normal", ["kind"]],
    ["deposit-with-pack", ["version"]],
    ["record-request", ["kind"]],
    ["key-test-main", ["keyType"]],
    ["file-test-kind-1", ["kind"]],
  ];
  for (const [id, names] of fields) {
    const { label } = plain(id);
    for (const name of names) {
      for (const value of codesOf[label][name].known) cases.push(changed(id, `${name} ${value}`, (c) => (c.input[name] = value)));
    }
  }
  // 3 spend kinds, 2 queues, 2 answers and 1 note version, then 4 kinds of a root, the note
  // version of a deposit record and 2 kinds of a record, then 2 key types and 5 kinds of key.
  assert.equal(cases.length, 8 + 4 + 1 + 2 + 2 + 5);
  assert.deepEqual(fields.map(([id]) => plain(id).label).sort(), Object.keys(codesOf));
  for (const c of workedOut(t, cases)) checkHashed(c);
});

test("one node with four zero children has a result of 32 zero bytes and no bytes, for each of the seven node labels", (t) => {
  const child = bytes32("00");
  const nodes = Object.keys(treeOf).map((label) => ({ id: `empty node ${label}`, label, input: { child0: child, child1: child, child2: child, child3: child } }));
  assert.equal(nodes.length, 7);
  for (const c of workedOut(t, nodes)) {
    assert.ok(isEmptyNode(c), c.id);
    checkEmptyNode(c);
  }
});

test("one changed leaf or node gives another root, in a tree of each kind", (t) => {
  const cases: Case[] = [];
  for (const label of Object.keys(treeOf)) {
    const base = firstGood(label, true);
    cases.push(base);
    cases.push(
      changed(base.id, "first leaf changed", (c) => {
        const leaf = c.input.leaves[0];
        if (leaf.leaf === undefined) leaf.requestNumber = oneMore(leaf.requestNumber);
        else leaf.leaf = otherLastDigit(leaf.leaf);
      }),
    );
  }
  for (const id of ["deposits-path-1", "answers-path-last", "notes-path-0"]) {
    cases.push(plain(id));
    cases.push(
      changed(id, "changed", (c) => {
        if (id === "deposits-path-1") c.input.leaves[0].noteLeaf = otherLastDigit(c.input.leaves[0].noteLeaf);
        if (id === "answers-path-last") c.input.leaves[2].answer = "1";
        if (id === "notes-path-0") c.input.nodes[2].node = otherLastDigit(c.input.nodes[2].node);
      }),
    );
  }
  const worked = workedOut(t, cases);
  for (let i = 0; i < worked.length; i += 2) {
    const [base, other] = [worked[i], worked[i + 1]];
    checkTree(base);
    checkTree(other);
    assert.ok(other.bytes !== base.bytes && other.result !== base.result, `${other.id}: bytes and result differ`);
  }
});

test("a path that is shown as it is, for its own place, stays good", (t) => {
  const base = plain("notes-3-leaves-path-0");
  const [, second, third] = base.input.leaves;
  const cases = [
    base,
    changed(base.id, "shown for its own place", (c) => (c.input.shownFor = { position: "0" })),
    changed(base.id, "first sibling as it is", (c) => (c.input.changedSibling = { sibling: "0", value: second.leaf })),
    changed(base.id, "second sibling as it is", (c) => (c.input.changedSibling = { sibling: "1", value: third.leaf })),
    changed(base.id, "last sibling as it is", (c) => (c.input.changedSibling = { sibling: "50", value: bytes32("00") })),
  ];
  const worked = workedOut(t, cases);
  for (const c of worked) {
    checkTree(c);
    assert.ok(c.bytes === worked[0].bytes && c.result === worked[0].result && c.path === worked[0].path, `${c.id}: as without`);
  }
});

test("where nothing is hashed the result stands without bytes", (t) => {
  const listed = bytes32("a5");
  const [emptyPath, root, oneNode] = workedOut(t, [
    changed("notes-root-empty", "path of an empty place shown for another", (c) => {
      c.input.pathOf = { position: "0" };
      c.input.shownFor = { position: "1" };
    }),
    changed("notes-root-empty", "the root is listed", (c) => (c.input.nodes = [{ level: "17", index: "0", node: listed }])),
    changed("note-node-0001", "four zero children", (c) => {
      for (const name of Object.keys(c.input)) c.input[name] = bytes32("00");
    }),
  ]);
  assert.deepEqual(Object.keys(emptyPath), ["id", "label", "input", "result", "path"]);
  assert.ok(emptyPath.result === bytes32("00") && emptyPath.path === "0x" + "00".repeat(1632), emptyPath.id);
  assert.deepEqual(Object.keys(root), ["id", "label", "input", "result"]);
  assert.ok(root.result === listed, root.id);
  assert.deepEqual(Object.keys(oneNode), ["id", "label", "input", "result"]);
  assert.ok(oneNode.result === bytes32("00"), oneNode.id);
});

// ---- Lines, signed messages and records.

const round2a = ["0x0301", "0x0302", "0x0303", "0x0304", "0x0501", "0x0502", "0x0503", "0x0504", "0x0505", "0x0506", "0x0507", "0x0509", "0x0601", "0x0602"];
const round2b = ["0x0508", "0x050b", "0x050c", "0x050d", "0x050e", "0xff01", "0xff02", "0xff03"];
const two96 = 2n ** 96n;
const emptySeat = { leanSphincsKey: "0x" + "00".repeat(40), slhDsaKey: bytes32("00") };
// The amounts of the actions, each with the first good case of its code.
const actionAmounts: [id: string, name: string][] = [
  ["action-0013", "weiPerCredit"],
  ["action-0014", "validatorWeiADay"],
  ["action-0014", "watcherWeiADay"],
  ["action-0014", "archiveWeiADay"],
  ["action-0014", "lineEWeiADay"],
  ["action-001c", "newCap"],
];
// An address of 20 bytes with this number, so that a higher number is a higher address.
const address20 = (number: number): string => "0x" + number.toString(16).padStart(40, "0");
const rising = (from: number, count: number): Fields[] => Array.from({ length: count }, (_, i) => ({ address: address20(from + i) }));
const oneAbove = (address: string): string => "0x" + (BigInt(address) + 1n).toString(16).padStart(40, "0");

// The sample of section 9: an update with 100 additions and 500 removals.
made.push({ id: "list-update-100-and-500", label: "0x050e", input: { ...plain("list-update-1-and-1").input, additions: rising(1, 100), removals: rising(1000, 500) } });

// A tag and a line with the largest share and neither fee nor tip, so that one of the two can
// take a large value alone.
for (const id of ["tag-largest-share", "line-largest-share"]) {
  const { label, input } = plain(id);
  made.push({ id: `${id}-no-fee`, label, input: { ...input, quickFee: "0", payoutTip: "0" } });
}

// Round 2c. A key of 32 bytes with this number, and a key of a seat that is zero.
const key32Of = (number: number): string => "0x" + number.toString(16).padStart(64, "0");
const zeroKey = (name: string): string => "0x" + "00".repeat(name === "slhDsaKey" ? 32 : 40);
// A hash and a key of a seat in which a single byte is not zero: the last one, and the first one.
const oneByteOf = (zeros: string): string[] => [zeros.slice(0, -1) + "1", "0x80" + zeros.slice(4)];

// A message of a reserve as the message before another one: its label and its fields.
function asMessageBefore(id: string): Fields {
  const { label, input } = plain(id);
  return { messageLabel: label, ...input };
}
// The message of `from` as the one that follows the message of `before` in its reserve: with the
// next number, and with that message in place of a hash.
function following(id: string, from: string, before: string): Case {
  const { label, input } = plain(from);
  const { previousMessageHash, messageBefore, ...own } = input;
  const { reserve, sequenceNumber } = plain(before).input;
  return { id, label, input: { ...own, reserve, sequenceNumber: oneMore(sequenceNumber), messageBefore: asMessageBefore(before) } };
}
// Behind the chain of three in the inputs, a payment as number 4 and a fee rate as number 5 of
// reserve 0. In another reserve, a payment behind a payment and one behind new keys.
made.push(following("reserve-chain-4-payment", "reserve-chain-1-payment", "reserve-chain-3-new-keys"));
made.push(following("reserve-chain-5-fee-rate", "reserve-chain-2-fee-rate", "reserve-chain-4-payment"));
made.push(following("reserve-payment-after-payment", "reserve-payment", "reserve-payment"));
made.push(following("reserve-payment-after-new-keys", "reserve-payment", "reserve-new-keys"));

test("the inputs have a good case of each of the fourteen labels of round 2a, and the test has its layout", () => {
  assert.equal(round2a.length, 14);
  for (const label of round2a) {
    assert.ok(Object.hasOwn(layoutOf, label) && Object.hasOwn(lengthOf, label), label);
    firstGood(label, false);
  }
});

test("the inputs have a good case of each of the eight labels of round 2b, and the test has its layout", () => {
  assert.equal(round2b.length, 8);
  for (const label of round2b) {
    assert.ok(Object.hasOwn(layoutOf, label) && Object.hasOwn(lengthOf, label), label);
    firstGood(label, false);
  }
});

test("signed stands directly after result in every good case of the sixteen signed messages, and in no other case", () => {
  assert.equal(signedLabels.length, 16);
  assert.deepEqual(round2b.filter((label) => !signedLabels.includes(label)), ["0x050d", "0xff03"]);
  for (const c of ownCases) {
    const keys = Object.keys(c);
    const signed = c.refused === undefined && signedLabels.includes(c.label);
    assert.equal(keys.includes("signed"), signed, c.id);
    if (!signed) continue;
    assert.equal(keys[keys.indexOf("result") + 1], "signed", c.id);
    const [head, hash] = ["0x534945544348" + c.label.slice(2), c.result!.slice(2)];
    assert.ok(c.signed === head + hash && c.signed.length === 82, `${c.id}: SIETCH, the label and the result`);
  }
  for (const label of signedLabels) {
    assert.ok(ownCases.some((c) => c.label === label && c.signed !== undefined), `the inputs have a good case of ${label}`);
  }
});

test("the hash of the lines in a Quick batch is the result of 0x0303 for the same lines, behind their number", (t) => {
  const batches = good.filter((c) => c.label === "0x0502").map((c) => plain(c.id));
  assert.deepEqual([...new Set(batches.map((c) => c.input.lines.length))].sort((a, b) => a - b), [1, 2, 32]);
  const worked = workedOut(t, batches.flatMap((c) => [c, { id: `${c.id}, its lines alone`, label: "0x0303", input: { lines: c.input.lines } }]));
  for (let i = 0; i < worked.length; i += 2) {
    const [batch, lines] = [worked[i], worked[i + 1]];
    const bytes = fromHex(batch.bytes!);
    assert.ok(lines.result !== undefined && hex(bytes.subarray(156, 188)) === lines.result, `${batch.id}: the hash of the lines`);
    assert.ok(bytes[154] * 256 + bytes[155] === batch.input.lines.length, `${batch.id}: the number of the lines`);
  }
});

test("the note hash in a deposit record is the result of 0x0101 for the amount credited, and not for the amount received", (t) => {
  const records = good.filter((c) => c.label === "0x0601").map((c) => plain(c.id));
  const noteOf = (c: Case, which: string): Case => {
    const { keyRoot, spendSecretHash, randomness, keyIndex, asset, feeCredits, version } = c.input;
    return { id: `${c.id}, the note with ${which}`, label: "0x0101", input: { keyRoot, spendSecretHash, randomness, keyIndex, amount: c.input[which], asset, feeCredits, version } };
  };
  const worked = workedOut(t, records.flatMap((c) => [c, noteOf(c, "amountCredited"), noteOf(c, "amountReceived")]));
  const differing: string[] = [];
  for (let i = 0; i < worked.length; i += 3) {
    const [record, credited, received] = worked.slice(i, i + 3);
    const noteHash = hex(fromHex(record.bytes!).subarray(171, 203));
    assert.ok(credited.result !== undefined && noteHash === credited.result, `${record.id}: the note hash is that of the note with the amount credited`);
    if (record.input.amountCredited === record.input.amountReceived) continue;
    differing.push(record.id);
    assert.ok(received.result !== undefined && noteHash !== received.result, `${record.id}: the note hash is not that of the note with the amount received`);
  }
  assert.ok(differing.includes("deposit-with-pack"), "the two amounts of deposit-with-pack differ");
});

// Good cases at the edge of a rule, each with one changed field.
const accepting: Case[] = [
  ...["tag-0001", "line-0001"].flatMap((id) => [
    ...feeAndTip.flatMap((name) => ["0", "7", "99", "990", "79000"].map((digits) => changed(id, `${name} ${digits}`, (c) => (c.input[name] = digits)))),
    // Their quick fee is 12,000 and their tip 3,400.
    changed(id, "fee and tip equal to the share", (c) => (c.input.share = "15400")),
    changed(id, "share 2^96 - 1", (c) => (c.input.share = String(two96 - 1n))),
  ]),
  // 79 x 10^27 is the largest amount of two significant digits that 12 bytes hold.
  ...["tag-largest-share-no-fee", "line-largest-share-no-fee"].flatMap((id) =>
    feeAndTip.map((name) => changed(id, `${name} 79 x 10^27`, (c) => (c.input[name] = "79" + "0".repeat(27)))),
  ),
  ...["lines-32", "quick-batch-32"].map((id) => changed(id, "the first line alone", (c) => (c.input.lines.length = 1))),
  ...[0, 19].map((seat) => changed("validator-set-full", `seat ${seat} empty`, (c) => (c.input.seats[seat] = emptySeat))),
  ...["amountReceived", "amountCredited"].map((name) => changed("deposit-with-pack", `${name} 2^96 - 1`, (c) => (c.input[name] = String(two96 - 1n)))),
  ...["1", String(2n ** 32n - 1n)].map((number) => changed("deposit-with-pack", `deposit number ${number}`, (c) => (c.input.depositNumber = number))),
  ...["amount", "alreadyTaken", "gasDeposit"].map((name) => changed("record-request", `${name} 2^96 - 1`, (c) => (c.input[name] = String(two96 - 1n)))),
  changed("record-request", "position 2^34 - 1", (c) => (c.input.position = String(2n ** 34n - 1n))),
  // Round 2b. An amount of an action has 12 bytes too.
  ...actionAmounts.map(([id, name]) => changed(id, `${name} 2^96 - 1`, (c) => (c.input[name] = String(two96 - 1n)))),
  // Section 9: seats 0 to 19 in a key record and places 0 to 4 in action 0x0019. Its good case has place 4.
  ...["0", "19"].map((seat) => changed("key-record-0001", `seat ${seat}`, (c) => (c.input.seat = seat))),
  changed("action-0019", "place 0", (c) => (c.input.place = "0")),
  // The first message of a key and the first update have number 1, and a day is one that 86,400 divides.
  changed("pay-address-0001", "message number 1", (c) => (c.input.messageNumber = "1")),
  changed("list-update-removal-only", "update number 1", (c) => (c.input.updateNumber = "1")),
  // In action 0x001a the update number 0 stands for the first list.
  changed("action-001a", "update number 0", (c) => (c.input.updateNumber = "0")),
  ...["fileDate", "dayMade"].flatMap((name) => ["0", "86400"].map((day) => changed("list-update-1-and-1", `${name} ${day}`, (c) => (c.input[name] = day)))),
  // A pay address and a token are never zero: the lowest that is not.
  changed("pay-address-0001", "pay address 1", (c) => (c.input.payAddress = address20(1))),
  changed("action-0016", "token 1", (c) => (c.input.token = address20(1))),
  // 0x000e names a vote with one of the fifteen codes that wait. Its good case names a 0x000c.
  ...codesThatWait.filter((code) => code !== "0x000c").map((code) => changed("action-000e", `cancels a ${code}`, (c) => (c.input.cancelledActionCode = code))),
  // A network name is ASCII, up to 0x7f, and has 1 to 255 bytes.
  ...["0x00", "0x7f", "0x7374"].map((name) => changed("name-and-keys-1", `name ${name}`, (c) => (c.input.networkName = name))),
  changed("name-and-keys-255", "a name of 254 bytes", (c) => (c.input.networkName = c.input.networkName.slice(0, -2))),
  // A list may be empty, and an address that is one above the address before it is rising.
  changed("first-list-2", "no addresses", (c) => (c.input.addresses = [])),
  changed("first-list-2", "the second address one above the first", (c) => (c.input.addresses[1].address = oneAbove(c.input.addresses[0].address))),
  changed("list-update-1-and-1", "neither additions nor removals", (c) => Object.assign(c.input, { additions: [], removals: [] })),
  changed("list-update-1-and-1", "no removals", (c) => (c.input.removals = [])),
  // Each list rises by itself: the removals may be below the additions.
  changed("list-update-2-and-3", "additions and removals exchanged", (c) => Object.assign(c.input, { additions: c.input.removals, removals: c.input.additions })),
  ...["additions", "removals"].map((list) =>
    changed("list-update-2-and-3", `the second of the ${list} one above the first`, (c) => (c.input[list][1].address = oneAbove(c.input[list][0].address))),
  ),
  // ADR-114: a key is zero only if all its bytes are zero. A key with a single byte that is not
  // zero is a key, and with it the seat is filled.
  ...["leanSphincsKey", "slhDsaKey"].flatMap((name) =>
    oneByteOf(zeroKey(name)).map((key) => changed("validator-set-full", `seat 7 with the ${name} ${key.slice(0, 4)} to ${key.slice(-2)}`, (c) => (c.input.seats[7][name] = key))),
  ),
  // SIE-556: how many seats are filled, and a key in two seats, are not judged here.
  changed("validator-set-full", "every seat empty", (c) => c.input.seats.fill(emptySeat)),
  changed("validator-set-full", "seat 0 alone filled", (c) => c.input.seats.fill(emptySeat, 1)),
  changed("validator-set-full", "the keys of seat 0 in seat 1 too", (c) => (c.input.seats[1] = c.input.seats[0])),
  // Round 2c. Point 3 of ADR-113: reserve numbers 0 to 2^15 - 1, sequence numbers 1 to 2^32 - 1
  // and an amount of at least 1. The good payment has a hash that is not zero, so not number 1.
  ...["0", String(2n ** 15n - 1n)].map((reserve) => changed("reserve-payment", `reserve ${reserve}`, (c) => (c.input.reserve = reserve))),
  ...["2", String(2n ** 32n - 1n)].map((number) => changed("reserve-payment", `sequence number ${number}`, (c) => (c.input.sequenceNumber = number))),
  ...["1", String(two96 - 1n)].map((amount) => changed("reserve-payment", `amount ${amount}`, (c) => (c.input.amount = amount))),
  // A hash with a single byte that is not zero is a hash. The good fee rate is number 2.
  ...oneByteOf(bytes32("00")).map((hash) => changed("reserve-fee-rate", `the hash ${hash.slice(0, 4)} to ${hash.slice(-2)}`, (c) => (c.input.previousMessageHash = hash))),
  // SIE-556: the limits of the rate, of SIE-267 rule 44, are not checked here.
  ...["0", "1" + "0".repeat(23)].map((units) => changed("reserve-fee-rate", `units per credit of ${units.length} digits`, (c) => (c.input.unitsPerCredit = units))),
  // "Where an entry ends": every number of keys from 0 to 255.
  ...[0, 1, 255].map((count) => changed("reserve-new-keys", `${count} keys`, (c) => (c.input.newKeys = Array.from({ length: count }, (_, i) => ({ key: key32Of(i + 1) }))))),
];

test("a value at the edge of its rule is worked out", (t) => {
  const bases = [...new Set(accepting.map((c) => c.id.split(", ")[0]))].map(plain);
  const worked = workedOut(t, [...bases, ...accepting]);
  for (const c of worked) checkHashed(c);
  for (const c of worked.slice(bases.length)) {
    const base = worked.find((other) => other.id === c.id.split(", ")[0])!;
    assert.ok(c.bytes !== base.bytes && c.result !== base.result, `${c.id}: bytes and result differ`);
  }
});

test("lines and seats are packed in the order of the input: two in the other order give other bytes", (t) => {
  const swapLast = (list: Fields[]): void => {
    list.push(list.splice(-2, 1)[0]);
  };
  const cases = [
    ...["lines-2", "lines-32", "quick-batch-2", "quick-batch-32"].flatMap((id) => [plain(id), changed(id, "the last two lines in the other order", (c) => swapLast(c.input.lines))]),
    plain("validator-set-full"),
    changed("validator-set-full", "the last two seats in the other order", (c) => swapLast(c.input.seats)),
  ];
  const worked = workedOut(t, cases);
  for (let i = 0; i < worked.length; i += 2) {
    const [base, other] = [worked[i], worked[i + 1]];
    assert.notDeepEqual(other.input, base.input, other.id);
    checkHashed(base);
    checkHashed(other);
    assert.ok(other.bytes !== base.bytes && other.result !== base.result, `${other.id}: bytes and result differ`);
    assert.ok(other.bytes!.length === base.bytes!.length, `${other.id}: as many bytes`);
  }
});

// ---- The blob chain, of section 8 of the interface ADR.

const ownCase = (id: string): Worked => {
  const found = ownCases.find((c) => c.id === id);
  assert.ok(found, `${id} is in the output`);
  return found;
};
const threeBlobs = (): Fields[] => plain("blob-chain-three-blobs").input.blobs;
const chainOf = (what: string, blobs: Fields[]): Case => ({ id: `chain of ${what}`, label: "0x0702", input: { blobs } });

test("each of the six cases of the blob chain has its outcome: two steps and two chains are good, and a versioned hash one byte short or long is refused as length", () => {
  const outcomes: [id: string, refused?: string][] = [
    ["blob-chain-first-step"],
    ["blob-chain-step"],
    ["blob-chain-step-short", "length"],
    ["blob-chain-step-long", "length"],
    ["blob-chain-three-blobs"],
    ["blob-chain-three-blobs-reordered"],
  ];
  assert.deepEqual(given.cases.filter((c) => c.label === "0x0702").map((c) => c.id), outcomes.map(([id]) => id));
  for (const [id, refused] of outcomes) {
    const c = ownCase(id);
    if (refused !== undefined) {
      checkRefused(c, refused);
      continue;
    }
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "result"], id);
    assert.ok(c.bytes!.length === 2 + 2 * 66 && c.result!.length === 2 + 2 * 32, `${id}: 66 bytes and a result of 32`);
  }
  // 31 and 33 bytes where the good step has 32.
  assert.deepEqual(["blob-chain-step", "blob-chain-step-short", "blob-chain-step-long"].map((id) => bytesOf(plain(id).input.versionedHash)), [32, 31, 33]);
});

test("a chain of one, two and three blobs has the bytes and the result of its last step: from 32 zero bytes, each blob in the order given on the result before it", (t) => {
  const [[, previousAt, previousWidth], [, hashAt, hashWidth]] = layoutOf["0x0702"];
  const cases = [1, 2, 3].map((count) => chainOf(`${count} blobs`, threeBlobs().slice(0, count)));
  for (const [i, c] of workedOut(t, cases).entries()) {
    assert.equal(c.input.blobs.length, i + 1, c.id);
    let previous = zero;
    let bytes = new Uint8Array(0);
    for (const blob of c.input.blobs) {
      bytes = new Uint8Array(lengthOf["0x0702"]!);
      bytes.set(fromHex("0x0702"), 0);
      bytes.set(previous, previousAt);
      bytes.set(fromHex(blob.versionedHash), hashAt);
      assert.deepEqual([previous.length, bytesOf(blob.versionedHash)], [previousWidth, hashWidth], c.id);
      previous = keccak256(bytes);
    }
    assert.ok(c.bytes === hex(bytes), `${c.id}: bytes of the last step`);
    assert.ok(c.result === hex(previous), `${c.id}: result of the last step`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "result"], c.id);
  }
});

test("a chain of one blob has the bytes and the result of the single step from 32 zero bytes", (t) => {
  const step = plain("blob-chain-first-step");
  assert.equal(step.input.previousValue, bytes32("00"));
  const [one, chain] = workedOut(t, [step, chainOf("the blob of the first step", [{ versionedHash: step.input.versionedHash }])]);
  checkHashed(one);
  assert.ok(chain.bytes === one.bytes && chain.result === one.result, "the chain is the step");
});

test("the same three blobs in the two orders of the inputs give other bytes and another result", () => {
  const [first, second] = ["blob-chain-three-blobs", "blob-chain-three-blobs-reordered"].map(ownCase);
  const hashes = (c: Worked): string[] => c.input.blobs.map((blob: Fields) => blob.versionedHash);
  assert.equal(hashes(first).length, 3);
  assert.notDeepEqual(hashes(second), hashes(first));
  assert.deepEqual(hashes(second).sort(), hashes(first).sort());
  // No sorting is right for both: one order is neither rising nor falling, nor the other reversed.
  assert.notDeepEqual(hashes(second), hashes(first).reverse());
  assert.ok([first, second].some((c) => hashes(c).join() !== hashes(c).sort().join() && hashes(c).join() !== hashes(c).sort().reverse().join()), "one order is not sorted");
  checkHashed(first);
  checkHashed(second);
  assert.ok(second.bytes !== first.bytes && second.result !== first.result, "bytes and result differ");
});

// ---- The three messages of a SIETCH reserve, of round 2c.

// The 32 bytes at offset 48 of a worked-out message: the hash of the message before it.
const hashBefore = (c: Worked): string => hex(fromHex(c.bytes!).subarray(48, 80));
// The first message of the chain that a message names, however deep it stands.
function firstOfChain(input: Fields): Fields {
  return input.messageBefore === undefined ? input : firstOfChain(input.messageBefore);
}

test("the inputs have a good case of each of the three messages of a reserve, and the test has its layout with a head of 88 bytes", () => {
  assert.equal(reserveLabels.length, 3);
  for (const label of reserveLabels) {
    assert.ok(Object.hasOwn(layoutOf, label) && Object.hasOwn(lengthOf, label), label);
    firstGood(label, false);
    assert.deepEqual(layoutOf[label].slice(0, reserveHead.length), reserveHead, label);
  }
  assert.deepEqual(reserveHead.at(-1), ["endTime", 80, 8]);
});

test("a new-keys message is worked out with 4, with 5 and with 6 keys: 89 bytes and 32 for each key, with their number at offset 88", () => {
  const cases = ownCases.filter((c) => c.label === "0x0510" && c.refused === undefined);
  assert.deepEqual([...new Set(cases.map((c) => c.input.newKeys.length))].sort(), [4, 5, 6]);
  for (const c of cases) {
    checkHashed(c);
    const [bytes, count]: [Uint8Array, number] = [fromHex(c.bytes!), c.input.newKeys.length];
    assert.equal(bytes.length, 89 + 32 * count, `${c.id}: length`);
    assert.ok(bytes[88] === count, `${c.id}: the number of keys at offset 88`);
    for (const [i, { key }] of c.input.newKeys.entries()) assert.ok(hex(bytes.subarray(89 + 32 * i, 121 + 32 * i)) === key, `${c.id}: key ${i}`);
    // Point 3 of ADR-113: "For N = 5 that is 249 bytes."
    if (count === 5) assert.equal(bytes.length, 249, c.id);
  }
});

test("the chain of reserve 0: number 2 holds the hash of the whole number 1 and number 3 that of the whole number 2", (t) => {
  const [first, second, third] = ["reserve-chain-1-payment", "reserve-chain-2-fee-rate", "reserve-chain-3-new-keys"].map(plain);
  assert.deepEqual([first, second, third].map((c) => [c.label, c.input.reserve, c.input.sequenceNumber]), [["0x050f", "0", "1"], ["0x0511", "0", "2"], ["0x0510", "0", "3"]]);
  // Each names the message before it whole, as it stands in its own case.
  assert.equal(first.input.previousMessageHash, bytes32("00"));
  assert.deepEqual(second.input.messageBefore, { messageLabel: first.label, ...first.input });
  assert.deepEqual(third.input.messageBefore, { messageLabel: second.label, ...second.input });
  const worked = workedOut(t, [first, second, third]);
  for (const c of worked) checkHashed(c);
  assert.ok(hashBefore(worked[0]) === bytes32("00"), "number 1 names 32 zero bytes");
  assert.ok(worked[0].result !== undefined && hashBefore(worked[1]) === worked[0].result, "number 2 names the result of number 1");
  assert.ok(worked[1].result !== undefined && hashBefore(worked[2]) === worked[1].result, "number 3 names the result of number 2");
  // Point 3 of ADR-113: these are the 32 bytes that end the 40 signed bytes of that message.
  assert.ok(worked[0].signed!.slice(-64) === hashBefore(worked[1]).slice(2), "number 2 names the end of the signed bytes of number 1");
  assert.ok(worked[1].signed!.slice(-64) === hashBefore(worked[2]).slice(2), "number 3 names the end of the signed bytes of number 2");
});

test("the hash of the message before it is the result of that message as a case of its own, for a message of each of the three labels and to a depth of four", (t) => {
  const later = ["reserve-chain-2-fee-rate", "reserve-chain-3-new-keys", "reserve-chain-4-payment", "reserve-chain-5-fee-rate", "reserve-payment-after-payment", "reserve-payment-after-new-keys"].map(plain);
  const depth = (input: Fields): number => (input.messageBefore === undefined ? 0 : 1 + depth(input.messageBefore));
  assert.deepEqual(later.map((c) => depth(c.input)), [1, 2, 3, 4, 1, 1]);
  const before = later.map((c): Case => {
    const { messageLabel, ...input } = c.input.messageBefore;
    return { id: `${c.id}, the message before it alone`, label: messageLabel, input };
  });
  assert.deepEqual([...new Set(before.map((c) => c.label))].sort(), reserveLabels);
  const worked = workedOut(t, [...later, ...before]);
  for (const c of worked) checkHashed(c);
  for (const [i, c] of worked.slice(0, later.length).entries()) {
    const alone = worked[later.length + i];
    assert.ok(alone.result !== undefined && hashBefore(c) === alone.result, `${c.id}: the hash of the message before it`);
  }
});

test("one changed field of number 1 changes the hash that every later message of its chain names, and so its result, and no other byte", (t) => {
  const bases = ["reserve-chain-2-fee-rate", "reserve-chain-3-new-keys", "reserve-chain-4-payment", "reserve-chain-5-fee-rate"].map(plain);
  const others = bases.map((base) =>
    changed(base.id, "another amount in number 1", (c) => {
      const first = firstOfChain(c.input);
      first.amount = oneMore(first.amount);
    }),
  );
  for (const [i, other] of others.entries()) {
    assert.equal(firstOfChain(other.input).sequenceNumber, "1", other.id);
    assert.notDeepEqual(other.input, bases[i].input, other.id);
  }
  const worked = workedOut(t, [...bases, ...others]);
  for (const c of worked) checkHashed(c);
  for (const [i, base] of worked.slice(0, bases.length).entries()) {
    const other = worked[bases.length + i];
    const [before, after] = [fromHex(base.bytes!), fromHex(other.bytes!)];
    assert.ok(before.length === after.length, `${other.id}: as many bytes`);
    const differing = [...before.keys()].filter((at) => before[at] !== after[at]);
    assert.ok(differing.length > 0 && differing.every((at) => at >= 48 && at < 80), `${other.id}: only the hash of the message before it differs`);
    assert.ok(other.result !== base.result && other.signed !== base.signed, `${other.id}: result and signed bytes differ`);
  }
});

test("a refused message of a reserve has its reason and then its failure, and no bytes: one byte short or long and a number of keys that does not fit cannot be decoded, a hash that cannot be right is invalid", () => {
  const cases = ownCases.filter((c) => reserveLabels.includes(c.label) && c.refused !== undefined);
  assert.equal(cases.length, given.cases.filter((c) => reserveLabels.includes(c.label) && c.refused !== undefined).length);
  for (const c of cases) checkRefused(c, c.refused!);
  // SIE-553: one byte short and one long for each label, the number 5 before 4 and before 6
  // keys and 255 before 5, number 1 with a hash that is not zero and number 2 with zero bytes.
  const has = (label: string, reason: string, failure: string, holds: (input: Fields) => boolean): boolean =>
    cases.some((c) => c.label === label && c.refused === reason && c.failure === failure && holds(c.input));
  for (const [keys, number] of [[4, "5"], [6, "5"], [5, "255"]] as [number, string][]) {
    assert.ok(has("0x0510", "length", "undecodable", (input) => input.newKeys.length === keys && input.numberOfKeys === number), `the inputs have the number ${number} before ${keys} keys`);
  }
  for (const label of reserveLabels) {
    assert.ok(cases.filter((c) => c.label === label && c.refused === "length" && c.failure === "undecodable" && c.input.numberOfKeys === undefined).length >= 2, `the inputs have a ${label} that is short and one that is long`);
  }
  assert.ok(has("0x050f", "previous-hash", "invalid", (input) => input.sequenceNumber === "1" && input.previousMessageHash !== bytes32("00")), "the inputs have a number 1 with a hash that is not zero");
  assert.ok(has("0x0511", "previous-hash", "invalid", (input) => input.sequenceNumber === "2" && input.previousMessageHash === bytes32("00")), "the inputs have a number 2 with 32 zero bytes");
});

test("a message of a reserve and a validator set are worked out from label and input alone: under the id, refused, failure and madeFrom of another case the output is the same", (t) => {
  const cases = given.cases.filter((c) => reserveLabels.includes(c.label) || c.label === "0x0503");
  // Each case gets what the next one has, so that a good case stands under a refused one and the other way round.
  const exchanged = cases.map(({ label, input }, i) => {
    const { id, refused, failure, madeFrom } = cases[(i + 1) % cases.length];
    return { id, label, input, refused, failure, madeFrom };
  });
  const some = (what: string, holds: (c: Case, from: Case) => boolean): void => assert.ok(exchanged.some((c, i) => holds(c, cases[i])), what);
  some("a good message under the refused, the failure and the madeFrom of another", (c, from) => c.failure !== undefined && from.refused === undefined);
  some("a refused message without refused, failure and madeFrom", (c, from) => c.refused === undefined && from.failure !== undefined);
  some("a refused message under the other failure", (c, from) => c.failure !== undefined && from.failure !== undefined && c.failure !== from.failure);
  some("a refused message under another reason", (c, from) => c.refused !== undefined && from.failure !== undefined && c.refused !== from.refused);
  some("a set with one zero key in a seat under another reason", (c, from) => from.refused === "seat-keys" && c.refused !== "seat-keys");
  const ran = runOn(t, exchanged);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [0, "", ["output.json"]]);
  const worked: Worked[] = JSON.parse(ran.text).cases;
  assert.equal(worked.length, cases.length);
  for (const [i, c] of worked.entries()) {
    const own = ownCases.find((other) => other.id === cases[i].id)!;
    assert.equal(c.id, exchanged[i].id);
    assert.ok(JSON.stringify({ ...c, id: own.id }) === JSON.stringify(own), `${own.id}: the same output under the id of ${c.id}`);
  }
});

// ---- The reader of a reserve message alone, on bytes. It knows the label and nothing else.

// The reason for which the reader refuses the bytes, or undefined where it takes them.
function reserveReaderSays(label: string, bytes: Uint8Array): string | undefined {
  try {
    readReserve(label, bytes);
    return undefined;
  } catch (error) {
    assert.ok(error instanceof Refused, `${label}: the reader takes the bytes or refuses them`);
    return error.message;
  }
}
const goodReserves = (): Case[] => [...good.filter((c) => reserveLabels.includes(c.label)).map((c) => plain(c.id)), ...made.filter((c) => reserveLabels.includes(c.label))];
// The bytes with these bytes from an offset on.
function withBytes(bytes: Uint8Array, at: number, values: Uint8Array): Uint8Array {
  const changedBytes = Uint8Array.from(bytes);
  changedBytes.set(values, at);
  return changedBytes;
}
const number8 = (value: bigint): Uint8Array => fromHex("0x" + value.toString(16).padStart(16, "0"));

test("the reader of a reserve message takes the good bytes of every good case, and refuses them as length with one byte less, with one more and with none", () => {
  const cases = goodReserves();
  for (const label of reserveLabels) assert.ok(cases.some((c) => c.label === label), label);
  for (const c of cases) {
    const bytes = expectedBytes(c.label, c.input);
    assert.equal(reserveReaderSays(c.label, bytes), undefined, c.id);
    assert.equal(reserveReaderSays(c.label, bytes.subarray(0, bytes.length - 1)), "length", `${c.id}: one byte less`);
    for (const more of [0x00, 0xff]) assert.equal(reserveReaderSays(c.label, joined(bytes, Uint8Array.of(more))), "length", `${c.id}: one byte more`);
    assert.equal(reserveReaderSays(c.label, joined(bytes, new Uint8Array(32))), "length", `${c.id}: 32 bytes more`);
    assert.equal(reserveReaderSays(c.label, bytes.subarray(0, 88)), "length", `${c.id}: the head alone`);
    assert.equal(reserveReaderSays(c.label, new Uint8Array(0)), "length", `${c.id}: no bytes`);
  }
});

test("the reader of new keys takes the number at offset 88 that fits the keys behind it, and refuses every other number as length", () => {
  const cases = goodReserves().filter((c) => c.label === "0x0510");
  assert.deepEqual([...new Set(cases.map((c) => c.input.newKeys.length))].sort(), [4, 5, 6]);
  for (const c of cases) {
    const bytes = expectedBytes(c.label, c.input);
    const keys: number = c.input.newKeys.length;
    assert.equal(bytes[88], keys, c.id);
    for (let count = 0; count < 256; count++) {
      assert.equal(reserveReaderSays(c.label, withBytes(bytes, 88, Uint8Array.of(count))), count === keys ? undefined : "length", `${c.id}: the number ${count} before ${keys} keys`);
    }
    // Without its last key the message is one of a key less, and the old number does not fit it.
    const fewer = bytes.subarray(0, bytes.length - 32);
    assert.equal(reserveReaderSays(c.label, fewer), "length", `${c.id}: a key less under the same number`);
    assert.equal(reserveReaderSays(c.label, withBytes(fewer, 88, Uint8Array.of(keys - 1))), undefined, `${c.id}: a key less under its own number`);
    // "Where an entry ends": the decoder takes every number of keys from 0 on.
    const none = bytes.subarray(0, 89);
    assert.equal(reserveReaderSays(c.label, none), "length", `${c.id}: no key under the same number`);
    assert.equal(reserveReaderSays(c.label, withBytes(none, 88, Uint8Array.of(0))), undefined, `${c.id}: no key under the number 0`);
  }
});

test("the reader of a reserve message refuses another interface version than 0x0100 as version, and a wrong length before it", () => {
  for (const c of goodReserves()) {
    const bytes = expectedBytes(c.label, c.input);
    assert.ok(bytes[2] === 0x01 && bytes[3] === 0x00, `${c.id}: the good bytes have the version at offset 2`);
    // Section 0 point 7: 0x000a is the version of a draft. 0x0001 has the bytes of 0x0100 in the other order.
    for (const version of ["0x000a", "0x0101", "0x0001", "0x0000", "0xffff"]) {
      const other = withBytes(bytes, 2, fromHex(version));
      assert.equal(reserveReaderSays(c.label, other), "version", `${c.id}: version ${version}`);
      assert.equal(reserveReaderSays(c.label, other.subarray(0, other.length - 1)), "length", `${c.id}: version ${version} and one byte less`);
    }
  }
});

test("the reader of a reserve message refuses as previous-hash a hash that is not zero under number 1 and 32 zero bytes under any later number", () => {
  for (const c of goodReserves()) {
    const bytes = expectedBytes(c.label, c.input);
    const asFirst = withBytes(withBytes(bytes, 40, number8(1n)), 48, zero);
    assert.equal(reserveReaderSays(c.label, asFirst), undefined, `${c.id}: number 1 with 32 zero bytes`);
    // A single byte that is not zero, at each of the 32 places of the hash.
    for (let at = 48; at < 80; at++) {
      for (const value of [0x01, 0x80]) assert.equal(reserveReaderSays(c.label, withBytes(asFirst, at, Uint8Array.of(value))), "previous-hash", `${c.id}: number 1 with byte ${at} of the hash at ${value}`);
    }
    // Every later number: 2, 3, one that is 1 in a higher byte, and the last one.
    for (const number of [2n, 3n, 257n, 2n ** 24n + 1n, 2n ** 32n - 1n]) {
      const later = withBytes(asFirst, 40, number8(number));
      assert.equal(reserveReaderSays(c.label, later), "previous-hash", `${c.id}: number ${number} with 32 zero bytes`);
      for (const at of [48, 79]) assert.equal(reserveReaderSays(c.label, withBytes(later, at, Uint8Array.of(0x01))), undefined, `${c.id}: number ${number} with byte ${at} of the hash at 1`);
    }
  }
});

// ---- Actions and the other signed messages of round 2b.

test("two actions that differ only in the code differ in the two bytes at offset 58 and nowhere else, for both pairs of one length", (t) => {
  // Section 9: 0x0008 and 0x000f have 108 bytes with a hash at offset 76. Point 4 of ADR-113:
  // 0x0013 and 0x001c have 88 bytes with an amount at offset 76.
  const pairs: [first: string, second: string, total: number][] = [
    ["action-0008", "action-000f", 108],
    ["action-0013", "action-001c", 88],
  ];
  const worked = workedOut(t, pairs.flatMap(([first, second]) => [plain(first), plain(second)]));
  // The values of an input without its code. The name of the one own value differs too.
  const values = (c: Worked): string[] => Object.keys(c.input).filter((name) => name !== "actionCode").map((name) => c.input[name]).sort();
  for (const [i, [, , total]] of pairs.entries()) {
    const [first, second] = [worked[2 * i], worked[2 * i + 1]];
    assert.deepEqual(values(first), values(second), `${first.id} and ${second.id} hold the same values beside the code`);
    assert.notEqual(first.input.actionCode, second.input.actionCode);
    checkHashed(first);
    checkHashed(second);
    const [a, b] = [fromHex(first.bytes!), fromHex(second.bytes!)];
    assert.deepEqual([a.length, b.length], [total, total]);
    const differing = [...a.keys()].filter((at) => a[at] !== b[at]);
    assert.ok(differing.length > 0 && differing.every((at) => at === 58 || at === 59), `${second.id}: only the bytes of the code differ`);
    assert.ok(first.result !== second.result && first.signed !== second.signed, `${second.id}: result and signed bytes differ`);
  }
});

test("the samples of section 9 have the bytes that the ADR counts", (t) => {
  // From "Done means" and the tables of section 9, and from point 4 of ADR-113 for 0x001c. The
  // test message of a file has one length for all five kinds of key.
  const samples: [id: string, bytes: number][] = [
    ["first-list-1", 22],
    ["first-list-127", 2542],
    ["list-update-1-and-1", 156],
    ["list-update-removal-only", 136],
    ["list-update-100-and-500", 12116],
    ["action-0008", 108],
    ["action-000f", 108],
    ["action-0013", 88],
    ["action-001c", 88],
    ["action-001b-zero-both", 128],
    ["key-record-0001", 5372],
    ["pay-address-0001", 118],
    ["key-test-main", 79],
    ...["1", "2", "3", "4", "5"].map((kind): [string, number] => [`file-test-kind-${kind}`, 69]),
    ["name-and-keys-1", 5343 + 1],
    ["name-and-keys-255", 5343 + 255],
  ];
  const cases = samples.map(([id]) => plain(id));
  const addresses = (id: string, list: string): number => plain(id).input[list].length;
  assert.deepEqual([addresses("first-list-1", "addresses"), addresses("first-list-127", "addresses")], [1, 127]);
  assert.deepEqual([addresses("list-update-removal-only", "additions"), addresses("list-update-removal-only", "removals")], [0, 1]);
  assert.deepEqual(["name-and-keys-1", "name-and-keys-255"].map((id) => bytesOf(plain(id).input.networkName)), [1, 255]);
  const zeroBoth = plain("action-001b-zero-both").input;
  assert.deepEqual([zeroBoth.newOracleContract, zeroBoth.codeHash], [address20(0), bytes32("00")]);
  for (const [i, c] of workedOut(t, cases).entries()) {
    checkHashed(c);
    assert.equal(bytesOf(c.bytes!), samples[i][1], c.id);
  }
});

test("the program works out the two numbers of a list update, the node name of a key record and the length of a network name", (t) => {
  // The three good updates of the inputs, and the sample with 100 additions and 500 removals.
  const updates = ["list-update-1-and-1", "list-update-removal-only", "list-update-2-and-3", "list-update-100-and-500"].map(plain);
  assert.deepEqual(updates.map((c) => [c.input.additions.length, c.input.removals.length]), [[1, 1], [0, 1], [2, 3], [100, 500]]);
  const record = plain("key-record-0001");
  const otherLink = changed(record.id, "another link key", (c) => (c.input.linkKey = otherLastDigit(c.input.linkKey)));
  const otherVote = changed(record.id, "another voting key", (c) => (c.input.votingKeyMlDsa = otherLastDigit(c.input.votingKeyMlDsa)));
  const names = [plain("name-and-keys-1"), plain("name-and-keys-255"), changed("name-and-keys-1", "a name of 2 bytes", (c) => (c.input.networkName = "0x7374"))];
  const worked = workedOut(t, [...updates, record, otherLink, otherVote, ...names]);
  for (const c of worked) checkHashed(c);
  for (const c of worked.slice(0, 4)) {
    const bytes = fromHex(c.bytes!);
    assert.ok(bytes[112] * 256 + bytes[113] === c.input.additions.length, `${c.id}: the number of additions at offset 112`);
    assert.ok(bytes[114] * 256 + bytes[115] === c.input.removals.length, `${c.id}: the number of removals at offset 114`);
  }
  // Section 9: the node name is Keccak-256 of label 0x0806 and the link key, so only the link key changes it.
  const nodeName = (c: Worked): string => hex(fromHex(c.bytes!).subarray(92, 124));
  const expected = (c: Worked): string => hex(keccak256(Uint8Array.from(Buffer.concat([fromHex("0x0806"), fromHex(c.input.linkKey)]))));
  const [first, link, vote] = worked.slice(4, 7);
  assert.equal(bytesOf(first.input.linkKey), 2594 - 2, "the link key and the label have the 2,594 bytes of 0x0806");
  for (const c of [first, link, vote]) assert.ok(nodeName(c) === expected(c), `${c.id}: the node name at offset 92`);
  assert.ok(nodeName(link) !== nodeName(first) && nodeName(vote) === nodeName(first), "only the link key changes the node name");
  for (const c of worked.slice(7)) {
    const bytes = fromHex(c.bytes!);
    const name = fromHex(c.input.networkName);
    assert.ok(bytes[2] === name.length, `${c.id}: the length of the name at offset 2`);
    assert.ok(hex(bytes.subarray(3, 3 + name.length)) === c.input.networkName, `${c.id}: the name at offset 3`);
  }
  assert.deepEqual(worked.slice(7).map((c) => bytesOf(c.input.networkName)), [1, 255, 2]);
});

test("extraBytes with any byte makes the length of an action wrong, and without a byte the action is as without the field", (t) => {
  // Section 9: the old forms of 0x0008 and 0x000f had 148 and 116 bytes, 40 and 8 more than today.
  assert.deepEqual(["action-0008-old-148-bytes", "action-000f-old-116-bytes"].map((id) => bytesOf(plain(id).input.extraBytes)), [148 - 108, 116 - 108]);
  const bases = ["action-0002", "action-0008", "action-000f"].map(plain);
  const none = bases.map((base) => changed(base.id, "no extra byte", (c) => (c.input.extraBytes = "0x")));
  const one = bases.map((base) => changed(base.id, "one extra byte", (c) => (c.input.extraBytes = "0x00")));
  const worked = workedOut(t, [...bases, ...none, ...one]);
  for (const [i, base] of worked.slice(0, 3).entries()) {
    const [same, refused] = [worked[3 + i], worked[6 + i]];
    checkHashed(base);
    assert.deepEqual(Object.keys(same), Object.keys(base), same.id);
    assert.ok(same.bytes === base.bytes && same.result === base.result && same.signed === base.signed, `${same.id}: as without the field`);
    checkRefused(refused, "length");
  }
});

test("a list update counts 65,535 additions and removals in its 2 bytes, and the program stops at one more", (t) => {
  const full = changed("list-update-1-and-1", "65535 additions and removals", (c) => Object.assign(c.input, { additions: rising(1, 65535), removals: rising(1, 65535) }));
  const [worked] = workedOut(t, [full]);
  checkHashed(worked);
  const bytes = fromHex(worked.bytes!);
  assert.ok([112, 113, 114, 115].every((at) => bytes[at] === 0xff), "both numbers are 0xffff");
  for (const list of ["additions", "removals"]) {
    const more = changed("list-update-1-and-1", `65536 ${list}`, (c) => (c.input[list] = rising(1, 65536)));
    stops(runOn(t, [plain("list-update-1-and-1"), more]), `case ${more.id}: the number of ${list} does not fit 2 bytes`);
  }
});

// ---- Paths by key. The examples of ADR-112 are the known answers from outside.

const key32 = (key: bigint): string => "0x" + key.toString(16).padStart(64, "0");
const keyNodeLabels = ["0x0402", "0x0404"];

// The key of the fifth example: first byte 0x1b, last byte 0xe4, 30 zero bytes between them.
const exampleKey = BigInt("0x1b" + "00".repeat(30) + "e4");

// Point 2: at a level the own child is (key >> 2l) & 3, and sibling k is child k if k is lower
// than the own child, otherwise child k + 1. What comes back is the index of that child at its level.
function siblingAt(key: bigint, level: number, k: number): bigint {
  const own = (key >> BigInt(2 * level)) & 3n;
  const child = BigInt(k) < own ? BigInt(k) : BigInt(k) + 1n;
  return ((key >> BigInt(2 * level + 2)) << 2n) | child;
}

// A tree by key in which these siblings of the key's path are filled, and its own leaf if one is given.
function treeBeside(key: bigint, filled: [level: number, k: number, value: string][], leaf?: string): Fields {
  const input: Fields = { leaves: leaf === undefined ? [] : [{ key: key32(key), leaf }], nodes: [], pathOf: { key: key32(key) } };
  for (const [level, k, value] of filled) {
    const index = siblingAt(key, level, k);
    if (level === 0) input.leaves.push({ key: key32(index), leaf: value });
    else input.nodes.push({ level: String(level), index: String(index), node: value });
  }
  return input;
}

// The rows of the ADR's table: level, k, bit, byte and the value in that byte.
const exampleRows: [level: number, k: number, bit: number, byte: number, value: number][] = [
  [0, 0, 0, 47, 0x01],
  [2, 1, 7, 47, 0x80],
  [2, 2, 8, 46, 0x01],
  [127, 2, 383, 0, 0x80],
];

test("the four rows of ADR-112: a single sibling that is not zero sets its bit in its byte of the map", (t) => {
  const sibling = bytes32("a5");
  const cases = keyNodeLabels.flatMap((label) =>
    exampleRows.map(([level, k]) => ({ id: `${label}, level ${level}, k ${k}`, label, input: treeBeside(exampleKey, [[level, k, sibling]]) })),
  );
  const worked = workedOut(t, cases);
  assert.equal(worked.length, 8);
  for (const [i, c] of worked.entries()) {
    const [level, k, bit, byte, value] = exampleRows[i % exampleRows.length];
    assert.equal(3 * level + k, bit, c.id);
    const map = new Uint8Array(48);
    map[byte] = value;
    assert.ok(c.path === hex(map) + sibling.slice(2), `${c.id}: the path is the map of the row and the sibling`);
    checkTree(c);
  }
});

// The fifth example: child 1 and child 3 at level 2, and child 3 at level 127, in that order.
const fifth: [level: number, k: number, value: string][] = [[2, 1, bytes32("11")], [2, 2, bytes32("22")], [127, 2, bytes32("33")]];
const fifthPath = (() => {
  const map = new Uint8Array(48);
  [map[0], map[46], map[47]] = [0x80, 0x01, 0x80];
  return hex(map) + fifth.map(([, , value]) => value.slice(2)).join("");
})();

test("the fifth example of ADR-112: its map and the 144 bytes of its path, for an entry and for an absent one", (t) => {
  assert.deepEqual(fifth.map(([level, k]) => siblingAt(exampleKey, level, k) & 3n), [1n, 3n, 3n]);
  assert.equal((fifthPath.length - 2) / 2, 144);
  const cases = keyNodeLabels.flatMap((label) => [
    { id: `${label}, absent`, label, input: treeBeside(exampleKey, fifth) },
    { id: `${label}, entry`, label, input: treeBeside(exampleKey, fifth, bytes32("01")) },
  ]);
  const worked = workedOut(t, cases);
  assert.equal(worked.length, 4);
  for (const c of worked) {
    assert.ok(c.path === fifthPath, `${c.id}: the path is that of the example`);
    checkTree(c);
  }
  assert.ok(worked[0].result !== worked[1].result && worked[0].result !== worked[2].result, "the roots differ");
});

test("a path by key is worked out for a filled and for an empty place of a tree that the inputs ask only the root of", (t) => {
  const cases = ["spend-labels-root-2", "disputed-root-2"].flatMap((id) => [
    changed(id, "path of its first leaf", (c) => (c.input.pathOf = { key: c.input.leaves[0].key })),
    changed(id, "path of the empty place beside it", (c) => (c.input.pathOf = { key: otherLastDigit(c.input.leaves[0].key) })),
  ]);
  for (const id of ["spend-labels-root-empty", "disputed-root-empty"]) {
    cases.push(changed(id, "path of a key", (c) => (c.input.pathOf = { key: key32(exampleKey) })));
  }
  const worked = workedOut(t, cases);
  for (const c of worked) {
    assert.ok(c.path !== undefined, `${c.id}: path`);
    checkTree(c);
  }
  // In an empty tree the path is a map of 48 zero bytes, and nothing is hashed.
  for (const c of worked.slice(4)) {
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "result", "path"], c.id);
    assert.ok(c.result === hex(zero) && c.path === "0x" + "00".repeat(48), c.id);
  }
});

// The tree of the fifth example as a good case of each label. Its siblings 7, 8 and 383 are not
// zero, and every other one is.
made.push(
  { id: "example-entry", label: "0x0402", input: treeBeside(exampleKey, fifth, bytes32("01")) },
  { id: "example-absent", label: "0x0404", input: treeBeside(exampleKey, fifth) },
);

test("a path by key that is shown as it is, or for a key that it also fits, stays good", (t) => {
  const cases = [
    plain("example-entry"),
    changed("example-entry", "shown for its own key", (c) => (c.input.shownFor = { key: key32(exampleKey) })),
    changed("example-entry", "sibling 7 as it is", (c) => (c.input.changedSibling = { sibling: "7", value: bytes32("11") })),
    changed("example-entry", "sibling 383 as it is", (c) => (c.input.changedSibling = { sibling: "383", value: bytes32("33") })),
    plain("example-absent"),
    changed("example-absent", "shown for the empty place beside it", (c) => (c.input.shownFor = { key: key32(exampleKey ^ 1n) })),
  ];
  const worked = workedOut(t, cases);
  for (const [i, c] of worked.entries()) {
    const base = worked[i < 4 ? 0 : 4];
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "result", "path"], c.id);
    assert.ok(c.bytes === base.bytes && c.result === base.result && c.path === fifthPath, `${c.id}: as without`);
  }
});

// ---- The reader of a path by key alone, on bytes. Each refused path stands next to the honest one.

type Shown = { label: string; key: bigint; leaf: Uint8Array; root: Uint8Array; siblings: Uint8Array[]; honest: Uint8Array };

function shownOfCase(id: string): Shown {
  const { label, input } = plain(id);
  const { result, siblings, path } = expectedTree(label, input);
  const leaf = input.leaves.find((leaf: Fields) => leaf.key === input.pathOf.key)?.leaf ?? bytes32("00");
  return { label, key: BigInt(input.pathOf.key), leaf: fromHex(leaf), root: result, siblings: siblings!, honest: path! };
}

// Whether the reader takes the path. A refusal must have the reason path.
function reads(shown: Shown, path: Uint8Array, key = shown.key): boolean {
  try {
    readPath(shown.label, path, key, shown.leaf, shown.root);
    return true;
  } catch (error) {
    assert.ok(error instanceof Refused && error.message === "path", "a refusal of the reader has the reason path");
    return false;
  }
}

const joined = (...parts: Uint8Array[]): Uint8Array => Uint8Array.from(Buffer.concat(parts));
const entryAndAbsent = (): Shown[] => ["example-entry", "example-absent"].map(shownOfCase);
const emptyTree: Shown = { label: "0x0402", key: exampleKey, leaf: zero, root: zero, siblings: [], honest: new Uint8Array(48) };

test("the reader takes the honest path of an entry, of an absent one and of an empty tree", () => {
  for (const shown of [...entryAndAbsent(), emptyTree]) assert.ok(reads(shown, shown.honest), shown.label);
  const [entry, absent] = entryAndAbsent();
  assert.ok(hex(entry.honest) === fifthPath && hex(absent.honest) === fifthPath, "both are the path of the fifth example");
  assert.ok(hex(entry.root) !== hex(absent.root), "the roots differ");
});

test("the reader refuses a set bit with 32 zero bytes, where the root would still be right", () => {
  for (const shown of entryAndAbsent()) {
    assert.ok(reads(shown, shown.honest), shown.label);
    for (const sibling of [0, 6, 9, 382]) {
      const sent = notZero(shown.siblings);
      assert.equal(sent[sibling], false);
      sent[sibling] = true;
      const path = pathByKey(shown.siblings, sent);
      assert.equal(path.length, shown.honest.length + 32);
      assert.ok(!reads(shown, path), `${shown.label}: zero sibling ${sibling} sent`);
    }
  }
});

test("the reader refuses bytes left over: 32 and 1", () => {
  for (const shown of [...entryAndAbsent(), emptyTree]) {
    assert.ok(reads(shown, shown.honest), shown.label);
    for (const more of [fromHex(bytes32("ee")), zero, Uint8Array.of(0xee), Uint8Array.of(0)]) {
      assert.ok(!reads(shown, joined(shown.honest, more)), `${shown.label}: ${more.length} left over`);
    }
  }
});

test("the reader refuses bytes that are missing: 32 and 1", () => {
  for (const shown of entryAndAbsent()) {
    assert.ok(reads(shown, shown.honest), shown.label);
    for (const fewer of [32, 1]) {
      assert.ok(!reads(shown, shown.honest.subarray(0, shown.honest.length - fewer)), `${shown.label}: ${fewer} missing`);
    }
  }
});

test("the reader refuses fewer than 48 bytes", () => {
  assert.ok(reads(emptyTree, emptyTree.honest));
  for (const length of [47, 16, 0]) assert.ok(!reads(emptyTree, new Uint8Array(length)), `${length} zero bytes`);
  for (const shown of entryAndAbsent()) assert.ok(!reads(shown, shown.honest.subarray(0, 47)), `${shown.label}: 47 bytes of the map`);
});

test("the reader refuses a changed sibling", () => {
  for (const shown of entryAndAbsent()) {
    assert.ok(reads(shown, shown.honest), shown.label);
    for (const sibling of [7, 8, 383]) {
      const siblings = shown.siblings.map((value, n) => (n === sibling ? value.map((byte, i) => (i === 31 ? byte ^ 1 : byte)) : value));
      assert.ok(!reads(shown, pathByKey(siblings, notZero(siblings))), `${shown.label}: sibling ${sibling} changed`);
    }
  }
});

test("the reader refuses the path for another key", () => {
  for (const shown of entryAndAbsent()) {
    assert.ok(reads(shown, shown.honest), shown.label);
    for (const level of [2, 64, 127]) {
      for (const other of [1n, 2n, 3n]) {
        assert.ok(!reads(shown, shown.honest, shown.key ^ (other << BigInt(2 * level))), `${shown.label}: another child at level ${level}`);
      }
    }
  }
  // At levels 0 and 1 every sibling is zero, so only the entry's leaf tells the keys apart there.
  const [entry, absent] = entryAndAbsent();
  for (const other of [1n, 2n, 3n, 4n, 8n, 12n]) {
    assert.ok(!reads(entry, entry.honest, entry.key ^ other), "the entry, for another child at level 0 or 1");
    assert.ok(reads(absent, absent.honest, absent.key ^ other), "the absent one, for an empty place under the same empty node");
  }
});

test("the reader refuses a path with a sibling left out", () => {
  for (const shown of entryAndAbsent()) {
    assert.ok(reads(shown, shown.honest), shown.label);
    for (const sibling of [7, 8, 383]) {
      const sent = notZero(shown.siblings);
      assert.equal(sent[sibling], true);
      sent[sibling] = false;
      const path = pathByKey(shown.siblings, sent);
      assert.equal(path.length, shown.honest.length - 32);
      assert.ok(!reads(shown, path), `${shown.label}: sibling ${sibling} left out`);
    }
  }
});

test("the reader refuses siblings in another order and a bit beside its own", () => {
  for (const shown of entryAndAbsent()) {
    assert.ok(reads(shown, shown.honest), shown.label);
    const [map, first, second, third] = [0, 48, 80, 112].map((from, i) => shown.honest.subarray(from, i === 0 ? 48 : from + 32));
    assert.ok(!reads(shown, joined(map, second, first, third)), `${shown.label}: the first two siblings in the other order`);
    assert.ok(!reads(shown, joined(map, first, third, second)), `${shown.label}: the last two siblings in the other order`);
    for (const [from, to] of [[7, 6], [8, 9], [383, 382]]) {
      const siblings = [...shown.siblings];
      [siblings[from], siblings[to]] = [siblings[to], siblings[from]];
      assert.ok(!reads(shown, pathByKey(siblings, notZero(siblings))), `${shown.label}: sibling ${from} under bit ${to}`);
    }
  }
});

// ---- Refusals that inputs.json has no case for. One changed field each.

const withSibling = (c: Case, sibling: string, value: string): void => {
  c.input.changedSibling = { sibling, value };
};

// The four fields for the map of a path by key, each with a sibling of the kind it asks for in the
// tree of the fifth example. With the two older fields they are the six that show a path otherwise.
const faultOf: Record<string, Fields> = {
  omittedSibling: { sibling: "7" },
  zeroSibling: { sibling: "0" },
  cutSibling: { sibling: "383" },
  extraSibling: { value: bytes32("ee") },
};
const shownOf: Record<string, Fields> = {
  shownFor: { key: key32(exampleKey) },
  changedSibling: { sibling: "7", value: bytes32("11") },
  ...faultOf,
};

const refusing: [reason: string, c: Case][] = [
  ["deposit-number", changed("number-deposit-0001", "deposit number 0", (c) => (c.input.depositNumber = "0"))],
  ["deposit-number", changed("number-deposit-0001", "deposit number 2^32", (c) => (c.input.depositNumber = String(2n ** 32n)))],
  ["deposit-number", changed("number-deposit-0001", "deposit number 2^64", (c) => (c.input.depositNumber = String(2n ** 64n)))],
  ["deposit-number", changed("deposit-leaf-0001", "deposit number 2^64", (c) => (c.input.depositNumber = String(2n ** 64n)))],
  ["position", changed("deposit-leaf-0001", "position 2^64", (c) => (c.input.position = String(2n ** 64n)))],
  ["amount", changed("note-0001", "amount 2^96 + 1", (c) => (c.input.amount = String(2n ** 96n + 1n)))],
  ["position", changed("notes-root-1", "leaf at 2^34", (c) => (c.input.leaves[0].position = String(2n ** 34n)))],
  ["position", changed("keys-root", "leaf at 4^8", (c) => (c.input.leaves[0].position = "65536"))],
  ["position", changed("keys-path-0", "path of 4^8", (c) => (c.input.pathOf.position = "65536"))],
  ["position", changed("keys-path-0", "shown for 4^8", (c) => (c.input.shownFor = { position: "65536" }))],
  ["position", changed("lines-path-last", "path of 4^11", (c) => (c.input.pathOf.position = "4194304"))],
  ["position", changed("answers-path-last", "path of 4^7", (c) => (c.input.pathOf.position = "16384"))],
  ["position", changed("deposits-path-1", "note position 2^34 in a leaf", (c) => (c.input.leaves[0].position = String(2n ** 34n)))],
  ["deposit-number", changed("deposits-root-1", "leaf at 0", (c) => (c.input.leaves[0].depositNumber = "0"))],
  ["deposit-number", changed("deposits-root-1", "leaf at 2^32", (c) => (c.input.leaves[0].depositNumber = String(2n ** 32n)))],
  ["deposit-number", changed("deposits-path-1", "shown for 0", (c) => (c.input.shownFor = { depositNumber: "0" }))],
  ["deposit-number", changed("deposits-path-1", "shown for 2^32", (c) => (c.input.shownFor = { depositNumber: String(2n ** 32n) }))],
  ["length", changed("notes-root-1", "short leaf", (c) => (c.input.leaves[0].leaf = c.input.leaves[0].leaf.slice(0, -2)))],
  ["length", changed("notes-root-1", "long leaf", (c) => (c.input.leaves[0].leaf += "00"))],
  ["length", changed("notes-path-0", "short node", (c) => (c.input.nodes[1].node = c.input.nodes[1].node.slice(0, -2)))],
  ["length", changed("notes-path-0", "long node", (c) => (c.input.nodes[1].node += "00"))],
  ["length", changed("spend-labels-root-2", "short key", (c) => (c.input.leaves[1].key = c.input.leaves[1].key.slice(0, -2)))],
  ["length", changed("disputed-root-2", "long key", (c) => (c.input.leaves[1].key += "00"))],
  ["length", changed("spend-labels-root-2", "no key bytes", (c) => (c.input.leaves[1].key = "0x"))],
  ["length", changed("deposits-path-1", "short note leaf in a leaf", (c) => (c.input.leaves[0].noteLeaf = c.input.leaves[0].noteLeaf.slice(0, -2)))],
  ["length", changed("notes-3-leaves-path-0", "short changed sibling", (c) => withSibling(c, "0", c.input.leaves[1].leaf.slice(0, -2)))],
  ["length", changed("notes-3-leaves-path-0", "long changed sibling", (c) => withSibling(c, "0", c.input.leaves[1].leaf + "00"))],
  ["path", changed("notes-3-leaves-path-0", "an empty sibling filled", (c) => withSibling(c, "50", bytes32("ee")))],
  ["path", changed("notes-3-leaves-path-0", "a filled sibling emptied", (c) => withSibling(c, "1", bytes32("00")))],
  ["path", changed("notes-3-leaves-path-0", "shown for a place in another branch", (c) => (c.input.shownFor = { position: "4" }))],
  ...["keys-path-0", "lines-path-last", "answers-path-last", "deposits-path-1"].flatMap((id): [string, Case][] => [
    ["path", changed(id, "a changed sibling", (c) => withSibling(c, "0", bytes32("ee")))],
    ["path", changed(id, "shown for another place", (c) => (c.input.shownFor = { [treeOf[c.label].place]: "2" }))],
  ]),
  // Codes and the version: the numbers just outside those that the ADR names, and the largest that fits.
  ...["0", "4", "65535"].map((kind): [string, Case] => ["unknown-code", changed("spend-label-leaf-slow", `kind ${kind}`, (c) => (c.input.kind = kind))]),
  ...["0", "3", "65535"].flatMap((code): [string, Case][] => [
    ["unknown-code", changed("answer-leaf-pay", `queue ${code}`, (c) => (c.input.queue = code))],
    ["unknown-code", changed("answer-leaf-pay", `answer ${code}`, (c) => (c.input.answer = code))],
    ["unknown-code", changed("answers-path-last", `queue ${code} in a leaf`, (c) => (c.input.leaves[1].queue = code))],
    ["unknown-code", changed("answers-path-last", `answer ${code} in a leaf`, (c) => (c.input.leaves[1].answer = code))],
  ]),
  ...["0", "2", "255"].map((version): [string, Case] => ["version", changed("note-0001", `version ${version}`, (c) => (c.input.version = version))]),
  // Paths by key. Each fault is in the bytes that are shown, and the reader finds it.
  ...["example-entry", "example-absent"].flatMap((id): [string, Case][] => [
    ...["7", "8", "383"].map((sibling): [string, Case] => ["path", changed(id, `sibling ${sibling} left out`, (c) => (c.input.omittedSibling = { sibling }))]),
    ...["0", "9", "382"].map((sibling): [string, Case] => ["path", changed(id, `zero sibling ${sibling} sent`, (c) => (c.input.zeroSibling = { sibling }))]),
    ["path", changed(id, "the last sibling cut", (c) => (c.input.cutSibling = { sibling: "383" }))],
    ["path", changed(id, "32 bytes more", (c) => (c.input.extraSibling = { value: bytes32("ee") }))],
    ["path", changed(id, "32 zero bytes more", (c) => (c.input.extraSibling = { value: bytes32("00") }))],
    ["path", changed(id, "sibling 8 changed", (c) => withSibling(c, "8", bytes32("ee")))],
    ["path", changed(id, "sibling 8 changed to zero bytes", (c) => withSibling(c, "8", bytes32("00")))],
    ["path", changed(id, "shown for a key with another child at level 2", (c) => (c.input.shownFor = { key: key32(exampleKey ^ 32n) }))],
    ["path", changed(id, "shown for a key with another child at level 127", (c) => (c.input.shownFor = { key: key32(exampleKey ^ (1n << 254n)) }))],
    ["length", changed(id, "31 bytes more", (c) => (c.input.extraSibling = { value: bytes32("ee").slice(0, -2) }))],
    ["length", changed(id, "33 bytes more", (c) => (c.input.extraSibling = { value: bytes32("ee") + "ee" }))],
    ["length", changed(id, "no bytes more", (c) => (c.input.extraSibling = { value: "0x" }))],
    ["length", changed(id, "sibling 8 changed to 31 bytes", (c) => withSibling(c, "8", bytes32("ee").slice(0, -2)))],
    ["length", changed(id, "sibling 8 changed to 33 bytes", (c) => withSibling(c, "8", bytes32("ee") + "ee"))],
    ["length", changed(id, "path of a short key", (c) => (c.input.pathOf.key = c.input.pathOf.key.slice(0, -2)))],
    ["length", changed(id, "shown for a long key", (c) => (c.input.shownFor = { key: key32(exampleKey) + "00" }))],
  ]),
  ["path", changed("example-entry", "shown for the empty place beside it", (c) => (c.input.shownFor = { key: key32(exampleKey ^ 1n) }))],
];

// Round 2a. Section 5: a tag and a line.
for (const id of ["tag-0001", "line-0001"]) {
  refusing.push(
    // Their quick fee is 12,000 and their tip 3,400.
    ["fee-above-share", changed(id, "share one below fee and tip", (c) => (c.input.share = "15399"))],
    ["amount", changed(id, "share 2^96", (c) => (c.input.share = String(two96)))],
    ...feeAndTip.flatMap((name) =>
      ["101", "123", "12300"].map((digits): [string, Case] => ["digits", changed(id, `${name} ${digits}`, (c) => (c.input[name] = digits))]),
    ),
  );
}
for (const id of ["tag-no-fee-no-change", "line-no-fee-no-change"]) {
  refusing.push(["share-zero", changed(id, "share 0", (c) => (c.input.share = "0"))]);
}
for (const id of ["tag-largest-share", "line-largest-share"]) {
  // Their quick fee is 79 x 10^27. With a tip of 10^27 the sum is 80 x 10^27, above 2^96: cut
  // to 12 bytes it would be below the share.
  refusing.push(["fee-above-share", changed(id, "fee and tip above 2^96", (c) => (c.input.payoutTip = "1" + "0".repeat(27)))]);
  for (const name of feeAndTip) {
    refusing.push(
      ["digits", changed(`${id}-no-fee`, `${name} 2^96 - 1`, (c) => (c.input[name] = String(two96 - 1n)))],
      ["amount", changed(`${id}-no-fee`, `${name} 2^96`, (c) => (c.input[name] = String(two96)))],
    );
  }
}
// Every hex field of every new label, one byte shorter and one byte longer. The interface
// version is one of them.
for (const label of round2a) {
  const base = firstGood(label, false);
  for (const [name, value] of Object.entries(base.input)) {
    if (typeof value !== "string" || !value.startsWith("0x")) continue;
    refusing.push(
      ["length", changed(base.id, `short ${name}`, (c) => (c.input[name] = value.slice(0, -2)))],
      ["length", changed(base.id, `long ${name}`, (c) => (c.input[name] = value + "00"))],
    );
  }
}
// Section 0 point 7: 0x000a is the version of a draft. 0x0001 has the bytes of 0x0100 in the other order.
for (const label of signedLabels) {
  const { id } = firstGood(label, false);
  for (const version of ["0x000a", "0x0101", "0x0001", "0x0000", "0xffff"]) {
    refusing.push(["version", changed(id, `interface version ${version}`, (c) => (c.input.interfaceVersion = version))]);
  }
  refusing.push(["length", changed(id, "interface version without bytes", (c) => (c.input.interfaceVersion = "0x"))]);
}
// Sections 1 and 4: 1 to 32 lines, and a fault in the last line of several.
for (const id of ["lines-1", "lines-32", "quick-batch-1", "quick-batch-32"]) {
  refusing.push(["line-count", changed(id, "no lines", (c) => (c.input.lines = []))]);
}
for (const id of ["lines-2", "lines-32", "quick-batch-2", "quick-batch-32"]) {
  const inLast = (reason: string, what: string, change: (line: Fields) => void): [string, Case] => [
    reason,
    changed(id, `${what} in the last line`, (c) => change(c.input.lines.at(-1))),
  ];
  refusing.push(
    inLast("share-zero", "share 0 without fee and tip", (line) => Object.assign(line, { share: "0", quickFee: "0", payoutTip: "0" })),
    inLast("fee-above-share", "share one below fee and tip", (line) => (line.share = String(BigInt(line.quickFee) + BigInt(line.payoutTip) - 1n))),
    inLast("digits", "quick fee 101", (line) => (line.quickFee = "101")),
    inLast("digits", "tip 12300", (line) => (line.payoutTip = "12300")),
    inLast("amount", "share 2^96", (line) => (line.share = String(two96))),
    inLast("length", "short withdrawal tag", (line) => (line.withdrawalTag = line.withdrawalTag.slice(0, -2))),
    inLast("length", "long receiver", (line) => (line.receiver += "00")),
    inLast("length", "short change note hash", (line) => (line.changeNoteHash = line.changeNoteHash.slice(0, -2))),
  );
  if (id.endsWith("-32")) {
    refusing.push(["line-count", changed(id, "33 lines", (c) => c.input.lines.push({ ...c.input.lines[0], marker: bytes32("ee") }))]);
  }
}
// Section 9: the keys of a seat have 40 and 32 bytes.
for (const name of ["leanSphincsKey", "slhDsaKey"]) {
  refusing.push(
    ["length", changed("validator-set-full", `short ${name} in the last seat`, (c) => (c.input.seats[19][name] = c.input.seats[19][name].slice(0, -2)))],
    ["length", changed("validator-set-full", `long ${name} in the last seat`, (c) => (c.input.seats[19][name] += "00"))],
  );
}
refusing.push(
  [
    "length",
    changed("validator-set-full", "the keys of the last seat in the other order", (c) => {
      const { leanSphincsKey, slhDsaKey } = c.input.seats[19];
      c.input.seats[19] = { leanSphincsKey: slhDsaKey, slhDsaKey: leanSphincsKey };
    }),
  ],
  // Sections 3, 6 and 7: the numbers just outside those that the ADR names, and the largest that fits.
  ...["0", "5", "65535"].map((kind): [string, Case] => ["unknown-code", changed("root-normal", `kind ${kind}`, (c) => (c.input.kind = kind))]),
  ...["0", "3", "255"].map((kind): [string, Case] => ["unknown-code", changed("record-request", `kind ${kind}`, (c) => (c.input.kind = kind))]),
  ...["0", "2", "255"].map((version): [string, Case] => ["version", changed("deposit-with-pack", `note version ${version}`, (c) => (c.input.version = version))]),
  ...["0", String(2n ** 32n), String(2n ** 64n)].map((number): [string, Case] => [
    "deposit-number",
    changed("deposit-with-pack", `deposit number ${number}`, (c) => (c.input.depositNumber = number)),
  ]),
  ...["amountReceived", "amountCredited"].map((name): [string, Case] => ["amount", changed("deposit-with-pack", `${name} 2^96`, (c) => (c.input[name] = String(two96)))]),
  ...["amount", "alreadyTaken"].map((name): [string, Case] => ["amount", changed("record-request", `${name} 2^96`, (c) => (c.input[name] = String(two96)))]),
  ...[2n ** 34n, 2n ** 64n].map((position): [string, Case] => ["position", changed("record-request", `position ${position}`, (c) => (c.input.position = String(position)))]),
);

// Round 2b. Every hex field of every new label and of every action code, one byte shorter and
// one byte longer. The code of an action is left out here, because another code is another
// layout, and so is the network name, because a name of another length is a good message.
const beforeHexFields2b = refusing.length;
for (const base of firstOfEachLayout(round2b)) {
  for (const [name, value] of Object.entries(base.input)) {
    if (typeof value !== "string" || !value.startsWith("0x") || name === "actionCode" || name === "networkName") continue;
    refusing.push(
      ["length", changed(base.id, `short ${name}`, (c) => (c.input[name] = value.slice(0, -2)))],
      ["length", changed(base.id, `long ${name}`, (c) => (c.input[name] = value + "00"))],
    );
  }
}
const hexFields2b = (refusing.length - beforeHexFields2b) / 2;
// The first and the last address of each list.
for (const [id, list] of [["first-list-127", "addresses"], ["list-update-2-and-3", "additions"], ["list-update-2-and-3", "removals"]]) {
  for (const at of [0, -1]) {
    refusing.push(
      ["length", changed(id, `short address at ${at} of the ${list}`, (c) => (c.input[list].at(at).address = c.input[list].at(at).address.slice(0, -2)))],
      ["length", changed(id, `long address at ${at} of the ${list}`, (c) => (c.input[list].at(at).address += "00"))],
    );
  }
}
const swap = (list: Fields[], first: number, second: number): void => {
  [list[first], list[second]] = [list[second], list[first]];
};
refusing.push(
  // The code of an action has 2 bytes. An action without own values keeps its fields under any code.
  ...["0x", "0x00", "0x000200"].map((code): [string, Case] => ["length", changed("action-0002", `action code ${code}`, (c) => (c.input.actionCode = code))]),
  // Section 9 and point 4 of ADR-113: 0x0000 is no code, 0x0018 is retired, 0x001c is the last.
  ...["0x0000", "0x0018", "0x001d", "0x0200", "0xffff"].map((code): [string, Case] => ["unknown-code", changed("action-0002", `action code ${code}`, (c) => (c.input.actionCode = code))]),
  // The length of an action follows from its code, and a code that is not known gives none.
  ["unknown-code", changed("action-0002", "action code 0x0018 and 8 bytes more", (c) => Object.assign(c.input, { actionCode: "0x0018", extraBytes: "0x8081828384858687" }))],
  // SIE-311 rule 3: main 1, backup 2. Section 9: kind of key, 1 to 5.
  ...["0", "3", "255"].map((keyType): [string, Case] => ["unknown-code", changed("key-test-main", `key type ${keyType}`, (c) => (c.input.keyType = keyType))]),
  ...["0", "6", "255"].map((kind): [string, Case] => ["unknown-code", changed("file-test-kind-1", `kind ${kind}`, (c) => (c.input.kind = kind))]),
  // Section 0 point 4: an amount has 12 bytes.
  ["amount", changed("record-request", "gasDeposit 2^96", (c) => (c.input.gasDeposit = String(two96)))],
  ...actionAmounts.map(([id, name]): [string, Case] => ["amount", changed(id, `${name} 2^96`, (c) => (c.input[name] = String(two96)))]),
  ["amount", changed("action-001c", "newCap 2^128", (c) => (c.input.newCap = String(2n ** 128n)))],
  // Section 9: the network name has 1 to 255 bytes.
  ["length", changed("name-and-keys-1", "no name", (c) => (c.input.networkName = "0x"))],
  ["length", changed("name-and-keys-255", "a name of 256 bytes", (c) => (c.input.networkName += "76"))],
  ["length", changed("name-and-keys-255", "a name of 257 bytes", (c) => (c.input.networkName += "7677"))],
  // Section 9: the addresses of a list are rising, so none stands twice.
  ["order", changed("first-list-2", "the second address one below the first", (c) => (c.input.addresses[1].address = address20(1)))],
  ["order", changed("first-list-2", "one address twice", (c) => (c.input.addresses[1].address = c.input.addresses[0].address))],
  ["order", changed("first-list-127", "the first two addresses in the other order", (c) => swap(c.input.addresses, 0, 1))],
  ["order", changed("first-list-127", "the last two addresses in the other order", (c) => swap(c.input.addresses, 125, 126))],
  ...["additions", "removals"].flatMap((list): [string, Case][] => [
    ["order", changed("list-update-2-and-3", `one of the ${list} twice`, (c) => (c.input[list][1].address = c.input[list][0].address))],
    ["order", changed("list-update-2-and-3", `the last two of the ${list} in the other order`, (c) => swap(c.input[list], c.input[list].length - 2, c.input[list].length - 1))],
  ]),
  // A value that the ADR rules out has the bytes of its field. With other bytes it is a wrong length.
  ["length", changed("pay-address-0001", "19 zero bytes for the pay address", (c) => (c.input.payAddress = "0x" + "00".repeat(19)))],
  ["length", changed("action-0016", "21 zero bytes for the token", (c) => (c.input.token = "0x" + "00".repeat(21)))],
  ["length", changed("action-001b", "a zero oracle address and a short code hash", (c) => Object.assign(c.input, { newOracleContract: address20(0), codeHash: c.input.codeHash.slice(0, -2) }))],
  ["length", changed("action-001b-zero-both", "a short code hash", (c) => (c.input.codeHash = c.input.codeHash.slice(0, -2)))],
  ["length", changed("action-000e", "one byte for the cancelled code", (c) => (c.input.cancelledActionCode = "0x01"))],
);

// Round 2c. Every hex field of the three messages of a reserve, one byte shorter and one byte
// longer, and the first and the last key of a list. The interface version is one of them.
const beforeHexFields2c = refusing.length;
for (const label of reserveLabels) {
  const base = firstGood(label, false);
  for (const [name, value] of Object.entries(base.input)) {
    if (typeof value !== "string" || !value.startsWith("0x")) continue;
    refusing.push(
      ["length", changed(base.id, `short ${name}`, (c) => (c.input[name] = value.slice(0, -2)))],
      ["length", changed(base.id, `long ${name}`, (c) => (c.input[name] = value + "00"))],
    );
  }
}
const hexFields2c = (refusing.length - beforeHexFields2c) / 2;
for (const at of [0, -1]) {
  refusing.push(
    ["length", changed("reserve-new-keys", `short key at ${at}`, (c) => (c.input.newKeys.at(at).key = c.input.newKeys.at(at).key.slice(0, -2)))],
    ["length", changed("reserve-new-keys", `long key at ${at}`, (c) => (c.input.newKeys.at(at).key += "00"))],
  );
}
refusing.push(
  // The README: a number of keys that does not fit the keys that follow. The good message has 5.
  ...["0", "4", "6", "254"].map((count): [string, Case] => ["length", changed("reserve-new-keys", `number of keys ${count}`, (c) => (c.input.numberOfKeys = count))]),
  ["length", changed("reserve-new-keys", "number of keys 1 and no key", (c) => Object.assign(c.input, { newKeys: [], numberOfKeys: "1" }))],
  // Point 3 of ADR-113: the hash is 32 zero bytes as long as the reserve's last number is 0. The
  // first good case of each label names a hash that is not zero, so number 1 cannot name it.
  ...reserveLabels.map((label): [string, Case] => ["previous-hash", changed(firstGood(label, false).id, "sequence number 1", (c) => (c.input.sequenceNumber = "1"))]),
  ...oneByteOf(bytes32("00")).map((hash): [string, Case] => [
    "previous-hash",
    changed("reserve-chain-1-payment", `the hash ${hash.slice(0, 4)} to ${hash.slice(-2)}`, (c) => (c.input.previousMessageHash = hash)),
  ]),
  // SIE-556: every later number that names 32 zero bytes is refused as number 2 is.
  ...reserveLabels.map((label): [string, Case] => ["previous-hash", changed(firstGood(label, false).id, "32 zero bytes for the hash", (c) => (c.input.previousMessageHash = bytes32("00")))]),
  ...["3", String(2n ** 32n - 1n)].map((number): [string, Case] => [
    "previous-hash",
    changed("reserve-fee-rate", `number ${number} with 32 zero bytes for the hash`, (c) => Object.assign(c.input, { sequenceNumber: number, previousMessageHash: bytes32("00") })),
  ]),
  // ADR-114: a set in which a seat has exactly one zero key is invalid as a whole, for each of
  // the two keys, also beside an empty seat.
  ...[0, 7, 19].flatMap((seat) =>
    ["leanSphincsKey", "slhDsaKey"].map((name): [string, Case] => ["seat-keys", changed("validator-set-full", `seat ${seat} with a zero ${name} alone`, (c) => (c.input.seats[seat][name] = zeroKey(name)))]),
  ),
  ...["leanSphincsKey", "slhDsaKey"].map((name): [string, Case] => [
    "seat-keys",
    changed("validator-set-full", `seat 0 empty and seat 1 with a zero ${name} alone`, (c) => {
      c.input.seats[0] = emptySeat;
      c.input.seats[1][name] = zeroKey(name);
    }),
  ]),
);

// Section 8: the previous value and the versioned hash have 32 bytes each, in a step and in every
// entry of a chain. One byte shorter and one byte longer, in the first and in the last place.
for (const name of ["previousValue", "versionedHash"]) {
  refusing.push(
    ["length", changed("blob-chain-step", `short ${name}`, (c) => (c.input[name] = c.input[name].slice(0, -2)))],
    ["length", changed("blob-chain-step", `long ${name}`, (c) => (c.input[name] += "00"))],
  );
}
for (const at of [0, -1]) {
  refusing.push(
    ["length", changed("blob-chain-three-blobs", `short versioned hash at ${at}`, (c) => (c.input.blobs.at(at).versionedHash = c.input.blobs.at(at).versionedHash.slice(0, -2)))],
    ["length", changed("blob-chain-three-blobs", `long versioned hash at ${at}`, (c) => (c.input.blobs.at(at).versionedHash += "00"))],
  );
}
refusing.push(["length", changed("blob-chain-three-blobs", "a versioned hash without bytes in the middle", (c) => (c.input.blobs[1].versionedHash = "0x"))]);

test("the hex fields of the three messages of a reserve that get one byte less and one byte more are those of ADR-113", () => {
  // By hand from point 3: the interface version, the network hash and the hash of the message
  // before it in each of the three, and the key root, the hash of the spend secret and the
  // randomness of a payment. The keys of a list are tried beside them.
  assert.equal(hexFields2c, 3 * 3 + 3);
});

test("the hex fields of round 2b that get one byte less and one byte more are those of the ADR", () => {
  // By hand from section 9. An action has the interface version and the contract in each of
  // the 27 codes, and 16 hex values of its own: 1 in 0x0008, 0x000a, 0x000e, 0x000f, 0x0014,
  // 0x0015, 0x0016, 0x0017, 0x0019 and 0x001a, 2 in 0x000b, 0x000c and 0x001b. Then 6 in a key
  // record, 4 in a pay address, 3 in a list update beside its lists, 2 and 3 in the two test
  // messages and the 6 keys and addresses of 0xff03.
  assert.equal(hexFields2b, 27 * 2 + 16 + 6 + 4 + 3 + 2 + 3 + 6);
});

test("a refusal is found in every field that has one", (t) => {
  const bases = [...new Set(refusing.map(([, c]) => c.id.split(", ")[0]))].map(plain);
  const worked = workedOut(t, [...bases, ...refusing.map(([, c]) => c)]);
  for (const c of worked.slice(0, bases.length)) check(c);
  for (const [i, [reason]] of refusing.entries()) checkRefused(worked[bases.length + i], reason);
});

// ---- Events, the sanctions question and three calls.

const firstOfName = (label: string, entryKind?: string): Case => {
  const found = good.find((c) => c.label === label && (entryKind === undefined || c.input.entryKind === entryKind));
  assert.ok(found, `the inputs have a good case of ${label}${entryKind === undefined ? "" : ` with entryKind ${entryKind}`}`);
  return plain(found.id);
};
// One good case for each layout of a name: the first of each name, and of payExit the first of each kind.
const firstOfEachName = (): Case[] =>
  tenNames.flatMap((name) => (name === "payExit" ? payExitKinds.map((kind) => firstOfName(name, kind)) : [firstOfName(name)]));
const kindOf = (c: Case): string | undefined => (c.label === "payExit" ? c.input.entryKind : undefined);
const nameOf = (c: Case): string => (c.label === "payExit" ? `${c.label} of kind ${c.input.entryKind}` : c.label);

test("the test's own layouts of the ten names fill the lengths that the ADR gives", () => {
  assert.equal(tenNames.length, 10);
  assert.deepEqual([...Object.keys(nameLayouts), "payExit"].sort(), [...tenNames].sort());
  // Section 10: 320, 64, 64, 96, 128 and 448 bytes of event data, a question of 36 bytes, and
  // inputs of 1,055, 203 and, by the kind of the exit entry, 194, 257, 257 and 235 bytes.
  const totals = Object.fromEntries(Object.entries(nameLayouts).map(([name, layout]) => [name, layout.total]));
  assert.deepEqual(totals, {
    Deposited: 320,
    RootRejected: 64,
    RootVoided: 64,
    RootDelayed: 96,
    PayoutRefused: 128,
    ExitEntry: 448,
    isSanctioned: 36,
    refundDeposit: 1055,
    collectDepositFee: 203,
  });
  assert.deepEqual(Object.entries(payExitLayouts).map(([kind, layout]) => [kind, layout.total]), [["2", 194], ["3", 194], ["4", 257], ["5", 257], ["6", 235]]);
  for (const [name, { total, places }] of [...Object.entries(nameLayouts), ...Object.entries(payExitLayouts)]) {
    let end = 0;
    for (const [value, offset, zeros, width] of places) {
      assert.equal(offset, end, `${name}: ${value}`);
      // A line or a record has the length of its label.
      if (value.startsWith("0x")) assert.equal(width, lengthOf[value], `${name}: ${value}`);
      end = offset + zeros + width;
    }
    assert.equal(end, total, name);
  }
  // Every value of an event stands in a word of 32 bytes, apart from the record of Deposited
  // with the zero bytes behind it, which fill 7 words.
  for (const name of Object.keys(eventText)) {
    for (const [value, offset, zeros, width] of nameLayouts[name].places) {
      if (name === "Deposited" && offset >= 96) continue;
      assert.deepEqual([offset % 32, zeros + width], [0, 32], `${name}: ${value}`);
    }
  }
  assert.equal(203 + 21, 7 * 32);
  assert.deepEqual(Object.keys(eventText), tenNames.slice(0, 6));
  // By hand: 12 and 21 zero bytes in Deposited, 24 before a restart number, twice 31 in
  // RootDelayed, 31 and 12 in PayoutRefused, 12 in the question, and in ExitEntry 31, 20, three
  // times 24, twice 12 and 31. A call has none.
  const padding = Object.fromEntries(Object.entries(nameLayouts).map(([name, layout]) => [name, paddingOf(layout).length]));
  assert.deepEqual(padding, {
    Deposited: 33,
    RootRejected: 24,
    RootVoided: 24,
    RootDelayed: 62,
    PayoutRefused: 43,
    ExitEntry: 178,
    isSanctioned: 12,
    refundDeposit: 0,
    collectDepositFee: 0,
  });
  for (const layout of Object.values(payExitLayouts)) assert.equal(paddingOf(layout).length, 0);
});

test("the program's table has the thirty-two names, and of the ten names and the five kinds of payExit each has the length and the event text typed here", () => {
  const table: Fields = names;
  assert.equal(new Set([...tenNames, ...fourNames, ...sevenNames, ...elevenNames]).size, 32);
  assert.deepEqual(Object.keys(table).sort(), [...tenNames, ...fourNames, ...sevenNames, ...elevenNames].sort());
  assert.ok([...tenNames, ...fourNames, ...sevenNames, ...elevenNames].every((name) => !labels.some((label) => label.number === name)), "no name stands in the table of the labels");
  const rows: [name: string, row: Fields, layout: NameLayout][] = [
    ...Object.keys(nameLayouts).map((name): [string, Fields, NameLayout] => [name, table[name], nameLayouts[name]]),
    ...payExitKinds.map((kind): [string, Fields, NameLayout] => [`payExit ${kind}`, table.payExit.kinds[kind], payExitLayouts[kind]]),
  ];
  assert.deepEqual(Object.keys(table.payExit.kinds), payExitKinds);
  for (const [name, row, layout] of rows) {
    assert.equal(row.bytes, layout.total, name);
    const widths = row.pieces.reduce((sum: number, piece: number | Fields) => sum + (typeof piece === "number" ? piece : piece.bytes), 0);
    assert.equal(widths, layout.total, `${name}: the fields and the padding fill the length`);
    assert.equal(row.event, eventText[name.split(" ")[0]], `${name}: the text of the event`);
    // The fixed bytes of ADR-117 stand in the row, in the order of the test's table. A call has none.
    const own = (row.fixedBytes ?? []).map(({ from, to, reason, onlyIf }: Fields) => [from, to, reason, onlyIf?.at, onlyIf?.is]);
    const typed = (fixedOf[name] ?? []).map(({ from, to, reason, kind }) => [from, to, reason, kind === undefined ? undefined : 63, kind]);
    assert.deepEqual(own, typed, `${name}: the fixed bytes`);
    assert.equal(row.fixedBytes === undefined, !strictNames.includes(name), `${name}: whether it has fixed bytes`);
    assert.deepEqual(Object.keys(row).sort(), ["bytes", "pieces", ...(row.event === undefined ? [] : ["event"]), ...(strictNames.includes(name) ? ["fixedBytes"] : [])].sort(), `${name}: the row has nothing else`);
  }
});

test("the test's table of ADR-117 holds the padding of the test's layouts and the other rows of the ADR", () => {
  assert.deepEqual(strictNames, tenNames.slice(0, 7));
  const bytesOfRows = (rows: FixedRow[]): number[] => rows.flatMap(({ from, to }) => Array.from({ length: to - from + 1 }, (_, i) => from + i));
  for (const name of strictNames) {
    const rows = fixedOf[name];
    for (const { from, to } of rows) assert.ok(from <= to && to < nameLayouts[name].total, `${name}: the row from ${from} to ${to} lies in the data`);
    const fixed = bytesOfRows(rows);
    assert.equal(new Set(fixed).size, fixed.length, `${name}: no byte stands in two rows`);
    // The zero bytes in front of a value and at the end of the data, as section 10 lays them out.
    const zeros = bytesOfRows(rows.filter((row) => row.holds === undefined && row.kind === undefined)).sort((a, b) => a - b);
    const more = name === "Deposited" ? bytesOfRows([zeroRow(64, 94)]) : [];
    assert.deepEqual(zeros, [...paddingOf(nameLayouts[name]), ...more].sort((a, b) => a - b), `${name}: the zero bytes`);
  }
  // By hand from the table of the ADR, rows and bytes: 8 rows of Deposited with 32, 12, 31, 1,
  // 2, 8, 1 and 21 bytes, one of 24 for each of RootRejected and RootVoided, two of 31 in
  // RootDelayed, 31, 1 and 12 in PayoutRefused, 4 and 12 in the question, and in ExitEntry 31,
  // 1, 20, three times 24 and twice 12 around 24 more, then 24 for kind 4 alone and 31.
  const counts = Object.fromEntries(strictNames.map((name) => [name, [fixedOf[name].length, bytesOfRows(fixedOf[name]).length]]));
  assert.deepEqual(counts, {
    Deposited: [8, 108],
    RootRejected: [1, 24],
    RootVoided: [1, 24],
    RootDelayed: [2, 62],
    PayoutRefused: [3, 44],
    ExitEntry: [10, 203],
    isSanctioned: [2, 16],
  });
  // The rows that are not zero bytes: the first word, the length, the label, the deposit number
  // and the note version of Deposited, the route, the kind, and the first 4 bytes of the question.
  const others = strictNames.flatMap((name) => fixedOf[name].filter((row) => row.holds !== undefined).map(({ from, to, reason }) => `${name} ${from} to ${to}: ${reason}`));
  assert.deepEqual(others, [
    "Deposited 0 to 31: padding",
    "Deposited 95 to 95: length",
    "Deposited 96 to 97: unknown-code",
    "Deposited 100 to 107: deposit-number",
    "Deposited 246 to 246: version",
    "PayoutRefused 31 to 31: unknown-code",
    "ExitEntry 63 to 63: unknown-code",
    "isSanctioned 0 to 3: unknown-code",
  ]);
  assert.deepEqual(fixedOf.ExitEntry.filter((row) => row.kind !== undefined).map(({ from, to, kind }) => [from, to, kind]), [[320, 343, 4]]);
});

test("every good case of a name has the bytes of its layout with the length of the ADR, and a topic only if it is an event", () => {
  const cases = ownCases.filter((c) => isName(c.label) && c.refused === undefined);
  assert.equal(cases.length, good.filter((c) => isName(c.label)).length);
  for (const c of cases) {
    checkName(c);
    assert.equal(bytesOf(c.bytes!), nameLayoutOf(c.label, c.input).total, `${c.id}: length`);
    assert.equal(c.topic !== undefined, Object.hasOwn(eventText, c.label), `${c.id}: topic`);
    if (c.topic !== undefined) assert.equal(bytesOf(c.topic), 32, `${c.id}: length of the topic`);
    assert.ok(c.result === undefined && c.signed === undefined, `${c.id}: no result and no signed bytes`);
  }
  for (const name of tenNames) assert.ok(cases.some((c) => c.label === name), `the inputs have a good case of ${name}`);
  // SIE-232 rule 10: one of each route, one of each row of payExit, and of ExitEntry also a cancelled claim.
  const has = (label: string, field: string, value: string, more: Fields = {}): boolean =>
    cases.some((c) => c.label === label && c.input[field] === value && Object.entries(more).every(([name, other]) => c.input[name] === other));
  for (const route of ["1", "2", "3", "4", "5", "6"]) assert.ok(has("PayoutRefused", "route", route), `the inputs have a good PayoutRefused of route ${route}`);
  for (const kind of payExitKinds) assert.ok(has("payExit", "entryKind", kind), `the inputs have a good payExit of kind ${kind}`);
  for (const kind of ["1", "2"]) assert.ok(has("payExit", "entryKind", "5", { kind }), `the inputs have a good payExit of kind 5 with a record of kind ${kind}`);
  for (const kind of ["0", ...payExitKinds.filter((kind) => kind !== "3")]) assert.ok(has("ExitEntry", "entryKind", kind), `the inputs have a good ExitEntry of kind ${kind}`);
});

test("the twenty-eight topics differ, and each is the same for every case of its event", () => {
  const topics = new Map<string, Set<string>>();
  for (const c of ownCases) {
    if (c.topic === undefined) continue;
    topics.set(c.label, (topics.get(c.label) ?? new Set()).add(c.topic));
  }
  assert.deepEqual([...topics.keys()].sort(), [...Object.keys(eventText), ...fourNames, ...sevenNames, ...elevenNames].sort());
  for (const [name, found] of topics) assert.equal(found.size, 1, name);
  assert.equal(new Set([...topics.values()].flatMap((found) => [...found])).size, 28);
});

test("RootRejected and RootVoided with the same values have the same bytes and another topic", (t) => {
  const [rejected, voided] = [plain("root-rejected"), plain("root-voided")];
  assert.deepEqual([rejected.label, voided.label], ["RootRejected", "RootVoided"]);
  assert.deepEqual(rejected.input, voided.input);
  const other = { rootHash: bytes32("5a"), restartNumber: "2" };
  const worked = workedOut(t, [rejected, voided, { id: "rejected, other values", label: "RootRejected", input: other }, { id: "voided, other values", label: "RootVoided", input: other }]);
  for (const c of worked) checkName(c);
  for (const [first, second] of [worked.slice(0, 2), worked.slice(2)]) {
    assert.ok(first.bytes === second.bytes, `${second.id}: the same bytes`);
    assert.ok(first.topic !== second.topic, `${second.id}: another topic`);
  }
  assert.ok(worked[0].bytes !== worked[2].bytes && worked[0].topic === worked[2].topic, "other values give other bytes under the same topic");
});

test("every refused case of a name has the reason that the inputs name, and its bytes are those of its good case with the one fault", () => {
  const cases = ownCases.filter((c) => isName(c.label) && c.refused !== undefined);
  assert.equal(cases.length, given.cases.filter((c) => isName(c.label) && c.refused !== undefined).length);
  for (const c of cases) {
    const from = given.cases.find((other) => other.id === c.id)!;
    assert.equal(c.refused, from.refused, c.id);
    checkName(c);
    // The case it was made from has the same fields without the fault, and is good.
    const base = ownCases.find((other) => other.id === from.madeFrom);
    assert.ok(base !== undefined && base.label === c.label && base.refused === undefined, `${c.id}: made from a good case of ${c.label}`);
    assert.deepEqual(withoutFault(c.input), base.input, c.id);
    assert.ok(c.bytes === hex(withFault(fromHex(base.bytes!), c.input)), `${c.id}: the bytes of ${base.id} with the fault`);
  }
  // SIE-232 rule 10: one byte less and one more for each name and each kind of payExit, 202 and
  // 204 as the length of the record in Deposited, and a padding byte in the four events.
  const has = (label: string, fault: string, value: unknown, kind?: string): boolean =>
    cases.some((c) => c.label === label && JSON.stringify(c.input[fault]) === JSON.stringify(value) && (kind === undefined || c.input.entryKind === kind));
  for (const base of firstOfEachName()) {
    assert.ok(has(base.label, "missingBytes", "1", kindOf(base)), `the inputs have a ${nameOf(base)} that is one byte short`);
    assert.ok(cases.some((c) => c.label === base.label && bytesOf(c.input.extraBytes ?? "0x") === 1 && (kindOf(base) ?? c.input.entryKind) === c.input.entryKind), `the inputs have a ${nameOf(base)} that is one byte long`);
  }
  for (const length of ["202", "204"]) assert.ok(has("Deposited", "recordLength", length), `the inputs have a Deposited with ${length} as the length of its record`);
  for (const name of fourEvents) {
    for (const [value, offset, zeros] of nameLayouts[name].places) {
      if (zeros === 0) continue;
      // The first byte of the padding, and the last, which stands directly in front of the value.
      assert.ok(cases.some((c) => c.label === name && c.input.changedByte?.offset === String(offset + zeros - 1)), `the inputs have a ${name} with the padding byte in front of ${value} changed`);
    }
    assert.ok(cases.some((c) => c.label === name && Number(c.input.changedByte?.offset) % 32 === 0), `the inputs have a ${name} with the first byte of a padded word changed`);
  }
});

test("a case of a name is worked out from its label and input alone: under the id, refused and madeFrom of another case the output is the same", (t) => {
  const ofNames = given.cases.filter((c) => isName(c.label));
  // Each case gets what the next one has, so that a good case stands under a refused one and the other way round.
  const exchanged = ofNames.map(({ label, input }, i) => {
    const { id, refused, madeFrom } = ofNames[(i + 1) % ofNames.length];
    return { id, label, input, refused, madeFrom };
  });
  assert.ok(exchanged.some((c, i) => c.refused !== undefined && ofNames[i].refused === undefined), "a good case under the refused and the madeFrom of another");
  assert.ok(exchanged.some((c, i) => c.refused === undefined && ofNames[i].refused !== undefined), "a refused case without refused and madeFrom");
  assert.ok(exchanged.some((c, i) => c.refused !== undefined && ofNames[i].refused !== undefined && c.refused !== ofNames[i].refused), "a refused case under another reason");
  const ran = runOn(t, exchanged);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [0, "", ["output.json"]]);
  const worked: Worked[] = JSON.parse(ran.text).cases;
  assert.equal(worked.length, ofNames.length);
  for (const [i, c] of worked.entries()) {
    const own = ownCases.find((other) => other.id === ofNames[i].id)!;
    assert.equal(c.id, exchanged[i].id);
    assert.ok(JSON.stringify({ ...c, id: own.id }) === JSON.stringify(own), `${own.id}: the same output under the id of ${c.id}`);
  }
});

test("one changed byte or number in a field of a name gives other bytes at the place of that field and nowhere else", (t) => {
  // Where the bytes hold one field: its own value, also in a line or a record, and the note hash
  // of a deposit record for the fields that the note holds (SIE-258 rule 5).
  const inTheNote = ["keyRoot", "spendSecretHash", "randomness", "keyIndex", "amountCredited", "asset", "feeCredits"];
  const placesOf = (layout: NameLayout, field: string): [from: number, to: number][] =>
    layout.places.flatMap(([name, offset, zeros, width]): [number, number][] => {
      if (name === field) return [[offset + zeros, offset + zeros + width]];
      if (!name.startsWith("0x")) return [];
      return layoutOf[name]
        .filter(([inner]) => inner === field || (name === "0x0601" && inner === "noteHash" && inTheNote.includes(field)))
        .map(([, at, bytes]): [number, number] => [offset + at, offset + at + bytes]);
    });
  // Another value that the ADR allows, or none: the note version is 1 alone, the kind of an exit
  // entry is no part of the bytes of payExit and is tried for ExitEntry below, and a forced debt
  // takes a request record alone. One more leaves a fee or a tip with three significant digits,
  // so each gets ten times as much, which stays below the share.
  const otherOf = (base: Case, name: string, value: string): string | undefined => {
    if (name === "version" || name === "entryKind") return undefined;
    if (name === "kind") return base.input.entryKind === "5" ? "1" : undefined;
    if (feeAndTip.includes(name)) return value + "0";
    return value.startsWith("0x") ? otherLastDigit(value) : oneMore(value);
  };
  // The first good ExitEntry has no older age, so its old markers must stay zero: the sample
  // with two old notes takes another value in every field.
  const bases = firstOfEachName().map((base) => (base.label === "ExitEntry" ? plain("exit-entry-change-two-notes-older-age") : base));
  const cases: Case[] = [];
  const places: [from: number, to: number][][] = [];
  for (const base of bases) {
    cases.push(base);
    places.push([]);
    for (const [name, value] of Object.entries(base.input)) {
      const other = otherOf(base, name, value);
      if (other === undefined) continue;
      cases.push(changed(base.id, `${name} changed`, (c) => (c.input[name] = other)));
      places.push(placesOf(nameLayoutOf(base.label, base.input), name));
    }
  }
  // A claim without an older age may become a forced debt without one: the kind is the last of its 32 bytes.
  cases.push(plain("exit-entry-claim-eth-vault"), changed("exit-entry-claim-eth-vault", "entryKind changed", (c) => (c.input.entryKind = "4")));
  places.push([], placesOf(nameLayouts.ExitEntry, "entryKind"));
  assert.deepEqual(places.at(-1), [[63, 64]]);
  // By hand from the tables of the ADR. A deposit record has 15 values in the inputs, of which
  // the version stays: 14, with the caller 15 in Deposited, with four more 18 in refundDeposit,
  // with the marker 15 in a refund. Then 2, 2, 3 and 4 in the three root events and
  // PayoutRefused, 13 beside the kind in ExitEntry and that kind, 1 in the question, 8 in a line
  // of each of the kinds 2 and 3, and of the 16 values of a record 15 under kind 4, where the
  // kind of the record stays, and 16 under kind 5.
  assert.equal(cases.length - bases.length - 1, 15 + 2 + 2 + 3 + 4 + 13 + 1 + 1 + 18 + 8 + 8 + 15 + 16 + 15 + 14);
  const worked = workedOut(t, cases);
  let base = worked[0];
  for (const [i, c] of worked.entries()) {
    checkName(c);
    if (!c.id.includes(", ")) {
      base = c;
      continue;
    }
    assert.ok(c.id.startsWith(`${base.id}, `), c.id);
    const [before, after] = [fromHex(base.bytes!), fromHex(c.bytes!)];
    assert.ok(before.length === after.length, `${c.id}: as many bytes`);
    const differing = [...before.keys()].filter((at) => before[at] !== after[at]);
    assert.ok(places[i].length > 0, `${c.id}: the field has a place`);
    assert.ok(differing.every((at) => places[i].some(([from, to]) => at >= from && at < to)), `${c.id}: no byte differs outside the place of the field`);
    for (const [from, to] of places[i]) assert.ok(differing.some((at) => at >= from && at < to), `${c.id}: a byte differs from offset ${from} on`);
    assert.ok(c.topic === base.topic, `${c.id}: the same topic`);
  }
});

test("the kind of the exit entry is no part of the bytes of payExit: a line under kind 2 and 3, and a request record under kind 4 and 5, have the same bytes", (t) => {
  const pairs: [id: string, kind: string][] = [["pay-exit-slow-debt", "3"], ["pay-exit-late-quick-debt", "2"], ["pay-exit-forced-debt", "5"], ["pay-exit-converted-request", "4"]];
  const worked = workedOut(t, pairs.flatMap(([id, kind]) => [plain(id), changed(id, `under kind ${kind}`, (c) => (c.input.entryKind = kind))]));
  for (let i = 0; i < worked.length; i += 2) {
    const [base, other] = [worked[i], worked[i + 1]];
    assert.notEqual(other.input.entryKind, base.input.entryKind);
    checkName(base);
    checkName(other);
    assert.ok(other.bytes === base.bytes, `${other.id}: the same bytes`);
  }
});

// Good cases of a name at the edge of a rule, each made from a good case of the inputs.
const acceptingNames: Case[] = [
  // A late Quick debt is a debt like a Slow one: no owner, no receiver, and its own marker as the first old one.
  changed("exit-entry-slow-debt-older-age", "a late Quick debt", (c) => (c.input.entryKind = "3")),
  // A debt without an older age names no old note, and a change may have one old note alone.
  changed("exit-entry-forced-debt-older-age", "without an older age", (c) => Object.assign(c.input, { withdrawalAge: "0", oldMarker1: bytes32("00"), oldSpend1: bytes32("00") })),
  changed("exit-entry-change-two-notes-older-age", "one old note", (c) => Object.assign(c.input, { oldMarker2: bytes32("00"), oldSpend2: bytes32("00") })),
  // For kind 4 the largest request number fills the last 8 bytes.
  changed("exit-entry-forced-debt-older-age", "the largest request number", (c) => (c.input.oldSpend1 = "0x" + "00".repeat(24) + "ff".repeat(8))),
  // The largest number that each padded value holds, and 0.
  changed("exit-entry-change-two-notes-older-age", "amount 2^96 - 1", (c) => (c.input.amount = String(two96 - 1n))),
  ...["age", "filedAt", "withdrawalAge"].map((name) => changed("exit-entry-change-two-notes-older-age", `${name} 2^64 - 1`, (c) => (c.input[name] = String(2n ** 64n - 1n)))),
  changed("exit-entry-change-two-notes-older-age", "vault 255", (c) => (c.input.vault = "255")),
  changed("exit-entry-change-two-notes-older-age", "amount 0", (c) => (c.input.amount = "0")),
  ...["0", String(2n ** 64n - 1n)].map((number) => changed("root-rejected", `restart number ${number}`, (c) => (c.input.restartNumber = number))),
  // The line ID is zero for routes 5 and 6 only by rule: another route may have any.
  changed("payout-refused-forced", "a zero line ID", (c) => (c.input.lineId = bytes32("00"))),
  // A map is given as its byte, and the ADR sections of this round name no bit that must be clear.
  ...["ownerSeats", "watcherSeats"].flatMap((name) => ["0x00", "0xff"].map((map) => changed("root-delayed", `${name} ${map}`, (c) => (c.input[name] = map)))),
  // An address of zero bytes is an address.
  changed("deposited", "caller zero", (c) => (c.input.caller = address20(0))),
  changed("is-sanctioned", "address zero", (c) => (c.input.address = address20(0))),
];

test("a value of a name at the edge of a rule is worked out", (t) => {
  const bases = [...new Set(acceptingNames.map((c) => c.id.split(", ")[0]))].map(plain);
  const worked = workedOut(t, [...bases, ...acceptingNames]);
  for (const c of worked) {
    checkName(c);
    assert.equal(c.refused, undefined, c.id);
  }
  for (const c of worked.slice(bases.length)) {
    const base = worked.find((other) => other.id === c.id.split(", ")[0])!;
    assert.ok(c.bytes !== base.bytes && bytesOf(c.bytes!) === bytesOf(base.bytes!), `${c.id}: other bytes, and as many`);
  }
});

// Faults that the inputs have no case for. Each is one field beside the fields of a good case.
const withFaults: Case[] = [
  ...firstOfEachName().flatMap((base) => {
    const { total } = nameLayoutOf(base.label, base.input);
    return [
      changed(base.id, "two zero bytes more", (c) => (c.input.extraBytes = "0x0000")),
      changed(base.id, "32 bytes more", (c) => (c.input.extraBytes = bytes32("ee"))),
      changed(base.id, "two bytes missing", (c) => (c.input.missingBytes = "2")),
      changed(base.id, "32 bytes missing", (c) => (c.input.missingBytes = "32")),
      changed(base.id, "every byte missing", (c) => (c.input.missingBytes = String(total))),
    ];
  }),
  // "What payExit takes": 194, 257 and 235 bytes. The kind of the entry says which is right, also
  // where the bytes have the length of another kind.
  ...([
    ["pay-exit-slow-debt", "extraBytes", "0x" + "00".repeat(257 - 194)],
    ["pay-exit-slow-debt", "extraBytes", "0x" + "00".repeat(235 - 194)],
    ["pay-exit-late-quick-debt", "extraBytes", "0x" + "00".repeat(257 - 194)],
    ["pay-exit-forced-debt", "missingBytes", String(257 - 194)],
    ["pay-exit-forced-debt", "missingBytes", String(257 - 235)],
    ["pay-exit-claim", "missingBytes", String(257 - 194)],
    ["pay-exit-claim", "missingBytes", String(257 - 235)],
    ["pay-exit-refund", "extraBytes", "0x" + "00".repeat(257 - 235)],
    ["pay-exit-refund", "missingBytes", String(235 - 194)],
  ] as [string, string, string][]).map(([id, fault, value]) => changed(id, `${fault} to the length of another kind, ${value.length} characters`, (c) => (c.input[fault] = value))),
  // Any other length of the record than 203, as a number of 32 bytes: also one whose last byte
  // is 203, which SIE-574 has refused as padding.
  ...["0", "1", "459", String(203n * 2n ** 248n), String(2n ** 256n - 1n)].map((length) => changed("deposited", `record length ${length}`, (c) => (c.input.recordLength = length))),
  // In the four events, the first and the last zero byte in front of each padded value, with a
  // low and with a high value.
  ...fourEvents.flatMap((name) =>
    nameLayouts[name].places
      .filter(([, , zeros]) => zeros > 0)
      .flatMap(([value, offset, zeros]) =>
        [[offset, "0xff"], [offset + zeros - 1, "0x80"], [offset + 1, "0x01"]].map(([at, byte]) =>
          changed(name === "ExitEntry" ? "exit-entry-change-two-notes-older-age" : firstOfName(name).id, `byte ${at} in front of ${value} changed to ${byte}`, (c) => (c.input.changedByte = { offset: String(at), value: byte })),
        ),
      ),
  ),
  // A cancelled claim is a marker and 416 zero bytes: the padding is there as in any other entry.
  changed("exit-entry-cancelled-claim", "a padding byte changed", (c) => (c.input.changedByte = { offset: "32", value: "0x01" })),
];

test("a fault of a name that the inputs have no case for gives the bytes with the fault and the reason of the README and of ADR-117", (t) => {
  // 5 for each of the 14 layouts, 9 of payExit, 5 lengths of the record, and 3 for each of the
  // 1 + 1 + 2 + 8 padded values of the four events, then the cancelled claim.
  assert.equal(withFaults.length, 5 * 14 + 9 + 5 + 3 * 12 + 1);
  const bases = [...new Set(withFaults.map((c) => c.id.split(", ")[0]))].map(plain);
  const worked = workedOut(t, [...bases, ...withFaults]);
  for (const c of worked) checkName(c);
  for (const c of worked.slice(0, bases.length)) assert.equal(c.refused, undefined, c.id);
  for (const c of worked.slice(bases.length)) assert.notEqual(c.refused, undefined, c.id);
  // With every byte missing no byte is left.
  for (const c of worked.filter((c) => c.id.endsWith(", every byte missing"))) assert.ok(c.bytes === "0x" && c.refused === "length", c.id);
});

// One changed byte at a byte that ADR-117 fixes, each with the reason of its row, typed here.
// Until SIE-574 the program stopped at every one of them.
const withByteChanged = (id: string, at: number, value: string): Case => changed(id, `byte ${at} changed to ${value}`, (c) => (c.input.changedByte = { offset: String(at), value }));
const refusedByTable: [reason: string, c: Case][] = [
  // Deposited: the first word, and the zero bytes in front of the caller, in front of the
  // length of the record and behind the record.
  ...[0, 31, 32, 43, 64, 94, 299, 319].map((at): [string, Case] => ["padding", withByteChanged("deposited", at, "0x01")]),
  ["padding", withByteChanged("deposited", 31, "0x60")],
  // The length of the record, as 1 and as 202.
  ...["0x01", "0xca"].map((value): [string, Case] => ["length", withByteChanged("deposited", 95, value)]),
  // The label, the deposit number 7 as 0, as 2^32 + 7 and as a number of 8 bytes, and the note version.
  ["unknown-code", withByteChanged("deposited", 96, "0x01")],
  ["unknown-code", withByteChanged("deposited", 97, "0x02")],
  ["deposit-number", withByteChanged("deposited", 107, "0x00")],
  ["deposit-number", withByteChanged("deposited", 103, "0x01")],
  ["deposit-number", withByteChanged("deposited", 100, "0xff")],
  ...["0x00", "0x02"].map((value): [string, Case] => ["version", withByteChanged("deposited", 246, value)]),
  // PayoutRefused: the zero bytes in front of the route and of the receiver, and the route.
  ...[0, 30, 96, 107].map((at): [string, Case] => ["padding", withByteChanged("payout-refused-quick", at, "0x01")]),
  ...["0x00", "0x07", "0xff"].map((value): [string, Case] => ["unknown-code", withByteChanged("payout-refused-quick", 31, value)]),
  ["unknown-code", withByteChanged("payout-refused-deposit-refund", 31, "0x07")],
  // ExitEntry: the kind. As a forced debt, this change has bytes in front of its request number
  // that are not zero.
  ...["0x01", "0x07", "0xff"].map((value): [string, Case] => ["unknown-code", withByteChanged("exit-entry-change-two-notes-older-age", 63, value)]),
  ["unknown-code", withByteChanged("exit-entry-cancelled-claim", 63, "0x01")],
  ["padding", withByteChanged("exit-entry-change-two-notes-older-age", 63, "0x04")],
  // The 24 zero bytes in front of the request number of a forced debt.
  ...[320, 343].map((at): [string, Case] => ["padding", withByteChanged("exit-entry-forced-debt-older-age", at, "0x01")]),
  ["padding", withByteChanged("exit-entry-forced-debt-older-age", 331, "0x80")],
  // The question: its first 4 bytes and the zero bytes in front of the address.
  ...[0, 3].map((at): [string, Case] => ["unknown-code", withByteChanged("is-sanctioned", at, "0x01")]),
  ...[4, 15].map((at): [string, Case] => ["padding", withByteChanged("is-sanctioned", at, "0xff")]),
];

test("a changed byte at a byte that ADR-117 fixes gives the bytes with the fault and the reason of its row", (t) => {
  const bases = [...new Set(refusedByTable.map(([, c]) => c.id.split(", ")[0]))].map(plain);
  assert.deepEqual([...new Set(bases.map((c) => c.label))], ["Deposited", "PayoutRefused", "ExitEntry", "isSanctioned"]);
  const worked = workedOut(t, [...bases, ...refusedByTable.map(([, c]) => c)]);
  for (const c of worked.slice(0, bases.length)) {
    checkName(c);
    assert.equal(c.refused, undefined, c.id);
  }
  for (const [i, [reason]] of refusedByTable.entries()) {
    const c = worked[bases.length + i];
    checkName(c);
    assert.equal(c.refused, reason, c.id);
  }
});

test("every published case of the ten names, and of the four events once they are published, stands in the output as it was published", () => {
  const published: Worked[] = JSON.parse(readFileSync(join(vectors, "sietch-vectors.json"), "utf8")).cases.filter((c: Worked) => isAnyName(c.label));
  for (const name of tenNames) {
    assert.ok(published.some((c) => c.label === name && c.refused === undefined), `a good case of ${name} is published`);
    assert.ok(published.some((c) => c.label === name && c.refused !== undefined), `a refused case of ${name} is published`);
  }
  for (const c of published) {
    const own = ownCases.find((other) => other.id === c.id);
    assert.ok(own !== undefined && JSON.stringify(own) === JSON.stringify(c), `${c.id}: as published`);
  }
});

// ---- The reader of a name alone, on bytes. It knows the name and, for payExit, the kind of the entry.

// The reason for which the reader refuses the bytes, or undefined where it takes them.
function readerSays(c: Case, bytes: Uint8Array, kind = kindOf(c)): string | undefined {
  try {
    readName(c.label, bytes, kind === undefined ? undefined : BigInt(kind));
    return undefined;
  } catch (error) {
    assert.ok(error instanceof Refused, `${c.id}: the reader takes the bytes or refuses them`);
    return error.message;
  }
}
const goodNames = (): Case[] => good.filter((c) => isName(c.label)).map((c) => plain(c.id));
const withByte = (bytes: Uint8Array, at: number, value: number): Uint8Array => bytes.map((byte, i) => (i === at ? value : byte));

test("the reader takes the good bytes of every name and kind, and refuses them as length with one byte less, with one more and with none", () => {
  const cases = goodNames();
  for (const base of firstOfEachName()) assert.ok(cases.some((c) => c.id === base.id), base.id);
  for (const c of cases) {
    const bytes = expectedOfName(c.label, c.input);
    assert.equal(readerSays(c, bytes), undefined, c.id);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 1)), "length", `${c.id}: one byte less`);
    for (const more of [0x00, 0xff]) assert.equal(readerSays(c, joined(bytes, Uint8Array.of(more))), "length", `${c.id}: one byte more`);
    assert.equal(readerSays(c, joined(bytes, new Uint8Array(32))), "length", `${c.id}: 32 bytes more`);
    assert.equal(readerSays(c, new Uint8Array(0)), "length", `${c.id}: no bytes`);
  }
});

test("the reader refuses a changed byte with the reason of ADR-117's table, in the six events and the question, and takes any other changed byte", () => {
  const cases = goodNames().filter((c) => strictNames.includes(c.label));
  for (const name of strictNames) assert.ok(cases.some((c) => c.label === name), name);
  // An exit entry of kind 4, where the table has one row more, and of every other kind in the inputs.
  for (const kind of ["0", "2", "4", "5", "6"]) assert.ok(cases.some((c) => c.label === "ExitEntry" && c.input.entryKind === kind), `ExitEntry of kind ${kind}`);
  for (const c of cases) {
    const bytes = expectedOfName(c.label, c.input);
    assert.equal(tableSays(c.label, c.input, bytes), undefined, `${c.id}: the table takes the good bytes`);
    for (const at of bytes.keys()) {
      const row = rowAt(c.label, bytes, at);
      for (const value of [0x01, 0x80, 0xff]) {
        if (bytes[at] === value) continue;
        const faulty = withByte(bytes, at, value);
        // Outside every row a byte is free. In a row of zero bytes it is padding, and in any
        // other row the table says whether the row takes the new value.
        const expected = row === undefined ? undefined : row.holds === undefined ? "padding" : tableSays(c.label, c.input, faulty);
        assert.equal(readerSays(c, faulty), expected, `${c.id}: byte ${at} changed to ${value}`);
      }
    }
  }
});

test("the reader reads each code and number of ADR-117's table as the ADR has it: values chosen by hand for every such byte of a good case", () => {
  const code = "unknown-code";
  const number = "deposit-number";
  // The case, the byte, what it holds there, and values with what the reader says of each.
  const byHand: [id: string, at: number, has: number, tries: [value: number, says: string | undefined][]][] = [
    // The first word of Deposited is the number 64, and the length of the record is 203.
    ["deposited", 31, 0x40, [[0x00, "padding"], [0x3f, "padding"], [0x41, "padding"], [0x60, "padding"], [0xc0, "padding"]]],
    ["deposited", 95, 203, [[0, "length"], [1, "length"], [202, "length"], [204, "length"], [255, "length"]]],
    // The label 0x0601 of the record.
    ["deposited", 96, 0x06, [[0x00, code], [0x05, code], [0x07, code], [0xff, code]]],
    ["deposited", 97, 0x01, [[0x00, code], [0x02, code], [0xff, code]]],
    // The deposit number 7 in 8 bytes: one of the first four that is not zero makes it 2^32 or
    // more, one of the next three leaves it below, and the last makes it 0 or another number.
    ...[100, 101, 102, 103].map((at): [string, number, number, [number, string | undefined][]] => ["deposited", at, 0, [[0x01, number], [0xff, number]]]),
    ...[104, 105, 106].map((at): [string, number, number, [number, string | undefined][]] => ["deposited", at, 0, [[0x01, undefined], [0xff, undefined]]]),
    ["deposited", 107, 7, [[0x00, number], [0x01, undefined], [0x08, undefined], [0xff, undefined]]],
    // The note version 1 of the record.
    ["deposited", 246, 1, [[0x00, "version"], [0x02, "version"], [0xff, "version"]]],
    // The routes 1 to 6, from the first and from the last of them.
    ["payout-refused-quick", 31, 1, [[0, code], [2, undefined], [3, undefined], [4, undefined], [5, undefined], [6, undefined], [7, code], [0x80, code], [255, code]]],
    ["payout-refused-deposit-refund", 31, 6, [[0, code], [1, undefined], [5, undefined], [7, code]]],
    // The kinds 0 and 2 to 6. A forced debt under another kind has nothing fixed at offset 320.
    ["exit-entry-forced-debt-older-age", 63, 4, [[0, undefined], [1, code], [2, undefined], [3, undefined], [5, undefined], [6, undefined], [7, code], [255, code]]],
    // The line ID of the first old note of this change starts with bytes that are not zero, so
    // as a forced debt the entry has a fault in front of its request number.
    ["exit-entry-change-two-notes-older-age", 63, 5, [[0, undefined], [1, code], [2, undefined], [3, undefined], [4, "padding"], [6, undefined], [7, code], [255, code]]],
    ["exit-entry-cancelled-claim", 63, 0, [[1, code], [2, undefined], [4, undefined], [6, undefined], [7, code]]],
    // The first 4 bytes of the question, as the ADR prints them: df592f7d.
    ["is-sanctioned", 0, 0xdf, [[0x00, code], [0xde, code], [0xe0, code]]],
    ["is-sanctioned", 1, 0x59, [[0x00, code], [0x58, code], [0x5a, code]]],
    ["is-sanctioned", 2, 0x2f, [[0x00, code], [0x2e, code], [0x30, code]]],
    ["is-sanctioned", 3, 0x7d, [[0x00, code], [0x7c, code], [0x7e, code]]],
  ];
  for (const [id, at, has, tries] of byHand) {
    const c = plain(id);
    const bytes = expectedOfName(c.label, c.input);
    assert.ok(bytes[at] === has, `${id}: what byte ${at} of the good bytes holds`);
    for (const [value, says] of tries) assert.equal(readerSays(c, withByte(bytes, at, value)), says, `${id}: byte ${at} changed to ${value}`);
  }
  // Every byte of a row that is not zero bytes has its values above. The 31 zero bytes of the
  // first word of Deposited are tried with every other byte.
  for (const name of strictNames) {
    for (const { from, to } of fixedOf[name].filter((row) => row.holds !== undefined)) {
      for (let at = name === "Deposited" && from === 0 ? to : from; at <= to; at++) {
        assert.ok(byHand.some(([id, byte]) => plain(id).label === name && byte === at), `${name}: byte ${at} has values chosen by hand`);
      }
    }
  }
});

test("the reader refuses the first and the last byte of each row of ADR-117's table with the reason of the row, and takes the bytes beside a row", () => {
  for (const name of strictNames) {
    // A forced debt, so that the row of kind 4 counts.
    const c = name === "ExitEntry" ? plain("exit-entry-forced-debt-older-age") : firstOfName(name);
    const bytes = expectedOfName(c.label, c.input);
    assert.deepEqual(rowsFor(name, bytes), fixedOf[name], `${c.id}: every row of ${name} counts`);
    for (const { from, to, reason, wrong } of fixedOf[name]) {
      assert.equal(readerSays(c, withByte(bytes, from, wrong[0])), reason, `${c.id}: byte ${from}, the first of its row`);
      assert.equal(readerSays(c, withByte(bytes, to, wrong[1])), reason, `${c.id}: byte ${to}, the last of its row`);
      for (const at of [from - 1, to + 1]) {
        if (at < 0 || at >= bytes.length || rowAt(name, bytes, at) !== undefined) continue;
        assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0xff)), undefined, `${c.id}: byte ${at}, beside the row from ${from} to ${to}`);
      }
    }
  }
});

test("the reader refuses each single padding byte that is not zero as padding in Deposited, PayoutRefused and the question", () => {
  const cases = goodNames().filter((c) => ["Deposited", "PayoutRefused", "isSanctioned"].includes(c.label));
  assert.deepEqual([...new Set(cases.map((c) => c.label))], ["Deposited", "PayoutRefused", "isSanctioned"]);
  for (const c of cases) {
    const bytes = expectedOfName(c.label, c.input);
    const padding = paddingOf(nameLayouts[c.label]);
    assert.ok(padding.length > 0 && padding.every((at) => bytes[at] === 0), `${c.id}: the padding is zero`);
    for (const at of padding) {
      for (const value of [0x01, 0x80, 0xff]) assert.equal(readerSays(c, withByte(bytes, at, value)), "padding", `${c.id}: padding byte ${at} changed to ${value}`);
    }
  }
});

test("the reader reads the length of the record in Deposited at byte 95 before the 31 zero bytes in front of it", () => {
  const c = plain("deposited");
  const bytes = expectedOfName(c.label, c.input);
  assert.ok(bytes.subarray(64, 95).every((byte) => byte === 0) && bytes[95] === 203, "the good bytes have 203 as the length of the record");
  // The second comment of 31 December 2026 on SIE-574. Zero bytes and another number than 203: a length.
  for (const length of [0, 1, 202, 204, 255]) assert.equal(readerSays(c, withByte(bytes, 95, length)), "length", `length ${length}`);
  for (let at = 64; at < 95; at++) {
    for (const value of [0x01, 0xff]) {
      // A byte in front that is not zero, with 203 still in the last one: padding.
      const higher = withByte(bytes, at, value);
      assert.equal(readerSays(c, higher), "padding", `byte ${at} in front of the length changed to ${value}`);
      // The same with another number in the last byte: two rows are hit, and the length is named.
      for (const length of [0, 202, 204]) assert.equal(readerSays(c, withByte(higher, 95, length)), "length", `byte ${at} changed to ${value} in front of the length ${length}`);
    }
  }
});

test("the reader refuses the deposit number of the record in Deposited as 0 and from 2^32 on, read as one number of 8 bytes", () => {
  const c = plain("deposited");
  const bytes = expectedOfName(c.label, c.input);
  const withNumber = (number: bigint): Uint8Array => {
    const other = Uint8Array.from(bytes);
    other.set(fromHex("0x" + number.toString(16).padStart(16, "0")), 100);
    return other;
  };
  assert.ok(hex(withNumber(7n)) === hex(bytes), "the good bytes have the deposit number 7 at offset 100");
  // 2^32 is 4,294,967,296.
  for (const number of [1n, 8n, 255n, 256n, 65536n, 4294967295n]) assert.equal(readerSays(c, withNumber(number)), undefined, `deposit number ${number}`);
  for (const number of [0n, 4294967296n, 4294967297n, 2n ** 40n, 2n ** 56n, 2n ** 63n, 2n ** 64n - 1n]) assert.equal(readerSays(c, withNumber(number)), "deposit-number", `deposit number ${number}`);
});

test("the reader reads the kind of an exit entry before bytes 320 to 343: they are zero for kind 4 and free for every other kind", () => {
  const entries = goodNames().filter((c) => c.label === "ExitEntry");
  for (const kind of ["2", "4"]) assert.ok(entries.some((c) => c.input.entryKind === kind), `the inputs have a good ExitEntry of kind ${kind}`);
  for (const c of entries) {
    const bytes = expectedOfName(c.label, c.input);
    // The bytes of each good entry under each kind: the reader knows the bytes alone.
    for (const kind of [0, 2, 3, 4, 5, 6]) {
      for (const at of [320, 331, 343]) {
        for (const value of [0x01, 0xff]) {
          if (bytes[at] === value) continue;
          const faulty = withByte(withByte(bytes, 63, kind), at, value);
          assert.equal(readerSays(c, faulty), kind === 4 ? "padding" : undefined, `${c.id}: under kind ${kind}, byte ${at} changed to ${value}`);
        }
      }
    }
  }
  // The 8 bytes of the request number behind them are free for kind 4 too.
  const forced = plain("exit-entry-forced-debt-older-age");
  const bytes = expectedOfName(forced.label, forced.input);
  for (const at of [344, 351]) assert.equal(readerSays(forced, withByte(bytes, at, bytes[at] ^ 0xff)), undefined, `${forced.id}: byte ${at} of the request number`);
});

test("the reader takes every value of the two seat maps of RootDelayed, also a bit for a seat that does not exist", () => {
  const c = plain("root-delayed");
  const bytes = expectedOfName(c.label, c.input);
  // ADR-117: the owners have seats 0 to 6 and the watchers 0 to 4. The maps are bytes 63 and 95.
  const maps: [at: number, values: number[]][] = [[63, [0x00, 0x7f, 0x80, 0xff]], [95, [0x00, 0x1f, 0x20, 0x40, 0x80, 0xff]]];
  for (const [at, values] of maps) {
    for (const map of values) assert.equal(readerSays(c, withByte(bytes, at, map)), undefined, `byte ${at} as the map ${map}`);
  }
  assert.equal(readerSays(c, withByte(withByte(bytes, 63, 0x80), 95, 0x20)), undefined, "a bit for no seat in both maps");
});

test("the reader reads bytes and not sense: it takes values that a rule makes zero in a good case", () => {
  const taken = (id: string, offsets: number[]): void => {
    const c = plain(id);
    const bytes = expectedOfName(c.label, c.input);
    for (const at of offsets) {
      assert.ok(bytes[at] === 0, `${id}: byte ${at} of the good bytes is zero`);
      for (const value of [0x01, 0xff]) assert.equal(readerSays(c, withByte(bytes, at, value)), undefined, `${id}: byte ${at} changed to ${value}`);
    }
  };
  // Point 5 of ADR-117. A line ID on routes 5 and 6, at offset 64.
  for (const id of ["payout-refused-exit-claim", "payout-refused-deposit-refund"]) taken(id, [64, 80, 95]);
  // Values behind the marker of a cancelled claim, kind 0: the hash, the amount, the age, the
  // time of filing, owner, receiver, the older age with its four values, and the vault.
  taken("exit-entry-cancelled-claim", [64, 95, 116, 127, 152, 159, 184, 191, 204, 223, 236, 255, 280, 287, 288, 320, 343, 352, 384, 447]);
  // An owner and a receiver for kind 2.
  taken("exit-entry-slow-debt-older-age", [204, 223, 236, 255]);
});

test("the reader takes the bytes of payExit by the kind of the entry: under a kind of another length they are refused as length", () => {
  // "What payExit takes": 194 bytes for the kinds 2 and 3, 257 for 4 and 5, 235 for 6.
  const sameLength = [["2", "3"], ["3", "2"], ["4", "5"], ["5", "4"]];
  const cases = goodNames().filter((c) => c.label === "payExit");
  assert.deepEqual([...new Set(cases.map((c) => c.input.entryKind))], payExitKinds);
  for (const c of cases) {
    const bytes = expectedOfName(c.label, c.input);
    for (const kind of payExitKinds) {
      const taken = kind === c.input.entryKind || sameLength.some(([own, other]) => own === c.input.entryKind && other === kind);
      assert.equal(readerSays(c, bytes, kind), taken ? undefined : "length", `${c.id}: read under kind ${kind}`);
    }
  }
});

// ---- Stops. The unchanged case goes first, so the stop is at the changed one.

const stopping: [message: string, c: Case][] = [
  ["unknown label 0xabcd", changed("note-0001", "unknown label", (c) => (c.label = "0xabcd"))],
  ["unknown label 0X0101", changed("note-0001", "label in capitals", (c) => (c.label = "0X0101"))],
  ["label 0x0911 is not worked out in this round", changed("seed-spend-secret-32768-0", "label of a later round", (c) => (c.label = "0x0911"))],
  ["unknown field colour in input", changed("note-0001", "unknown field", (c) => colour(c.input))],
  ["unknown field colour in input", changed("note-short", "unknown field in a case that would be refused", (c) => colour(c.input))],
  ["unknown field leaf in input", changed("note-node-0001", "a field of a tree in one node", (c) => (c.input.leaf = bytes32("01")))],
  ["field keyIndex is missing in input", changed("note-0001", "missing field", (c) => delete c.input.keyIndex)],
  ["input is not an object", changed("note-0001", "input is a list", (c) => (c.input = []))],
  ["unknown field colour in input", changed("notes-path-0", "unknown field beside leaves", (c) => colour(c.input))],
  ["unknown field child0 in input", changed("notes-path-0", "a child beside leaves", (c) => (c.input.child0 = bytes32("01")))],
  ["unknown field colour in leaves", changed("notes-path-0", "unknown field in leaves", (c) => colour(c.input.leaves[1]))],
  ["unknown field colour in leaves", changed("notes-position-2-34", "unknown field in leaves of a case that would be refused", (c) => colour(c.input.leaves[1]))],
  ["unknown field colour in leaves", changed("deposits-path-1", "unknown field in the fields of a leaf", (c) => colour(c.input.leaves[0]))],
  ["unknown field colour in leaves", changed("answers-path-last", "unknown field in the fields of a leaf", (c) => colour(c.input.leaves[0]))],
  ["unknown field noteLeaf in leaves", changed("notes-path-0", "fields of a leaf in a tree that has none", (c) => (c.input.leaves[1] = { position: "1", noteLeaf: bytes32("01") }))],
  ["field leaf is missing in leaves", changed("notes-path-0", "a leaf without leaf", (c) => delete c.input.leaves[1].leaf)],
  ["field position is missing in leaves", changed("notes-path-0", "a leaf without place", (c) => delete c.input.leaves[1].position)],
  ["field position is missing in leaves", changed("answers-path-last", "a leaf of fields without place", (c) => delete c.input.leaves[1].position)],
  ["field queue is missing in leaves", changed("answers-path-last", "a leaf of fields without one of them", (c) => delete c.input.leaves[1].queue)],
  ["field depositNumber is missing in leaves", changed("deposits-path-1", "a leaf of fields without place", (c) => delete c.input.leaves[0].depositNumber)],
  ["unknown field colour in nodes", changed("notes-path-0", "unknown field in nodes", (c) => colour(c.input.nodes[1]))],
  ["unknown field colour in pathOf", changed("notes-path-0", "unknown field in pathOf", (c) => colour(c.input.pathOf))],
  ["unknown field depositNumber in pathOf", changed("notes-path-0", "the place of another tree in pathOf", (c) => (c.input.pathOf = { depositNumber: "1" }))],
  ["unknown field colour in shownFor", changed("notes-path-0", "unknown field in shownFor", (c) => (c.input.shownFor = { position: "0", colour: "1" }))],
  ["unknown field colour in changedSibling", changed("notes-path-0", "unknown field in changedSibling", (c) => (c.input.changedSibling = { sibling: "0", value: bytes32("00"), colour: "1" }))],
  ["leaves is not a list", changed("notes-root-1", "leaves is an object", (c) => (c.input.leaves = {}))],
  ["nodes is not a list", changed("notes-path-0", "nodes is an object", (c) => (c.input.nodes = {}))],
  ["leaves is not an object", changed("notes-root-1", "a leaf is text", (c) => (c.input.leaves[0] = "1"))],
  ["pathOf is not an object", changed("notes-path-0", "pathOf is text", (c) => (c.input.pathOf = "0"))],
  ["a place is twice in leaves", changed("notes-root-4", "one place twice", (c) => (c.input.leaves[3].position = c.input.leaves[0].position))],
  ["a node in nodes is outside the tree", changed("notes-path-0", "node at level 0", (c) => (c.input.nodes[0].level = "0"))],
  ["a node in nodes is outside the tree", changed("notes-path-0", "node at level 18", (c) => (c.input.nodes[2] = { level: "18", index: "0", node: bytes32("a3") }))],
  ["a node in nodes is outside the tree", changed("notes-path-0", "node at index 4 of level 16", (c) => (c.input.nodes[2].index = "4"))],
  ["a node in nodes covers a leaf or another node", changed("notes-path-0", "node above a leaf", (c) => (c.input.nodes[0].index = "0"))],
  ["a node in nodes covers a leaf or another node", changed("notes-path-0", "node above a node", (c) => (c.input.nodes[0].index = "32768"))],
  ["a node in nodes covers a leaf or another node", changed("notes-path-0", "one node twice", (c) => c.input.nodes.push(c.input.nodes[0]))],
  ["pathOf is under a node in nodes", changed("notes-path-0", "path of a place under a node", (c) => (c.input.pathOf.position = "4"))],
  ["shownFor has no pathOf", changed("notes-root-1", "shownFor without pathOf", (c) => (c.input.shownFor = { position: "0" }))],
  ["changedSibling has no pathOf", changed("notes-root-1", "changedSibling without pathOf", (c) => withSibling(c, "0", bytes32("00")))],
  ["sibling in changedSibling is outside the path", changed("notes-3-leaves-path-0", "sibling 51 of 51", (c) => withSibling(c, "51", bytes32("00")))],
  ["pathOf is under a node in nodes", changed("example-entry", "path of a key under a node", (c) => (c.input.pathOf.key = key32(3n << 254n)))],
  ["changedSibling names a zero sibling", changed("example-entry", "changed sibling 9, which is zero", (c) => withSibling(c, "9", bytes32("ee")))],
  ["changedSibling names a zero sibling", changed("example-absent", "changed sibling 0, which is zero", (c) => withSibling(c, "0", bytes32("00")))],
  ["omittedSibling names a zero sibling", changed("example-entry", "omitted sibling 9, which is zero", (c) => (c.input.omittedSibling = { sibling: "9" }))],
  ["omittedSibling names a zero sibling", changed("example-absent", "omitted sibling 382, which is zero", (c) => (c.input.omittedSibling = { sibling: "382" }))],
  ["zeroSibling names a sibling that is not zero", changed("example-entry", "zero sibling 7, which is not zero", (c) => (c.input.zeroSibling = { sibling: "7" }))],
  ["zeroSibling names a sibling that is not zero", changed("example-absent", "zero sibling 383, which is not zero", (c) => (c.input.zeroSibling = { sibling: "383" }))],
  ["cutSibling does not name the last sibling that is not zero", changed("example-entry", "cut sibling 8, which is not the last", (c) => (c.input.cutSibling = { sibling: "8" }))],
  ["cutSibling does not name the last sibling that is not zero", changed("example-entry", "cut sibling 382, which is zero", (c) => (c.input.cutSibling = { sibling: "382" }))],
  ["cutSibling does not name the last sibling that is not zero", changed("example-absent", "cut sibling 0, which is zero", (c) => (c.input.cutSibling = { sibling: "0" }))],
  [
    "cutSibling does not name the last sibling that is not zero",
    changed("example-entry", "cut sibling 383 where every sibling is zero", (c) => {
      c.input.nodes = [];
      c.input.cutSibling = { sibling: "383" };
    }),
  ],
  ...["changedSibling", "omittedSibling", "zeroSibling", "cutSibling"].map((name): [string, Case] => [
    `sibling in ${name} is outside the path`,
    changed("example-entry", `sibling 384 of 384 in ${name}`, (c) => (c.input[name] = name === "changedSibling" ? { sibling: "384", value: bytes32("ee") } : { sibling: "384" })),
  ]),
  ...Object.entries(faultOf).flatMap(([name, fault]): [string, Case][] => [
    [`${name} has no pathOf`, changed("spend-labels-root-2", `${name} without pathOf`, (c) => (c.input[name] = fault))],
    [`${name} stands in a tree by place`, changed("notes-3-leaves-path-0", `${name} in a tree by place`, (c) => (c.input[name] = fault))],
    [`${name} stands in a tree by place`, changed("deposits-root-1", `${name} in a tree by place without pathOf`, (c) => (c.input[name] = fault))],
    [`unknown field ${name} in input`, changed("spend-label-node-0001", `${name} beside one node`, (c) => (c.input[name] = fault))],
    [`${name} is not an object`, changed("example-entry", `${name} is text`, (c) => (c.input[name] = "7"))],
    [`unknown field colour in ${name}`, changed("example-entry", `unknown field in ${name}`, (c) => (c.input[name] = { ...fault, colour: "1" }))],
    [`field ${Object.keys(fault)[0]} is missing in ${name}`, changed("example-entry", `${name} without its own field`, (c) => (c.input[name] = {}))],
  ]),
  ...["omittedSibling", "zeroSibling", "cutSibling"].flatMap((name): [string, Case][] => [
    [`unknown field value in ${name}`, changed("example-entry", `${name} with a value`, (c) => (c.input[name] = { ...faultOf[name], value: bytes32("ee") }))],
    [`sibling in ${name} is not a whole number in decimal text`, changed("example-entry", `${name} with a JSON number`, (c) => (c.input[name] = { sibling: 7 }))],
  ]),
  ["unknown field sibling in extraSibling", changed("example-entry", "extraSibling with a sibling", (c) => (c.input.extraSibling = { sibling: "7", value: bytes32("ee") }))],
  ["value in extraSibling is not lower-case hex", changed("example-entry", "extraSibling in capitals", (c) => (c.input.extraSibling = { value: bytes32("EE") }))],
  ...Object.keys(shownOf).flatMap((first, i, names) =>
    names.slice(i + 1).map((second): [string, Case] => [
      "more than one of shownFor, changedSibling, omittedSibling, zeroSibling, cutSibling and extraSibling in a tree by key",
      changed("example-entry", `${first} and ${second}`, (c) => Object.assign(c.input, { [first]: shownOf[first], [second]: shownOf[second] })),
    ]),
  ),
  ["keyIndex in input is not a whole number in decimal text", changed("note-0001", "number with a leading zero", (c) => (c.input.keyIndex = "01"))],
  ["keyIndex in input is not a whole number in decimal text", changed("note-0001", "JSON number", (c) => (c.input.keyIndex = 1))],
  ["keyIndex in input is not a whole number in decimal text", changed("note-0001", "number below zero", (c) => (c.input.keyIndex = "-1"))],
  ["keyIndex in input is not a whole number in decimal text", changed("note-0001", "number in hex", (c) => (c.input.keyIndex = "0x01"))],
  ["keyIndex in input is not a whole number in decimal text", changed("note-0001", "number with a line end", (c) => (c.input.keyIndex = "1\n"))],
  ["amount in input is not a whole number in decimal text", changed("note-0001", "amount with a leading zero", (c) => (c.input.amount = "01000000"))],
  ["keyRoot in input is not lower-case hex", changed("note-0001", "hex in capitals", (c) => (c.input.keyRoot = c.input.keyRoot.replace("0a", "0A")))],
  ["keyRoot in input is not lower-case hex", changed("note-0001", "hex with half a byte", (c) => (c.input.keyRoot = c.input.keyRoot.slice(0, -1)))],
  ["keyRoot in input is not lower-case hex", changed("note-0001", "hex without 0x", (c) => (c.input.keyRoot = c.input.keyRoot.slice(2)))],
  ["keyRoot in input is not lower-case hex", changed("note-0001", "null for hex", (c) => (c.input.keyRoot = null))],
  ["position in leaves is not a whole number in decimal text", changed("notes-root-1", "place with a leading zero", (c) => (c.input.leaves[0].position = "00"))],
  ["key in leaves is not lower-case hex", changed("spend-labels-root-2", "key in capitals", (c) => (c.input.leaves[0].key = c.input.leaves[0].key.replace("0a", "0A")))],
  ["leaf in leaves is not lower-case hex", changed("notes-root-1", "leaf with half a byte", (c) => (c.input.leaves[0].leaf = c.input.leaves[0].leaf.slice(0, -1)))],
  ["level in nodes is not a whole number in decimal text", changed("notes-path-0", "level with a leading zero", (c) => (c.input.nodes[0].level = "01"))],
  ["index in nodes is not a whole number in decimal text", changed("notes-path-0", "index as a JSON number", (c) => (c.input.nodes[0].index = 1))],
  ["node in nodes is not lower-case hex", changed("notes-path-0", "node without 0x", (c) => (c.input.nodes[0].node = c.input.nodes[0].node.slice(2)))],
  ["position in pathOf is not a whole number in decimal text", changed("notes-path-0", "path of a JSON number", (c) => (c.input.pathOf.position = 0))],
  ["position in shownFor is not a whole number in decimal text", changed("notes-path-0", "shown for a JSON number", (c) => (c.input.shownFor = { position: 0 }))],
  ["sibling in changedSibling is not a whole number in decimal text", changed("notes-3-leaves-path-0", "sibling with a leading zero", (c) => withSibling(c, "00", bytes32("00")))],
  ["value in changedSibling is not lower-case hex", changed("notes-3-leaves-path-0", "sibling value in capitals", (c) => withSibling(c, "0", bytes32("EE")))],
];

const doesNotFit = (base: Case, layout: Layout): void => {
  for (const [name, , width] of layout) {
    if (base.input[name]?.startsWith("0x") !== false || numbersWithReason.includes(name)) continue;
    stopping.push([
      `${name} in input does not fit ${width} bytes`,
      changed(base.id, `${name} one above the largest`, (c) => (c.input[name] = String(2n ** BigInt(8 * width)))),
    ]);
  }
};
for (const [label, layout] of Object.entries(layoutOf)) doesNotFit(firstGood(label, false), layout);
// The own values of each action code. The fields that all actions share are tried above, with the first good action.
for (const code of actionCodes) doesNotFit(firstAction(code), actionOf[code].own);
stopping.push([
  "requestNumber in leaves does not fit 8 bytes",
  changed("answers-path-last", "request number of a leaf one above the largest", (c) => (c.input.leaves[1].requestNumber = String(2n ** 64n))),
]);

// Round 2a. An unknown and a missing field in each new label.
for (const label of round2a) {
  const base = firstGood(label, false);
  const [first] = Object.keys(base.input);
  stopping.push(
    ["unknown field colour in input", changed(base.id, "unknown field", (c) => colour(c.input))],
    [`field ${first} is missing in input`, changed(base.id, `without ${first}`, (c) => delete c.input[first])],
  );
}
// A number that the ADR holds below what its field could take, one above and at the largest that fits.
for (const [id, name] of [["quick-batch-1", "landingPart"], ["root-normal", "notesInTree"], ["key-record-0001", "seat"], ["action-0019", "place"]]) {
  const { label, input } = plain(id);
  const width = layoutFor(label, input).find(([field]) => field === name)![2];
  const highest = highestOf[label][name];
  for (const value of [highest + 1n, 2n ** BigInt(8 * width) - 1n]) {
    stopping.push([`${name} in input is above ${highest}`, changed(id, `${name} ${value}`, (c) => (c.input[name] = String(value)))]);
  }
}

// Round 2b. An unknown field in each new label, and a missing one in each new label and each
// action code: the last of its input, which is never the code.
for (const label of round2b) {
  stopping.push(["unknown field colour in input", changed(firstGood(label, false).id, "unknown field", (c) => colour(c.input))]);
}
for (const base of firstOfEachLayout(round2b)) {
  const last = Object.keys(base.input).at(-1)!;
  stopping.push([`field ${last} is missing in input`, changed(base.id, `without ${last}`, (c) => delete c.input[last])]);
}
// A field of another action code, in each code: the root hash of 0x0008, and in 0x0008 itself
// the set hash of 0x000f, which has the same bytes at the same offset.
for (const code of actionCodes) {
  const other = code === "0x0008" ? "newSetHash" : "rootHash";
  stopping.push([`unknown field ${other} in input`, changed(firstAction(code).id, `the ${other} of another code`, (c) => (c.input[other] = bytes32("21")))]);
}
const ruledOut = (name: string): string => `${name} in input is a value that the ADR rules out`;
// Section 9 names the twelve codes that work at once: 0x000e can name none of them.
const codesAtOnce = actionCodes.filter((code) => !codesThatWait.includes(code));
stopping.push(
  ["unknown field updateNumber in input", changed("action-0015", "the update number of 0x001a beside its address", (c) => (c.input.updateNumber = "6"))],
  // A code without a row has the fields that all actions share and no other.
  ["unknown field lengthInSeconds in input", changed("action-0001", "the retired code 0x0018", (c) => (c.input.actionCode = "0x0018"))],
  ["unknown field rootHash in input", changed("action-0008", "one byte for the code", (c) => (c.input.actionCode = "0x08"))],
  ["unknown field lengthInSeconds in input", changed("action-0001", "without its code", (c) => delete c.input.actionCode)],
  ["field actionCode is missing in input", changed("action-0002", "without its code", (c) => delete c.input.actionCode)],
  ["actionCode in input is not lower-case hex", changed("action-0002", "code in capitals", (c) => (c.input.actionCode = "0x000A"))],
  ["actionCode in input is not lower-case hex", changed("action-0002", "code in decimal", (c) => (c.input.actionCode = "2"))],
  ["actionCode in input is not lower-case hex", changed("action-0002", "code as a JSON number", (c) => (c.input.actionCode = 2))],
  ["actionCode in input is not lower-case hex", changed("action-0002", "the name of a method for its code", (c) => (c.input.actionCode = "toString"))],
  ["cancelledActionCode in input is not lower-case hex", changed("action-000e", "cancelled code in decimal", (c) => (c.input.cancelledActionCode = "12"))],
  // extraBytes is a field of an action and of no other label, also inside a list.
  ...["0x0101", "0x0303", "0x0509", ...round2b.filter((label) => label !== "0x0508")].map((label): [string, Case] => [
    "unknown field extraBytes in input",
    changed(firstGood(label, false).id, "extra bytes", (c) => (c.input.extraBytes = "0x00")),
  ]),
  ["unknown field extraBytes in additions", changed("list-update-1-and-1", "extra bytes in an addition", (c) => (c.input.additions[0].extraBytes = "0x00"))],
  ["extraBytes in input is not lower-case hex", changed("action-0002", "extra bytes in capitals", (c) => (c.input.extraBytes = "0xAA"))],
  ["extraBytes in input is not lower-case hex", changed("action-0008-old-148-bytes", "extra bytes as a list", (c) => (c.input.extraBytes = []))],
  // A field that a worked-out value is made of, and a list.
  ["field linkKey is missing in input", changed("key-record-0001", "without its link key", (c) => delete c.input.linkKey)],
  ["field networkName is missing in input", changed("name-and-keys-1", "without its name", (c) => delete c.input.networkName)],
  ["field additions is missing in input", changed("list-update-1-and-1", "without its additions", (c) => delete c.input.additions)],
  ["field removals is missing in input", changed("list-update-1-and-1", "without its removals", (c) => delete c.input.removals)],
  // The label of a block is no label of this round.
  ["label 0x0804 is not worked out in this round", changed("key-record-0001", "its link key under the label of a block", (c) => Object.assign(c, { label: "0x0804", input: { linkKey: c.input.linkKey } }))],
  // What the program works out is no field of an input.
  ["unknown field nodeName in input", changed("key-record-0001", "the node name given", (c) => (c.input.nodeName = bytes32("01")))],
  ["unknown field numberOfAdditions in input", changed("list-update-1-and-1", "the number of additions given", (c) => (c.input.numberOfAdditions = "1"))],
  ["unknown field numberOfRemovals in input", changed("list-update-1-and-1", "the number of removals given", (c) => (c.input.numberOfRemovals = "1"))],
  ["unknown field nameLength in input", changed("name-and-keys-1", "the length of the name given", (c) => (c.input.nameLength = "1"))],
  ["unknown field signed in input", changed("action-0002", "the signed bytes given", (c) => (c.input.signed = "0x" + "00".repeat(40)))],
  // Lists of addresses: what stops inside one of them stops the case.
  ...["addresses", "additions", "removals"].flatMap((list): [string, Case][] => {
    const id = list === "addresses" ? "first-list-2" : "list-update-2-and-3";
    return [
      [`unknown field colour in ${list}`, changed(id, `unknown field in the last of the ${list}`, (c) => colour(c.input[list].at(-1)))],
      [`field address is missing in ${list}`, changed(id, `the last of the ${list} without its address`, (c) => delete c.input[list].at(-1).address)],
      [`address in ${list} is not lower-case hex`, changed(id, `the last of the ${list} in capitals`, (c) => (c.input[list].at(-1).address = "0x" + "EE".repeat(20)))],
      [`${list} is not a list`, changed(id, `${list} is an object`, (c) => (c.input[list] = {}))],
      [`${list} is not an object`, changed(id, `the last of the ${list} is text`, (c) => (c.input[list][1] = c.input[list][1].address))],
    ];
  }),
  ["unknown field colour in addresses", changed("first-list-swapped", "unknown field in an address of a case that would be refused", (c) => colour(c.input.addresses[1]))],
  // Section 9, values that the ADR rules out and the README has no reason for. A pay address
  // and a token are never zero, and the first message and the first update have number 1.
  [ruledOut("payAddress"), changed("pay-address-0001", "pay address zero", (c) => (c.input.payAddress = address20(0)))],
  [ruledOut("messageNumber"), changed("pay-address-0001", "message number 0", (c) => (c.input.messageNumber = "0"))],
  [ruledOut("token"), changed("action-0016", "token zero", (c) => (c.input.token = address20(0)))],
  [ruledOut("updateNumber"), changed("list-update-1-and-1", "update number 0", (c) => (c.input.updateNumber = "0"))],
  // A day is the start of that day: 86,400 divides it.
  ...["fileDate", "dayMade"].flatMap((name) =>
    [1n, 86399n].map((seconds): [string, Case] => [
      ruledOut(name),
      changed("list-update-1-and-1", `${name} ${seconds} seconds into its day`, (c) => (c.input[name] = String(BigInt(c.input[name]) + seconds))),
    ]),
  ),
  // 0x000e names a vote that waits: no code that works at once, and no code that is none.
  ...[...codesAtOnce, "0x0000", "0x0018", "0x001d", "0xffff"].map((code): [string, Case] => [
    ruledOut("cancelledActionCode"),
    changed("action-000e", `cancels a ${code}`, (c) => (c.input.cancelledActionCode = code)),
  ]),
  // 0x001b takes the oracle away with zero for both values. Only one zero is refused.
  ["only one of newOracleContract and codeHash in input is zero", changed("action-001b", "a zero oracle address alone", (c) => (c.input.newOracleContract = address20(0)))],
  ["only one of newOracleContract and codeHash in input is zero", changed("action-001b", "a zero code hash alone", (c) => (c.input.codeHash = bytes32("00")))],
  // The network name is ASCII.
  ...["0x80", "0xff", "0x73c3a9"].map((name): [string, Case] => ["networkName in input is not ASCII", changed("name-and-keys-1", `name ${name}`, (c) => (c.input.networkName = name))]),
  ["networkName in input is not ASCII", changed("name-and-keys-256", "a last byte 0x80 in a case that would be refused", (c) => (c.input.networkName = c.input.networkName.slice(0, -2) + "80"))],
  ["networkName in input is not lower-case hex", changed("name-and-keys-1", "the name as text", (c) => (c.input.networkName = "sietch"))],
);
// Lines and seats: what stops inside one of them stops the case.
for (const id of ["lines-2", "quick-batch-2"]) {
  stopping.push(
    ["unknown field colour in lines", changed(id, "unknown field in the last line", (c) => colour(c.input.lines[1]))],
    ["field share is missing in lines", changed(id, "the last line without its share", (c) => delete c.input.lines[1].share)],
    [
      "unknown field oneTimeKey in lines",
      changed(id, "the last line with the first hash of a tag", (c) => {
        const { withdrawalTag, ...others } = c.input.lines[1];
        c.input.lines[1] = { ...others, oneTimeKey: withdrawalTag };
      }),
    ],
    ["asset in lines does not fit 8 bytes", changed(id, "asset of the last line one above the largest", (c) => (c.input.lines[1].asset = String(2n ** 64n)))],
    ["share in lines is not a whole number in decimal text", changed(id, "share of the last line as a JSON number", (c) => (c.input.lines[1].share = 2000001))],
    ["marker in lines is not lower-case hex", changed(id, "marker of the last line in capitals", (c) => (c.input.lines[1].marker = bytes32("EE")))],
    ["lines is not a list", changed(id, "lines is an object", (c) => (c.input.lines = {}))],
    ["lines is not an object", changed(id, "the last line is text", (c) => (c.input.lines[1] = "1"))],
  );
}
stopping.push(
  ["unknown field colour in lines", changed("lines-33", "unknown field in the last line of a case that would be refused", (c) => colour(c.input.lines[32]))],
  ["unknown field colour in lines", changed("quick-batch-33-lines", "unknown field in the last line of a case that would be refused", (c) => colour(c.input.lines[32]))],
  ["unknown field colour in seats", changed("validator-set-full", "unknown field in the last seat", (c) => colour(c.input.seats[19]))],
  ["unknown field colour in seats", changed("validator-set-short", "unknown field in the last seat of a case that would be refused", (c) => colour(c.input.seats[19]))],
  ["field slhDsaKey is missing in seats", changed("validator-set-full", "the last seat without its SLH-DSA key", (c) => delete c.input.seats[19].slhDsaKey)],
  ["field leanSphincsKey is missing in seats", changed("validator-set-full", "the last seat without its leanSPHINCS key", (c) => delete c.input.seats[19].leanSphincsKey)],
  ["slhDsaKey in seats is not lower-case hex", changed("validator-set-full", "a key of the last seat in capitals", (c) => (c.input.seats[19].slhDsaKey = bytes32("EE")))],
  ["seats is not a list", changed("validator-set-full", "seats is an object", (c) => (c.input.seats = {}))],
  ["seats is not an object", changed("validator-set-full", "the last seat is text", (c) => (c.input.seats[19] = "0x00"))],
  ["seats does not have 20 entries", changed("validator-set-full", "19 seats", (c) => c.input.seats.pop())],
  ["seats does not have 20 entries", changed("validator-set-full", "21 seats", (c) => c.input.seats.push(emptySeat))],
  ["seats does not have 20 entries", changed("validator-set-full", "no seats", (c) => (c.input.seats = []))],
  // What the program works out is no field of an input.
  ["unknown field numberOfLines in input", changed("quick-batch-1", "the number of lines given", (c) => (c.input.numberOfLines = "1"))],
  ["unknown field noteHash in input", changed("deposit-with-pack", "the note hash given", (c) => (c.input.noteHash = bytes32("01")))],
  ["unknown field signed in input", changed("veto-0001", "the signed bytes given", (c) => (c.input.signed = "0x" + "00".repeat(40)))],
  // The interface version is hex.
  ["interfaceVersion in input is not lower-case hex", changed("veto-0001", "interface version in capitals", (c) => (c.input.interfaceVersion = "0x000A"))],
  ["interfaceVersion in input is not lower-case hex", changed("root-normal", "interface version in decimal", (c) => (c.input.interfaceVersion = "256"))],
  ["interfaceVersion in input is not lower-case hex", changed("quick-batch-1", "interface version as a JSON number", (c) => (c.input.interfaceVersion = 256))],
  ["chainId in input is not a whole number in decimal text", changed("root-normal", "chain ID in hex", (c) => (c.input.chainId = "0x7a69"))],
  ["rootContract in input is not lower-case hex", changed("root-normal", "an address in capitals", (c) => (c.input.rootContract = c.input.rootContract.replace("a0", "A0")))],
);

// The ten names. In a case of a name only a fault field leads to a refusal: everything else that
// is wrong stops the program.
const noGoodBytes = (reason: string): string => `no good bytes follow from input: ${reason}`;
const twoFaults = "more than one of extraBytes, missingBytes, recordLength and changedByte in input";
const noPaddingByte = "changedByte in input hits no padding byte";
const noRefusalNamed = "the ADR names no refusal for the bytes with this fault";
const sameValue = "value in changedByte is the value that the byte has";
// One fault of each kind that is good where it stands alone: in RootRejected, and for the length
// of the record in Deposited.
const oneFault: Fields = { extraBytes: "0xff", missingBytes: "1", recordLength: "202", changedByte: { offset: "32", value: "0x01" } };
const changedByte = (offset: number | string, value = "0x01") => (c: Case): void => {
  c.input.changedByte = { offset: String(offset), value };
};
const twoNotes = "exit-entry-change-two-notes-older-age";
stopping.push(
  // The names are spelled as in the README, and no label number stands for one.
  ...["deposited", "Deposited(bytes,address)", "PAYEXIT", "toString"].map((label): [string, Case] => [`unknown label ${label}`, changed("deposited", `the label ${label}`, (c) => (c.label = label))]),
  // An unknown field, in each name and each kind of payExit.
  ...firstOfEachName().map((base): [string, Case] => ["unknown field colour in input", changed(base.id, "unknown field", (c) => colour(c.input))]),
  ["unknown field colour in input", changed("root-rejected-short", "unknown field in a case that would be refused", (c) => colour(c.input))],
  ["input is not an object", changed("root-rejected", "input is a list", (c) => (c.input = []))],
  // A field of another name, and a value that the program works out.
  ["unknown field caller in input", changed("collect-deposit-fee", "the caller of Deposited", (c) => (c.input.caller = address20(1)))],
  ["unknown field kind in input", changed("pay-exit-refund", "the kind of a record beside a deposit record", (c) => (c.input.kind = "1"))],
  ["unknown field oneTimeKey in input", changed("pay-exit-slow-debt", "the first hash of a tag beside a line", (c) => (c.input.oneTimeKey = bytes32("21")))],
  ["unknown field noteHash in input", changed("deposited", "the note hash given", (c) => (c.input.noteHash = bytes32("01")))],
  ["unknown field topic in input", changed("root-rejected", "the topic given", (c) => (c.input.topic = bytes32("01")))],
  ["unknown field selector in input", changed("is-sanctioned", "the selector given", (c) => (c.input.selector = "0x01020304"))],
  // A missing field. The kind of the entry says what payExit takes, so nothing is read without it.
  ["field caller is missing in input", changed("deposited", "without its caller", (c) => delete c.input.caller)],
  ["field entryKind is missing in input", changed("pay-exit-slow-debt", "without the kind of the entry", (c) => delete c.input.entryKind)],
  ["field marker is missing in input", changed("pay-exit-refund", "without its marker", (c) => delete c.input.marker)],
  ["field marker is missing in input", changed("pay-exit-claim", "without its marker", (c) => delete c.input.marker)],
  // More than one fault field. Each of the two is good alone.
  ...([
    ["root-rejected", "extraBytes", "missingBytes"],
    ["root-rejected", "extraBytes", "changedByte"],
    ["root-rejected", "missingBytes", "changedByte"],
    ["deposited", "extraBytes", "recordLength"],
    ["deposited", "missingBytes", "recordLength"],
  ] as [string, string, string][]).map(([id, first, second]): [string, Case] => [
    twoFaults,
    changed(id, `${first} and ${second}`, (c) => Object.assign(c.input, { [first]: oneFault[first], [second]: oneFault[second] })),
  ]),
  // A fault field where the README does not have it: the length of the record outside Deposited,
  // and a changed byte in a call, which has no padding.
  ["recordLength stands in a case of RootRejected", changed("root-rejected", "a length of the record", (c) => (c.input.recordLength = "202"))],
  ["recordLength stands in a case of collectDepositFee", changed("collect-deposit-fee", "a length of the record", (c) => (c.input.recordLength = "202"))],
  ...["refund-deposit", "pay-exit-slow-debt", "pay-exit-forced-debt", "pay-exit-refund", "collect-deposit-fee"].map((id): [string, Case] => [
    `changedByte stands in a case of ${plain(id).label}`,
    changed(id, "a changed byte", changedByte(0)),
  ]),
  // A fault that changes nothing, or that cannot be made.
  ["extraBytes in input has no byte", changed("root-rejected", "extra bytes without a byte", (c) => (c.input.extraBytes = "0x"))],
  ["extraBytes in input has no byte", changed("pay-exit-refund", "extra bytes without a byte", (c) => (c.input.extraBytes = "0x"))],
  ["missingBytes in input is 0", changed("root-rejected", "no byte missing", (c) => (c.input.missingBytes = "0"))],
  // Section 10: RootRejected has 64 bytes and the question 36.
  ["missingBytes in input is more than the bytes that are there", changed("root-rejected", "65 bytes missing", (c) => (c.input.missingBytes = "65"))],
  ["missingBytes in input is more than the bytes that are there", changed("is-sanctioned", "2^64 bytes missing", (c) => (c.input.missingBytes = String(2n ** 64n)))],
  ["recordLength in input is the length of the record", changed("deposited", "203 as the length of the record", (c) => (c.input.recordLength = "203"))],
  ["recordLength in input does not fit 32 bytes", changed("deposited", "2^256 as the length of the record", (c) => (c.input.recordLength = String(2n ** 256n)))],
  ["offset in changedByte is outside the data", changed("root-rejected", "the byte behind the last", changedByte(64))],
  ["offset in changedByte is outside the data", changed(twoNotes, "the byte behind the last", changedByte(448))],
  ["offset in changedByte is outside the data", changed("root-delayed", "a byte far behind the last", changedByte(String(2n ** 64n)))],
  [sameValue, changed("root-rejected", "a padding byte changed to zero", changedByte(32, "0x00"))],
  ["value in changedByte is not one byte", changed("root-rejected", "a padding byte changed to two bytes", changedByte(32, "0x0101"))],
  ["value in changedByte is not one byte", changed("root-rejected", "a padding byte changed to no byte", changedByte(32, "0x"))],
  // A changed byte that ADR-117 does not fix: the root hash, the first and the last byte of the
  // number, the map, a marker, the vault, and in Deposited a byte of the caller and of the record.
  ...([["root-rejected", 0], ["root-rejected", 31], ["root-rejected", 56], ["root-rejected", 63], ["root-voided", 56], ["root-delayed", 63], ["root-delayed", 95], [twoNotes, 0], [twoNotes, 447]] as [string, number][]).map(
    ([id, offset]): [string, Case] => [noPaddingByte, changed(id, `byte ${offset} changed`, changedByte(offset))],
  ),
  ...[44, 298].map((offset): [string, Case] => [noPaddingByte, changed("deposited", `byte ${offset} changed`, changedByte(offset))]),
  ...[32, 108].map((offset): [string, Case] => [noPaddingByte, changed("payout-refused-quick", `byte ${offset} changed`, changedByte(offset))]),
  [noPaddingByte, changed("is-sanctioned", "byte 16 changed", changedByte(16))],
  // Bytes 320 to 343 of an exit entry are fixed for kind 4 alone. In a change they belong to a line ID.
  ...[320, 343].map((offset): [string, Case] => [noPaddingByte, changed(twoNotes, `byte ${offset} changed`, changedByte(offset))]),
  // A changed byte that ADR-117 fixes, with another value that the ADR allows there: another
  // route, another kind, and another deposit number below 2^32. The data has no fault then.
  [noRefusalNamed, changed("payout-refused-quick", "route 2 in the byte of the route", changedByte(31, "0x02"))],
  [noRefusalNamed, changed(twoNotes, "kind 2 in the byte of the kind", changedByte(63, "0x02"))],
  [noRefusalNamed, changed("exit-entry-forced-debt-older-age", "kind 5 in the byte of the kind", changedByte(63, "0x05"))],
  [noRefusalNamed, changed("deposited", "8 in the last byte of the deposit number", changedByte(107, "0x08"))],
  [noRefusalNamed, changed("deposited", "1 in the fifth byte of the deposit number", changedByte(104))],
  // A byte that ADR-117 fixes, changed to the value that it has: the route 1, the number 64 of
  // the first word, the length 203, the label, the note version, the kind 5 and the question.
  ...([["payout-refused-quick", 31, "0x01"], ["deposited", 31, "0x40"], ["deposited", 95, "0xcb"], ["deposited", 97, "0x01"], ["deposited", 246, "0x01"], [twoNotes, 63, "0x05"], ["is-sanctioned", 0, "0xdf"]] as [string, number, string][]).map(
    ([id, offset, value]): [string, Case] => [sameValue, changed(id, `byte ${offset} changed to ${value}, which it has`, changedByte(offset, value))],
  ),
  // The forms of the fault fields.
  ["missingBytes in input is not a whole number in decimal text", changed("root-rejected", "missing bytes as a JSON number", (c) => (c.input.missingBytes = 1))],
  ["missingBytes in input is not a whole number in decimal text", changed("root-rejected", "missing bytes with a leading zero", (c) => (c.input.missingBytes = "01"))],
  ["extraBytes in input is not lower-case hex", changed("root-rejected", "extra bytes in capitals", (c) => (c.input.extraBytes = "0xFF"))],
  ["recordLength in input is not a whole number in decimal text", changed("deposited", "the length of the record in hex", (c) => (c.input.recordLength = "0xca"))],
  ["changedByte is not an object", changed("root-rejected", "a changed byte as text", (c) => (c.input.changedByte = "32"))],
  ["field value is missing in changedByte", changed("root-rejected", "a changed byte without its value", (c) => (c.input.changedByte = { offset: "32" }))],
  ["field offset is missing in changedByte", changed("root-rejected", "a changed byte without its offset", (c) => (c.input.changedByte = { value: "0x01" }))],
  ["unknown field colour in changedByte", changed("root-rejected", "unknown field in a changed byte", (c) => (c.input.changedByte = { offset: "32", value: "0x01", colour: "1" }))],
  ["offset in changedByte is not a whole number in decimal text", changed("root-rejected", "the offset as a JSON number", (c) => (c.input.changedByte = { offset: 32, value: "0x01" }))],
  ["value in changedByte is not lower-case hex", changed("root-rejected", "the value in capitals", changedByte(32, "0xFF"))],
  // An unknown route and an unknown kind of an exit entry. ExitEntry has 0 for a cancelled claim, payExit has not.
  ...["0", "7", "255"].map((route): [string, Case] => [ruledOut("route"), changed("payout-refused-quick", `route ${route}`, (c) => (c.input.route = route))]),
  ...["1", "7", "255"].map((kind): [string, Case] => [ruledOut("entryKind"), changed("exit-entry-claim-eth-vault", `entry kind ${kind}`, (c) => (c.input.entryKind = kind))]),
  ...["0", "1", "7", String(2n ** 64n)].map((kind): [string, Case] => [ruledOut("entryKind"), changed("pay-exit-slow-debt", `entry kind ${kind}`, (c) => (c.input.entryKind = kind))]),
  ["entryKind in input is not a whole number in decimal text", changed("pay-exit-slow-debt", "entry kind with a leading zero", (c) => (c.input.entryKind = "02"))],
  ["entryKind in input is not a whole number in decimal text", changed("exit-entry-claim-eth-vault", "entry kind as a JSON number", (c) => (c.input.entryKind = 5))],
  // "What payExit takes": a forced debt has a request record, which is a record of kind 1.
  ["kind in input is not 1 for entryKind 4", changed("pay-exit-forced-debt", "a claim record", (c) => (c.input.kind = "2"))],
  // The layout of PayoutRefused: the line ID is zero for routes 5 and 6.
  ...["payout-refused-exit-claim", "payout-refused-deposit-refund"].map((id): [string, Case] => [
    "lineId in input is not zero for route 5 or 6",
    changed(id, "a line ID", (c) => (c.input.lineId = bytes32("00").slice(0, -1) + "1")),
  ]),
  // The layout of ExitEntry and the points under it. Each case breaks one of them alone.
  ["a value behind the marker in input is not zero for entryKind 0", changed("exit-entry-cancelled-claim", "an age", (c) => (c.input.age = "1"))],
  ["a value behind the marker in input is not zero for entryKind 0", changed("exit-entry-cancelled-claim", "a hash of what payExit is given", (c) => (c.input.payHash = bytes32("21")))],
  ["vault in input is 0 for an entryKind other than 0", changed("exit-entry-claim-eth-vault", "vault 0", (c) => (c.input.vault = "0"))],
  ...["owner", "receiver"].map((name): [string, Case] => [
    "owner or receiver in input is not zero for entryKind 2 or 3",
    changed("exit-entry-slow-debt-older-age", `${name} of a debt`, (c) => (c.input[name] = address20(1))),
  ]),
  [
    "owner or receiver in input is not zero for entryKind 2 or 3",
    changed("exit-entry-claim-eth-vault", "a late Quick debt with the owner and receiver of a claim", (c) => (c.input.entryKind = "3")),
  ],
  ["age in input is not 0 for entryKind 6", changed("exit-entry-refund", "an age", (c) => (c.input.age = "1"))],
  ...["oldMarker1", "oldSpend1", "oldMarker2", "oldSpend2"].map((name): [string, Case] => [
    "an old marker or line ID in input is not zero for withdrawalAge 0",
    changed("exit-entry-claim-eth-vault", `${name} without an older age`, (c) => (c.input[name] = bytes32("00").slice(0, -1) + "1")),
  ]),
  ["oldSpend1 in input does not start with 24 zero bytes for entryKind 4", changed("exit-entry-forced-debt-older-age", "a request number of 9 bytes", (c) => (c.input.oldSpend1 = "0x" + "00".repeat(23) + "01" + "00".repeat(8)))],
  ...["exit-entry-slow-debt-older-age", "exit-entry-forced-debt-older-age"].map((id): [string, Case] => [
    "oldMarker1 in input is not the marker for a debt with an older age",
    changed(id, "another first old marker", (c) => (c.input.oldMarker1 = otherLastDigit(c.input.oldMarker1))),
  ]),
  [
    "oldMarker1 in input is not the marker for a debt with an older age",
    changed("exit-entry-slow-debt-older-age", "a late Quick debt with another first old marker", (c) => Object.assign(c.input, { entryKind: "3", oldMarker1: otherLastDigit(c.input.oldMarker1) })),
  ],
  ["oldMarker1 in input is not below oldMarker2", changed(twoNotes, "the old markers in the other order", (c) => Object.assign(c.input, { oldMarker1: c.input.oldMarker2, oldMarker2: c.input.oldMarker1 }))],
  ["oldMarker1 in input is not below oldMarker2", changed(twoNotes, "one old marker twice", (c) => (c.input.oldMarker2 = c.input.oldMarker1))],
  // A value from which no good bytes follow, also one that a label number refuses with a reason.
  ["route in input does not fit 1 bytes", changed("payout-refused-quick", "route 256", (c) => (c.input.route = "256"))],
  ["amount in input does not fit 12 bytes", changed(twoNotes, "amount 2^96", (c) => (c.input.amount = String(two96)))],
  ["restartNumber in input does not fit 8 bytes", changed("root-rejected", "restart number 2^64", (c) => (c.input.restartNumber = String(2n ** 64n)))],
  [noGoodBytes("share-zero"), changed("pay-exit-slow-debt", "share 0 without fee and tip", (c) => Object.assign(c.input, { share: "0", quickFee: "0", payoutTip: "0" }))],
  [noGoodBytes("fee-above-share"), changed("pay-exit-slow-debt", "share one below fee and tip", (c) => (c.input.share = String(BigInt(c.input.quickFee) + BigInt(c.input.payoutTip) - 1n)))],
  [noGoodBytes("digits"), changed("pay-exit-late-quick-debt", "quick fee 101", (c) => (c.input.quickFee = "101"))],
  [noGoodBytes("amount"), changed("pay-exit-slow-debt", "share 2^96", (c) => (c.input.share = String(two96)))],
  ...["0", "3"].map((kind): [string, Case] => [noGoodBytes("unknown-code"), changed("pay-exit-claim", `a record of kind ${kind}`, (c) => (c.input.kind = kind))]),
  [noGoodBytes("unknown-code"), changed("pay-exit-forced-debt", "a record of kind 3", (c) => (c.input.kind = "3"))],
  [noGoodBytes("position"), changed("pay-exit-forced-debt", "position 2^34", (c) => (c.input.position = String(2n ** 34n)))],
  ...["deposited", "refund-deposit", "pay-exit-refund", "collect-deposit-fee"].flatMap((id): [string, Case][] => [
    [noGoodBytes("deposit-number"), changed(id, "deposit number 0", (c) => (c.input.depositNumber = "0"))],
    [noGoodBytes("version"), changed(id, "note version 2", (c) => (c.input.version = "2"))],
  ]),
  [noGoodBytes("amount"), changed("deposited", "amount credited 2^96", (c) => (c.input.amountCredited = String(two96)))],
  [noGoodBytes("length"), changed("pay-exit-refund", "a short marker", (c) => (c.input.marker = c.input.marker.slice(0, -2)))],
  [noGoodBytes("length"), changed("root-rejected-short", "a long root hash in a case that would be refused", (c) => (c.input.rootHash += "00"))],
  ["rootHash in input is not lower-case hex", changed("root-rejected", "the root hash in capitals", (c) => (c.input.rootHash = bytes32("EE")))],
  ["route in input is not a whole number in decimal text", changed("payout-refused-quick", "the route in hex", (c) => (c.input.route = "0x01"))],
  ["ownerSeats in input is not lower-case hex", changed("root-delayed", "the owner seats in decimal", (c) => (c.input.ownerSeats = "4"))],
);

// Round 2c. The three messages of a reserve. SIE-556: what no refusal reason has a name for
// stops the program, and so does a message before that is not a good message of the same
// reserve with the number before.
const oneOfTwo = "not exactly one of previousMessageHash and messageBefore in input";
const wouldBeRefused = (reason: string): string => `the message in messageBefore would be refused: ${reason}`;
const noneOfThree = "messageLabel in messageBefore is none of the three labels";
const notOneLess = (where: string): string => `sequenceNumber in messageBefore is not one less than in ${where}`;
const otherReserve = (where: string): string => `messageBefore in ${where} names another reserve`;
const aboveLast = `sequenceNumber in input is above ${2n ** 32n - 1n}`;
stopping.push(
  // Point 3 of ADR-113: a reserve number is below 2^15, and only reserve 0 may send a fee rate.
  ...["reserve-payment", "reserve-new-keys"].flatMap((id) =>
    [String(2n ** 15n), "65535"].map((reserve): [string, Case] => [`reserve in input is above ${2n ** 15n - 1n}`, changed(id, `reserve ${reserve}`, (c) => (c.input.reserve = reserve))]),
  ),
  ...["1", String(2n ** 15n - 1n)].map((reserve): [string, Case] => ["reserve in input is above 0", changed("reserve-fee-rate", `reserve ${reserve}`, (c) => (c.input.reserve = reserve))]),
  // The sequence number is 1 for the first message, and 2^32 is refused.
  ...reserveLabels.flatMap((label): [string, Case][] => {
    const { id } = firstGood(label, false);
    return [
      [ruledOut("sequenceNumber"), changed(id, "sequence number 0", (c) => (c.input.sequenceNumber = "0"))],
      [aboveLast, changed(id, "sequence number 2^32", (c) => (c.input.sequenceNumber = String(2n ** 32n)))],
    ];
  }),
  [aboveLast, changed("reserve-payment", "sequence number 2^64 - 1", (c) => (c.input.sequenceNumber = String(2n ** 64n - 1n)))],
  [ruledOut("sequenceNumber"), changed("reserve-chain-1-payment", "sequence number 0 with 32 zero bytes for the hash", (c) => (c.input.sequenceNumber = "0"))],
  // The amount of a payment is at least 1, and one that does not fit its 12 bytes is never cut.
  [ruledOut("amount"), changed("reserve-payment", "amount 0", (c) => (c.input.amount = "0"))],
  ["amount in input does not fit 12 bytes", changed("reserve-payment", "amount 2^96", (c) => (c.input.amount = String(two96)))],
  // A number of keys that is the number of the keys names no fault, and one above 255 has no byte.
  ["numberOfKeys in input is the number of newKeys", changed("reserve-new-keys", "the number of keys as counted", (c) => (c.input.numberOfKeys = "5"))],
  ["numberOfKeys in input is the number of newKeys", changed("reserve-new-keys-4-count-5", "the number of keys as counted in a case that would be refused", (c) => (c.input.numberOfKeys = "4"))],
  ["numberOfKeys in input is the number of newKeys", changed("reserve-new-keys", "no keys and the number 0", (c) => Object.assign(c.input, { newKeys: [], numberOfKeys: "0" }))],
  ...["256", String(2n ** 64n)].map((count): [string, Case] => ["numberOfKeys in input does not fit 1 bytes", changed("reserve-new-keys", `number of keys ${count}`, (c) => (c.input.numberOfKeys = count))]),
  ["numberOfKeys in input is not a whole number in decimal text", changed("reserve-new-keys", "number of keys in hex", (c) => (c.input.numberOfKeys = "0x04"))],
  ["numberOfKeys in input is not a whole number in decimal text", changed("reserve-new-keys", "number of keys as a JSON number", (c) => (c.input.numberOfKeys = 4))],
  ["numberOfKeys in input is not a whole number in decimal text", changed("reserve-new-keys", "number of keys with a leading zero", (c) => (c.input.numberOfKeys = "04"))],
  // The number of keys is a field of new keys alone.
  ...["reserve-payment", "reserve-fee-rate"].map((id): [string, Case] => ["unknown field numberOfKeys in input", changed(id, "a number of keys", (c) => (c.input.numberOfKeys = "5"))]),
  // The program counts the keys into 1 byte.
  ["the number of newKeys does not fit 1 bytes", changed("reserve-new-keys", "256 keys", (c) => (c.input.newKeys = Array.from({ length: 256 }, (_, i) => ({ key: key32Of(i + 1) }))))],
  // The list of the keys: what stops inside it stops the case.
  ["field newKeys is missing in input", changed("reserve-new-keys", "without its keys", (c) => delete c.input.newKeys)],
  ["newKeys is not a list", changed("reserve-new-keys", "the keys as an object", (c) => (c.input.newKeys = {}))],
  ["newKeys is not an object", changed("reserve-new-keys", "the last key as text", (c) => (c.input.newKeys[4] = c.input.newKeys[4].key))],
  ["unknown field colour in newKeys", changed("reserve-new-keys", "unknown field in the last key", (c) => colour(c.input.newKeys[4]))],
  ["unknown field colour in newKeys", changed("reserve-new-keys-short", "unknown field in the last key of a case that would be refused", (c) => colour(c.input.newKeys[4]))],
  ["field key is missing in newKeys", changed("reserve-new-keys", "the last key without its key", (c) => delete c.input.newKeys[4].key)],
  ["key in newKeys is not lower-case hex", changed("reserve-new-keys", "the last key in capitals", (c) => (c.input.newKeys[4].key = bytes32("EE")))],
  ["unknown field newKeys in input", changed("reserve-payment", "the keys of another message", (c) => (c.input.newKeys = []))],
  // An unknown and a missing field in each of the three, and what the program works out.
  ...reserveLabels.flatMap((label): [string, Case][] => {
    const base = firstGood(label, false);
    const last = Object.keys(base.input).at(-1)!;
    return [
      ["unknown field colour in input", changed(base.id, "unknown field", (c) => colour(c.input))],
      [`field ${last} is missing in input`, changed(base.id, `without ${last}`, (c) => delete c.input[last])],
      ["unknown field signed in input", changed(base.id, "the signed bytes given", (c) => (c.input.signed = "0x" + "00".repeat(40)))],
      ["unknown field failure in input", changed(base.id, "a failure given", (c) => (c.input.failure = "invalid"))],
    ];
  }),
  ["unknown field colour in input", changed("reserve-payment-short", "unknown field in a case that would be refused", (c) => colour(c.input))],
  // The forms of the fields.
  ["interfaceVersion in input is not lower-case hex", changed("reserve-payment", "interface version in decimal", (c) => (c.input.interfaceVersion = "256"))],
  ["networkHash in input is not lower-case hex", changed("reserve-fee-rate", "network hash in capitals", (c) => (c.input.networkHash = bytes32("EE")))],
  ["previousMessageHash in input is not lower-case hex", changed("reserve-new-keys", "the hash with half a byte", (c) => (c.input.previousMessageHash = c.input.previousMessageHash.slice(0, -1)))],
  ["reserve in input is not a whole number in decimal text", changed("reserve-payment", "reserve in hex", (c) => (c.input.reserve = "0x0102"))],
  ["sequenceNumber in input is not a whole number in decimal text", changed("reserve-payment", "sequence number as a JSON number", (c) => (c.input.sequenceNumber = 66051))],
  ["unitsPerCredit in input is not a whole number in decimal text", changed("reserve-fee-rate", "units with a leading zero", (c) => (c.input.unitsPerCredit = "01"))],
  // The README: a case names the message before it in exactly one of two fields.
  [oneOfTwo, changed("reserve-payment", "the message before it beside its hash", (c) => (c.input.messageBefore = asMessageBefore("reserve-chain-1-payment")))],
  [oneOfTwo, changed("reserve-chain-2-fee-rate", "a hash beside the message before it", (c) => (c.input.previousMessageHash = bytes32("a5")))],
  [oneOfTwo, changed("reserve-chain-2-fee-rate", "32 zero bytes beside the message before it", (c) => (c.input.previousMessageHash = bytes32("00")))],
  ...["reserve-new-keys", "reserve-chain-1-payment"].map((id): [string, Case] => [oneOfTwo, changed(id, "neither the hash nor the message before it", (c) => delete c.input.previousMessageHash)]),
  [oneOfTwo, changed("reserve-chain-3-new-keys", "neither the hash nor the message before it", (c) => delete c.input.messageBefore)],
  // The message before: an object with the label of one of the three messages and its fields.
  ["messageBefore is not an object", changed("reserve-chain-2-fee-rate", "the message before it as text", (c) => (c.input.messageBefore = bytes32("a5")))],
  ["messageBefore is not an object", changed("reserve-chain-2-fee-rate", "the message before it as a list", (c) => (c.input.messageBefore = [c.input.messageBefore]))],
  [noneOfThree, changed("reserve-chain-2-fee-rate", "the message before it without its label", (c) => delete c.input.messageBefore.messageLabel)],
  ...["0x0509", "0x0512", "0x050F", "toString"].map((label): [string, Case] => [noneOfThree, changed("reserve-chain-2-fee-rate", `the message before it under ${label}`, (c) => (c.input.messageBefore.messageLabel = label))]),
  [noneOfThree, changed("reserve-chain-2-fee-rate", "the label of the message before it as a JSON number", (c) => (c.input.messageBefore.messageLabel = 1295))],
  ["unknown field amount in messageBefore", changed("reserve-chain-2-fee-rate", "the payment before it under the label of a fee rate", (c) => (c.input.messageBefore.messageLabel = "0x0511"))],
  ["unknown field colour in messageBefore", changed("reserve-chain-2-fee-rate", "unknown field in the message before it", (c) => colour(c.input.messageBefore))],
  ["unknown field colour in messageBefore", changed("reserve-chain-3-new-keys", "unknown field two messages before it", (c) => colour(c.input.messageBefore.messageBefore))],
  ["unknown field id in messageBefore", changed("reserve-chain-2-fee-rate", "an id in the message before it", (c) => (c.input.messageBefore.id = "reserve-chain-1-payment"))],
  ["field endTime is missing in messageBefore", changed("reserve-chain-2-fee-rate", "the message before it without its end time", (c) => delete c.input.messageBefore.endTime)],
  ["keyRoot in messageBefore is not lower-case hex", changed("reserve-chain-2-fee-rate", "a key root in capitals in the message before it", (c) => (c.input.messageBefore.keyRoot = bytes32("EE")))],
  [oneOfTwo.replace("input", "messageBefore"), changed("reserve-chain-2-fee-rate", "the message before it without its hash", (c) => delete c.input.messageBefore.previousMessageHash)],
  // SIE-556: a message before that would itself be refused, for each of its reasons, also two
  // messages back. A number of keys is no field of a good message.
  ...["0x000a", "0x0101"].map((version): [string, Case] => [wouldBeRefused("version"), changed("reserve-chain-2-fee-rate", `version ${version} in the message before it`, (c) => (c.input.messageBefore.interfaceVersion = version))]),
  [wouldBeRefused("length"), changed("reserve-chain-2-fee-rate", "a short key root in the message before it", (c) => (c.input.messageBefore.keyRoot = c.input.messageBefore.keyRoot.slice(0, -2)))],
  [wouldBeRefused("length"), changed("reserve-payment-after-new-keys", "a long key in the message before it", (c) => (c.input.messageBefore.newKeys[0].key += "00"))],
  [wouldBeRefused("previous-hash"), changed("reserve-chain-2-fee-rate", "number 1 with a hash that is not zero before it", (c) => (c.input.messageBefore.previousMessageHash = bytes32("a5")))],
  [wouldBeRefused("previous-hash"), changed("reserve-payment-after-payment", "a later number with 32 zero bytes before it", (c) => (c.input.messageBefore.previousMessageHash = bytes32("00")))],
  [wouldBeRefused("previous-hash"), changed("reserve-chain-3-new-keys", "number 1 with a hash that is not zero two messages before it", (c) => (c.input.messageBefore.messageBefore.previousMessageHash = bytes32("a5")))],
  [wouldBeRefused("length"), changed("reserve-chain-5-fee-rate", "a short randomness four messages before it", (c) => (firstOfChain(c.input).randomness = firstOfChain(c.input).randomness.slice(0, -2)))],
  [wouldBeRefused("length"), changed("reserve-payment-after-new-keys", "the number 4 before the 5 keys of the message before it", (c) => (c.input.messageBefore.numberOfKeys = "4"))],
  ["numberOfKeys in messageBefore is the number of newKeys", changed("reserve-payment-after-new-keys", "the number 5 before the 5 keys of the message before it", (c) => (c.input.messageBefore.numberOfKeys = "5"))],
  // What stops a message stops it as a message before too.
  ["amount in messageBefore is a value that the ADR rules out", changed("reserve-chain-2-fee-rate", "amount 0 in the message before it", (c) => (c.input.messageBefore.amount = "0"))],
  ["reserve in messageBefore is above 0", changed("reserve-chain-3-new-keys", "a fee rate of reserve 1 before it", (c) => (c.input.messageBefore.reserve = "1"))],
  // SIE-556: a message before of another reserve.
  [otherReserve("input"), changed("reserve-chain-3-new-keys", "reserve 1 behind a message of reserve 0", (c) => (c.input.reserve = "1"))],
  [otherReserve("input"), changed("reserve-payment-after-payment", "the next reserve", (c) => (c.input.reserve = oneMore(c.input.reserve)))],
  [otherReserve("input"), changed("reserve-payment-after-payment", "the payment before it of the next reserve", (c) => (c.input.messageBefore.reserve = oneMore(c.input.messageBefore.reserve)))],
  [otherReserve("messageBefore"), changed("reserve-chain-4-payment", "reserve 1 for it and for the message before it alone", (c) => Object.assign(c.input, { reserve: "1", messageBefore: { ...c.input.messageBefore, reserve: "1" } }))],
  // SIE-556: a message before whose number is not one less: the same, two less, one more, and
  // number 1, which has no message before it.
  ...["2", "4", "5", "1"].map((number): [string, Case] => [notOneLess("input"), changed("reserve-chain-3-new-keys", `number ${number} behind number 2`, (c) => (c.input.sequenceNumber = number))]),
  [notOneLess("input"), changed("reserve-chain-2-fee-rate", "number 1 behind number 1", (c) => (c.input.sequenceNumber = "1"))],
  [notOneLess("input"), changed("reserve-payment-after-payment", "the number before the message before it", (c) => (c.input.messageBefore.sequenceNumber = c.input.sequenceNumber))],
  [notOneLess("messageBefore"), changed("reserve-chain-4-payment", "number 3 behind number 3 two messages before it", (c) => (c.input.messageBefore.messageBefore.sequenceNumber = "3"))],
  ["sequenceNumber in messageBefore is a value that the ADR rules out", changed("reserve-chain-2-fee-rate", "number 1 behind number 0", (c) => Object.assign(c.input, { sequenceNumber: "1", messageBefore: { ...c.input.messageBefore, sequenceNumber: "0" } }))],
);

// The README, "Blob chain": a case has exactly one of two forms, with no other field in its
// input. A step has previousValue and versionedHash, and a chain has blobs, a list of at least
// one object, each with versionedHash alone. Anything else stops the program, before any refusal.
stopping.push(
  ["unknown field previousValue in input", changed("blob-chain-three-blobs", "a previous value beside the blobs", (c) => (c.input.previousValue = bytes32("00")))],
  ["unknown field versionedHash in input", changed("blob-chain-three-blobs", "a versioned hash beside the blobs", (c) => (c.input.versionedHash = c.input.blobs[0].versionedHash))],
  ["unknown field previousValue in input", changed("blob-chain-step", "blobs beside a whole step", (c) => (c.input.blobs = [{ versionedHash: c.input.versionedHash }]))],
  ["field versionedHash is missing in input", changed("blob-chain-step", "half a step: the previous value alone", (c) => delete c.input.versionedHash)],
  ["field previousValue is missing in input", changed("blob-chain-step", "half a step: the versioned hash alone", (c) => delete c.input.previousValue)],
  ["field previousValue is missing in input", changed("blob-chain-step", "an empty input", (c) => (c.input = {}))],
  ["unknown field colour in input", changed("blob-chain-step", "unknown field in a step", (c) => colour(c.input))],
  ["unknown field colour in input", changed("blob-chain-three-blobs", "unknown field beside the blobs", (c) => colour(c.input))],
  ["blobs is not a list", changed("blob-chain-three-blobs", "blobs is an object", (c) => (c.input.blobs = { versionedHash: c.input.blobs[0].versionedHash }))],
  ["blobs is not a list", changed("blob-chain-three-blobs", "blobs is one versioned hash as text", (c) => (c.input.blobs = c.input.blobs[0].versionedHash))],
  ["blobs is empty", changed("blob-chain-three-blobs", "no blob", (c) => (c.input.blobs = []))],
  ["blobs is not an object", changed("blob-chain-three-blobs", "the last blob as text", (c) => (c.input.blobs[2] = c.input.blobs[2].versionedHash))],
  ["blobs is not an object", changed("blob-chain-three-blobs", "the first blob as a list", (c) => (c.input.blobs[0] = [c.input.blobs[0]]))],
  ["field versionedHash is missing in blobs", changed("blob-chain-three-blobs", "the last blob without its versioned hash", (c) => delete c.input.blobs[2].versionedHash)],
  ["unknown field colour in blobs", changed("blob-chain-three-blobs", "unknown field in the last blob", (c) => colour(c.input.blobs[2]))],
  ["unknown field previousValue in blobs", changed("blob-chain-three-blobs", "a previous value in the second blob", (c) => (c.input.blobs[1].previousValue = bytes32("00")))],
  ["versionedHash in blobs is not lower-case hex", changed("blob-chain-three-blobs", "the last versioned hash in capitals", (c) => (c.input.blobs[2].versionedHash = bytes32("EE")))],
  // Every stop happens before any refusal.
  ["unknown field colour in input", changed("blob-chain-step-short", "unknown field in a step that would be refused", (c) => colour(c.input))],
  [
    "unknown field colour in blobs",
    changed("blob-chain-three-blobs", "unknown field in the last blob behind a short versioned hash", (c) => {
      c.input.blobs[0].versionedHash = c.input.blobs[0].versionedHash.slice(0, -2);
      colour(c.input.blobs[2]);
    }),
  ],
  // The three fields stand in no case of another label.
  ["unknown field blobs in input", changed("note-0001", "blobs in a case of another label", (c) => (c.input.blobs = []))],
);

for (const [message, c] of stopping) {
  test(`the program stops, names the case and writes nothing: ${c.id}`, (t) => {
    stops(runOn(t, [plain(c.id.split(", ")[0]), c]), `case ${c.id}: ${message}`);
  });
}

// What stops one case alone, without a run of the program, for the stops of a name that are
// tried at every field and every offset. The runs above show that a stop writes nothing.
function stopOf(c: Case): string | undefined {
  try {
    workOut(c.label, c.input);
    return undefined;
  } catch (error) {
    assert.ok(error instanceof Stop, `${c.id}: the case is worked out or stops the program`);
    return error.message;
  }
}

test("a case of a name stops without any one of its fields, with a hex field of one byte less or more, and with a number above its bytes", () => {
  let numbers = 0;
  for (const base of [...firstOfEachName(), plain(twoNotes)]) {
    assert.equal(stopOf(base), undefined, base.id);
    const { places } = nameLayoutOf(base.label, base.input);
    for (const [name, value] of Object.entries(base.input)) {
      assert.equal(stopOf(changed(base.id, `without ${name}`, (c) => delete c.input[name])), `field ${name} is missing in input`, `${base.id} without ${name}`);
      if (value.startsWith("0x")) {
        for (const other of [value.slice(0, -2), value + "00"]) {
          assert.equal(stopOf(changed(base.id, `${name} of ${bytesOf(other)} bytes`, (c) => (c.input[name] = other))), noGoodBytes("length"), `${base.id}: ${name} of ${bytesOf(other)} bytes`);
        }
        continue;
      }
      // A number of the name itself. Those of a line or a record are tried with the stops above.
      const width = places.find(([place]) => place === name)?.[3];
      if (width === undefined) continue;
      numbers += 1;
      const above = String(2n ** BigInt(8 * width));
      assert.equal(stopOf(changed(base.id, `${name} one above the largest`, (c) => (c.input[name] = above))), `${name} in input does not fit ${width} bytes`, `${base.id}: ${name}`);
    }
  }
  // By hand: the restart number of two events, the route, and in each of the two exit entries
  // the kind, the amount, the age, the time of filing, the older age and the vault.
  assert.equal(numbers, 2 + 1 + 2 * 6);
});

test("a changed byte is a fault where ADR-117 fixes the byte and does not take its new value: every offset of every good case of the six events and the question", () => {
  const strict = goodNames().filter((c) => strictNames.includes(c.label));
  assert.deepEqual([...new Set(strict.map((c) => c.label))], tenNames.slice(0, 7));
  for (const base of strict) {
    const good = expectedOfName(base.label, base.input);
    for (let at = 0; at < good.length; at++) {
      const c = changed(base.id, `byte ${at} changed`, changedByte(at));
      const reason = tableSays(base.label, base.input, withByte(good, at, 0x01));
      if (rowAt(base.label, good, at) === undefined) assert.equal(stopOf(c), noPaddingByte, c.id);
      else if (good[at] === 0x01) assert.equal(stopOf(c), sameValue, c.id);
      else if (reason === undefined) assert.equal(stopOf(c), noRefusalNamed, c.id);
      else assert.equal((workOut(c.label, c.input) as Fields).refused, reason, c.id);
    }
  }
  // Each of the three stops and each reason of the table is met on the way, by hand: the root
  // hash, the note version 1, a route 2 that becomes route 1, and the rows of the ADR.
  const met = (id: string, at: number): string | undefined => {
    const c = changed(id, `byte ${at} changed`, changedByte(at));
    return stopOf(c) ?? `refused: ${(workOut(c.label, c.input) as Fields).refused}`;
  };
  assert.deepEqual(
    [met("root-rejected", 0), met("deposited", 246), met("payout-refused-slow", 31), met("deposited", 0), met("deposited", 95), met("deposited", 96), met("deposited", 100), met("deposited", 319), met("exit-entry-forced-debt-older-age", 320)],
    [noPaddingByte, sameValue, noRefusalNamed, "refused: padding", "refused: length", "refused: unknown-code", "refused: deposit-number", "refused: padding", "refused: padding"],
  );
  // ADR-117 fixes no byte of a call, so none of its bytes can be changed.
  const calls = goodNames().filter((c) => !strictNames.includes(c.label));
  assert.deepEqual([...new Set(calls.map((c) => c.label))], tenNames.slice(7));
  for (const base of calls) {
    for (const at of [0, 31, 32, nameLayoutOf(base.label, base.input).total - 1]) {
      assert.equal(stopOf(changed(base.id, `byte ${at} changed`, changedByte(at))), `changedByte stands in a case of ${base.label}`, `${base.id}: byte ${at}`);
    }
  }
});

test("the length of the record is a fault of Deposited alone", () => {
  const others = firstOfEachName().filter((c) => c.label !== "Deposited");
  assert.equal(others.length, 13);
  for (const base of others) {
    assert.equal(stopOf(changed(base.id, "a length of the record", (c) => (c.input.recordLength = "202"))), `recordLength stands in a case of ${base.label}`, base.id);
  }
});

test("the program stops at a case without an id, at another interface version and at inputs without cases", (t) => {
  const { id, ...nameless } = plain("note-0001");
  stops(runOn(t, [plain(id), nameless]), "the case at index 1 has no id");
  stops(runOn(t, [plain(id), "note-0001"]), "the case at index 1 has no id");
  for (const inputs of [{ interfaceVersion: "0x0101", cases: [] }, { cases: [] }, null]) {
    stops(runWith(t, { labels: labelsText, inputs: JSON.stringify(inputs) }), "inputs.json: the interface version is not 0x0100");
  }
  stops(runWith(t, { labels: labelsText, inputs: JSON.stringify({ interfaceVersion: "0x0100", cases: {} }) }), "inputs.json: no list of cases");
});

test("the program stops at a file that is missing or is not JSON", (t) => {
  const inputs = JSON.stringify({ interfaceVersion: "0x0100", cases: [] });
  stops(runWith(t, { inputs }), "labels.json: cannot be read as JSON");
  stops(runWith(t, { labels: labelsText }), "inputs.json: cannot be read as JSON");
  stops(runWith(t, { labels: labelsText.slice(1), inputs }), "labels.json: cannot be read as JSON");
  stops(runWith(t, { labels: labelsText, inputs: inputs.slice(1) }), "inputs.json: cannot be read as JSON");
});

test("the program stops at a third argument", (t) => {
  const folder = temporaryFolder(t);
  stops(runIn(folder, [vectors, "more"]), "usage: main.ts [output file [folder with labels.json and inputs.json]]");
});

// ---- A changed labels.json. The first case would stop the program too, so the stop is before it.

for (const [what, change, message] of [
  ["number", (file: Fields[]) => (file[4].number = "0x0115"), "label 0x0115: not in the program's table"],
  ["hash function", (file: Fields[]) => (file[4].hash = "shake256"), "label 0x0105: the hash function differs from labels.json"],
  ["length", (file: Fields[]) => (file[4].length = "67"), "label 0x0105: the length differs from labels.json"],
  ["number, of a label of a later round", (file: Fields[]) => (file[74].number = "0xff04"), "label 0xff04: not in the program's table"],
  ["hash function, of a label of a later round", (file: Fields[]) => (file[43].hash = "shake256"), "label 0x0602: the hash function differs from labels.json"],
  ["length, of a label of a later round", (file: Fields[]) => (file[43].length = "226"), "label 0x0602: the length differs from labels.json"],
  ["label removed", (file: Fields[]) => file.splice(4, 1), "label 0x0105: not in labels.json"],
  ["label added", (file: Fields[]) => file.push({ number: "0xff04", name: "One more", hash: "keccak256", length: "66" }), "label 0xff04: not in the program's table"],
  ["label added twice", (file: Fields[]) => file.push(file[4]), "label 0x0105: twice in labels.json"],
] as [string, (file: Fields[]) => void, string][]) {
  test(`the program stops before the first case and writes nothing: ${what} changed in labels.json`, (t) => {
    const file = JSON.parse(labelsText);
    assert.deepEqual([file[4].number, file[43].number, file[74].number], ["0x0105", "0x0602", "0xff03"]);
    change(file);
    const first = changed("note-0001", "unknown label", (c) => (c.label = "0xabcd"));
    stops(runOn(t, [first], JSON.stringify(file)), message);
  });
}

test("the program stops at a labels.json that is not a list", (t) => {
  stops(runOn(t, [], "{}"), "labels.json: not a list of labels");
});

// ---- A changed known answer.

test("the program stops on a changed known answer before anything is written", (t) => {
  const copy = temporaryFolder(t);
  cpSync(here, copy, { recursive: true, filter: (source) => basename(source) !== "node_modules" });
  symlinkSync(join(here, "node_modules"), join(copy, "node_modules"));
  // The unchanged copy writes its output, so the failure below is not a missing package or file.
  const clean = temporaryFolder(t);
  assert.deepEqual(runIn(clean, [vectors], copy).written, ["output.json"]);

  const file = join(copy, "known-answers.ts");
  const text = readFileSync(file, "utf8");
  const head = "7ce759f1ab7f9ce4";
  assert.equal(text.split(head).length, 2, "the answer's first digits are in the file once");
  writeFileSync(file, text.replace(head, "8" + head.slice(1)));

  const ran = runIn(temporaryFolder(t), [vectors], copy);
  assert.deepEqual([ran.status, ran.stderr, ran.written], [1, "known answer wrong: keccak256 ramp 136\n", []]);
});

// ---- The four events of ADR-118: RootLanded, RootConfirmed, VotePassed and BackupSwitched. What
// the test expects is typed from points 1 and 3 of ADR-118, apart from the program's table.

const texts118: Record<string, string> = {
  RootLanded: "RootLanded(bytes32,bytes,uint64)",
  RootConfirmed: "RootConfirmed(bytes32,uint8)",
  VotePassed: "VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)",
  BackupSwitched: "BackupSwitched(uint64)",
};
// Point 1: the bytes of the event data of the three events that have one length.
const dataOf: Record<string, number> = { RootLanded: 704, RootConfirmed: 64, BackupSwitched: 32 };
// Point 1, "The lengths of the 27 codes": the bytes n of the action, its codes, the zero bytes p
// behind it, and the bytes of the event data.
const lengths118: [n: number, codes: string[], p: number, data: number][] = [
  [76, ["0x0002", "0x0004", "0x0005", "0x0006", "0x0007", "0x000d", "0x0010", "0x0011"], 20, 352],
  [78, ["0x0012"], 18, 352],
  [84, ["0x0001", "0x0003"], 12, 352],
  [86, ["0x000e"], 10, 352],
  [88, ["0x0013", "0x001c"], 8, 352],
  [92, ["0x0009"], 4, 352],
  [96, ["0x0015", "0x0017"], 0, 352],
  [97, ["0x0019"], 31, 384],
  [98, ["0x000a"], 30, 384],
  [104, ["0x001a"], 24, 384],
  [108, ["0x0008", "0x000f"], 20, 384],
  [128, ["0x0014", "0x0016", "0x001b"], 0, 384],
  [142, ["0x000b"], 18, 416],
  [144, ["0x000c"], 16, 416],
];
const isCode = (code: string): boolean => lengths118.some(([, codes]) => codes.includes(code));
const lengthsOf = (code: string): { n: number; p: number; data: number } => {
  const row = lengths118.find(([, codes]) => codes.includes(code));
  assert.ok(row, `${code} stands in the table of the lengths`);
  return { n: row[0], p: row[2], data: row[3] };
};

// A number, or a map given as hex, at the end of 32 bytes.
const word = (value: string | number): Uint8Array => fromHex("0x" + BigInt(value).toString(16).padStart(64, "0"));

// Point 1: the event data of a good case, from the fields of its input. The root hash is
// Keccak-256 of the root message, which section 3 lays out, and the action is that of section 9.
function eventData(label: string, input: Fields): Uint8Array {
  if (label === "RootConfirmed") return joined(fromHex(input.rootHash), word(input.watcherSeats));
  if (label === "BackupSwitched") return word(input.restartNumber);
  if (label === "RootLanded") {
    const message = expectedBytes("0x0501", input);
    return joined(keccak256(message), word(96), word(input.time), word(564), message, new Uint8Array(12));
  }
  assert.equal(label, "VotePassed");
  const action = expectedBytes("0x0508", input);
  const { n, p } = lengthsOf(input.actionCode);
  assert.equal(action.length, n, `${input.actionCode}: the action has the bytes of the table`);
  const values = [input.ownerSeats, input.watcherSeats, input.validatorSeats, input.takesEffectAt, input.lapsesAt, input.endsAt];
  return joined(word(224), ...values.map(word), word(n), action, new Uint8Array(p));
}

// Point 3: a row of the table, apart from the length of the whole. It has the first and the last
// byte of its range, the reason, what the range may hold, read as one big-endian number, and a
// value for its first and one for its last byte that breaks the row in a good case. A row
// without `holds` is zero bytes. `lastAt` is the last byte that the row fixes in every bit: the
// validator map has bits 20 to 31 in bytes 124 and 125, and its bytes 126 and 127 are free.
type Row118 = { from: number; to: number; reason: string; holds?: (value: bigint, bytes: Uint8Array) => boolean; wrong: [first: number, last: number]; lastAt?: number };
const zero118 = (from: number, to: number): Row118 => ({ from, to, reason: "padding", wrong: [0x01, 0xff] });
const rows118: Record<string, Row118[]> = {
  RootLanded: [
    // The root hash of the good cases has neither 0x01 in its first nor 0xff in its last byte: the test of the rows checks it.
    { from: 0, to: 31, reason: "root-hash", holds: (_, bytes) => hex(bytes.subarray(0, 32)) === hex(keccak256(bytes.subarray(128, 692))), wrong: [0x01, 0xff] },
    { from: 32, to: 63, reason: "padding", holds: (value) => value === 96n, wrong: [0x01, 0x61] },
    zero118(64, 87),
    zero118(96, 125),
    { from: 126, to: 127, reason: "length", holds: (value) => value === 564n, wrong: [0x03, 0x35] },
    zero118(692, 703),
  ],
  RootConfirmed: [zero118(32, 62)],
  BackupSwitched: [zero118(0, 23)],
};
const rowsOfVote = (code: string): Row118[] => {
  const { n, p } = lengthsOf(code);
  return [
    { from: 0, to: 31, reason: "padding", holds: (value) => value === 224n, wrong: [0x01, 0xc0] },
    zero118(32, 62),
    zero118(64, 94),
    zero118(96, 123),
    { from: 124, to: 127, reason: "seats", holds: (value) => value < 1048576n, wrong: [0x01, 0x10], lastAt: 125 },
    zero118(128, 151),
    zero118(160, 183),
    zero118(192, 215),
    zero118(224, 254),
    { from: 255, to: 255, reason: "length", holds: (value) => value === BigInt(n), wrong: [n - 1, n + 1] },
    { from: 256, to: 257, reason: "unknown-code", holds: (value) => value === 0x0508n, wrong: [0x06, 0x07] },
    { from: 258, to: 259, reason: "version", holds: (value) => value === 0x0100n, wrong: [0x02, 0x01] },
    // 0x0018 is retired, and no code has 0x01 in its first byte.
    { from: 314, to: 315, reason: "unknown-code", holds: (value) => value === BigInt(code), wrong: [0x01, 0x18] },
    ...(p === 0 ? [] : [zero118(256 + n, 255 + n + p)]),
  ];
};
const rowsOf118 = (c: Case): Row118[] => (c.label === "VotePassed" ? rowsOfVote(c.input.actionCode) : rows118[c.label]);
// The message of RootLanded stands in the row of the root hash, which is Keccak-256 of it.
const inMessage = (c: Case, at: number): boolean => c.label === "RootLanded" && at >= 128 && at <= 691;
const rowAt118 = (c: Case, at: number): Row118 | undefined => rowsOf118(c).find(({ from, to }) => at >= from && at <= to);

// Point 3 as the test reads it: the reason for which the table refuses event data, or undefined
// where it takes them. Data with no room for a code has a wrong length. The code at 314 and 315
// says how long the action and the data are, and the rows are read in the order of the table, so
// the length at 255 before the zero bytes at the end.
function table118(label: string, bytes: Uint8Array): string | undefined {
  let rows = rows118[label];
  if (label === "VotePassed") {
    if (bytes.length < 316) return "length";
    const code = hex(bytes.subarray(314, 316));
    if (!isCode(code)) return "unknown-code";
    if (bytes.length !== lengthsOf(code).data) return "length";
    rows = rowsOfVote(code);
  } else if (bytes.length !== dataOf[label]) return "length";
  return rows.find(({ from, to, holds = (value) => value === 0n }) => !holds(BigInt(hex(bytes.subarray(from, to + 1))), bytes))?.reason;
}

const good118 = (label?: string): Case[] => good.filter((c) => (label === undefined ? fourNames.includes(c.label) : c.label === label)).map((c) => plain(c.id));
// A good VotePassed around the first good action of a code in the inputs, with maps and times chosen here.
const voteAround = (code: string): Case => {
  const action = firstAction(code);
  const values = { ownerSeats: "0x4d", watcherSeats: "0x13", validatorSeats: "0x000a5c3f", takesEffectAt: "1798100000", lapsesAt: "1798186400", endsAt: "1798272800" };
  return { id: `VotePassed around ${action.id}`, label: "VotePassed", input: { ...action.input, ...values } };
};
// One good case of each layout: the first of the three events of one length, and a VotePassed of each code.
const oneOfEach118 = (): Case[] => [...Object.keys(dataOf).map((label) => good118(label)[0]), ...actionCodes.map(voteAround)];
// The event data with one byte of the message changed and the root hash of the new message.
function withMessageByte(bytes: Uint8Array, at: number, value: number): Uint8Array {
  const other = withByte(bytes, at, value);
  other.set(keccak256(other.subarray(128, 692)), 0);
  return other;
}

test("the test's table of ADR-118's lengths has each of the 27 codes once, with the bytes of its action, and zero bytes that fill the last word", () => {
  assert.deepEqual(lengths118.flatMap(([, codes]) => codes).sort(), actionCodes);
  for (const [n, codes, p, data] of lengths118) {
    for (const code of codes) assert.equal(actionOf[code].total, n, `${code}: the bytes of the action in section 9`);
    assert.ok(p >= 0 && p < 32 && (n + p) % 32 === 0, `n ${n}: p fills the last word`);
    assert.equal(data, 256 + n + p, `n ${n}: the event data`);
  }
  assert.deepEqual(lengths118.map(([n]) => n), [76, 78, 84, 86, 88, 92, 96, 97, 98, 104, 108, 128, 142, 144]);
  // Section 3: the root message has 564 bytes, which with 12 zero bytes fill 18 words behind the 4 in front.
  assert.equal(lengthOf["0x0501"], 564);
  assert.equal(4 * 32 + 564 + 12, dataOf.RootLanded);
});

test("the program's table has the four events of ADR-118 with the length and the event text typed here, and VotePassed with one row for each of the 27 codes", () => {
  const table: Fields = names;
  for (const [name, bytes] of Object.entries(dataOf)) {
    assert.equal(table[name].bytes, bytes, name);
    assert.equal(table[name].event, texts118[name], name);
  }
  assert.deepEqual(Object.keys(table.VotePassed), ["codes"]);
  assert.deepEqual(Object.keys(table.VotePassed.codes), actionCodes);
  for (const code of actionCodes) {
    const row = table.VotePassed.codes[code];
    assert.equal(row.bytes, lengthsOf(code).data, code);
    assert.equal(row.event, texts118.VotePassed, code);
    const widths = row.pieces.reduce((sum: number, piece: number | Fields) => sum + (typeof piece === "number" ? piece : piece.bytes), 0);
    assert.equal(widths, lengthsOf(code).data, `${code}: the fields and the padding fill the length`);
  }
});

test("each case of the four events in the files is good with the event data and the topic of ADR-118, or refused with the reason that the file names and the bytes of its good case with the one fault", () => {
  const cases = ownCases.filter((c) => fourNames.includes(c.label));
  assert.equal(cases.length, given.cases.filter((c) => fourNames.includes(c.label)).length);
  const reasons = new Set<string>();
  for (const c of cases) {
    const from = given.cases.find((other) => other.id === c.id)!;
    if (from.refused === undefined) {
      assert.ok(c.bytes === hex(eventData(c.label, c.input)), `${c.id}: bytes`);
      assert.ok(c.topic === hex(keccak256(ascii(texts118[c.label]))), `${c.id}: topic`);
      assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
      continue;
    }
    // The reason is read here, from the file, and never by the program.
    assert.equal(c.refused, from.refused, c.id);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "refused"], c.id);
    const base = given.cases.find((other) => other.id === from.madeFrom);
    assert.ok(base !== undefined && base.label === c.label && base.refused === undefined, `${c.id}: made from a good case of ${c.label}`);
    assert.deepEqual(withoutFault(c.input), base.input, c.id);
    const goodBytes = eventData(base.label, base.input);
    const faulty = withFault(goodBytes, c.input);
    assert.ok(hex(faulty) !== hex(goodBytes), `${c.id}: the fault changes the bytes`);
    assert.ok(c.bytes === hex(faulty), `${c.id}: the bytes of ${base.id} with the fault`);
    assert.equal(table118(c.label, faulty), from.refused, `${c.id}: the table of the ADR gives the reason of the file`);
    if (c.input.extraBytes !== undefined || c.input.missingBytes !== undefined) assert.equal(c.refused, "length", c.id);
    reasons.add(`${c.label} ${from.refused}`);
  }
  // "Shared cases" of ADR-118: good cases of each event, and a refused one for each reason of the table.
  for (const name of fourNames) assert.ok(cases.some((c) => c.label === name && c.refused === undefined), `the files have a good case of ${name}`);
  const goodActions = cases.filter((c) => c.label === "VotePassed" && c.refused === undefined).map((c) => lengthsOf(c.input.actionCode).n);
  for (const n of [76, 84, 96, 108, 128, 144]) assert.ok(goodActions.includes(n), `the files have a good VotePassed with an action of ${n} bytes`);
  assert.deepEqual([...reasons].sort(), [
    "BackupSwitched length",
    "BackupSwitched padding",
    "RootConfirmed length",
    "RootConfirmed padding",
    "RootLanded length",
    "RootLanded padding",
    "RootLanded root-hash",
    "VotePassed length",
    "VotePassed padding",
    "VotePassed seats",
    "VotePassed unknown-code",
    "VotePassed version",
  ]);
});

test("a VotePassed around a good action of each of the 27 codes is worked out with the event data of its length, and each of the four events has its own topic", (t) => {
  const cases = oneOfEach118();
  assert.equal(cases.length, 3 + 27);
  const worked = workedOut(t, cases);
  for (const c of worked) {
    const bytes = eventData(c.label, c.input);
    assert.ok(c.bytes === hex(bytes), `${c.id}: bytes`);
    assert.equal(bytesOf(c.bytes!), c.label === "VotePassed" ? lengthsOf(c.input.actionCode).data : dataOf[c.label], `${c.id}: length`);
    assert.ok(c.topic === hex(keccak256(ascii(texts118[c.label]))), `${c.id}: topic`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
  }
  assert.equal(new Set(worked.map((c) => c.topic)).size, 4);
});

test("RootLanded holds the hash of its own message: another message gives another root hash, and the time changes its own 8 bytes alone", () => {
  const base = good118("RootLanded")[0];
  const bytes = fromHex((workOut(base.label, base.input) as Fields).bytes);
  assert.ok(hex(bytes.subarray(0, 32)) === hex(keccak256(bytes.subarray(128, 692))), "the root hash is Keccak-256 of bytes 128 to 691");
  const differing = (c: Case): number[] => {
    const other = fromHex((workOut(c.label, c.input) as Fields).bytes);
    assert.ok(hex(other) === hex(eventData(c.label, c.input)), `${c.id}: bytes`);
    return [...bytes.keys()].filter((at) => bytes[at] !== other[at]);
  };
  // Section 3: the root height stands at offset 60 of the message, in 8 bytes.
  const higher = differing(changed(base.id, "root height one more", (c) => (c.input.rootHeight = oneMore(c.input.rootHeight))));
  assert.ok(higher.some((at) => at < 32) && higher.some((at) => at >= 188 && at < 196), "the root hash and the root height differ");
  assert.ok(higher.every((at) => at < 32 || (at >= 188 && at < 196)), "and no other byte");
  const later = differing(changed(base.id, "time one more", (c) => (c.input.time = oneMore(c.input.time))));
  assert.ok(later.length > 0 && later.every((at) => at >= 88 && at < 96), "the time stands in bytes 88 to 95");
});

// ---- The reader of the four events alone, on bytes.

test("the reader takes the good event data of the four events, with an action of each code, and refuses them as length with one byte less, with one more, with a word more or less and with none", () => {
  const cases = [...good118(), ...actionCodes.map(voteAround)];
  for (const name of fourNames) assert.ok(cases.some((c) => c.label === name), name);
  for (const c of cases) {
    const bytes = eventData(c.label, c.input);
    assert.equal(readerSays(c, bytes), undefined, c.id);
    assert.equal(table118(c.label, bytes), undefined, `${c.id}: the table takes the good bytes`);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 1)), "length", `${c.id}: one byte less`);
    for (const more of [0x00, 0xff]) assert.equal(readerSays(c, joined(bytes, Uint8Array.of(more))), "length", `${c.id}: one byte more`);
    assert.equal(readerSays(c, joined(bytes, new Uint8Array(32))), "length", `${c.id}: 32 zero bytes more`);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 32)), "length", `${c.id}: 32 bytes less`);
    assert.equal(readerSays(c, new Uint8Array(0)), "length", `${c.id}: no bytes`);
  }
});

test("the reader refuses the first and the last byte of each row of ADR-118's table with the reason of the row, and takes the bytes beside a row", () => {
  for (const c of oneOfEach118()) {
    const bytes = eventData(c.label, c.input);
    for (const { from, to, reason, wrong, lastAt = to } of rowsOf118(c)) {
      assert.ok(bytes[from] !== wrong[0] && bytes[lastAt] !== wrong[1], `${c.id}: the row from ${from} to ${to} is tried with other values than it holds`);
      assert.equal(readerSays(c, withByte(bytes, from, wrong[0])), reason, `${c.id}: byte ${from}, the first of its row`);
      assert.equal(readerSays(c, withByte(bytes, lastAt, wrong[1])), reason, `${c.id}: byte ${lastAt}, the last of its row`);
      for (const at of [from - 1, to + 1]) {
        if (at < 0 || at >= bytes.length || rowAt118(c, at) !== undefined || inMessage(c, at)) continue;
        assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0xff)), undefined, `${c.id}: byte ${at}, beside the row from ${from} to ${to}`);
      }
    }
    // The root hash is that of bytes 128 to 691: the first and the last byte of the message.
    if (c.label !== "RootLanded") continue;
    for (const at of [128, 691]) assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0x01)), "root-hash", `${c.id}: byte ${at} of the message`);
  }
});

test("the reader refuses each byte that ADR-118's table fixes with the reason of its row, and takes any value in every other byte: every byte of a good case of each event and each code", () => {
  for (const c of oneOfEach118()) {
    const bytes = eventData(c.label, c.input);
    let free = 0;
    for (const at of bytes.keys()) {
      // A byte of the message costs a hash of 564 bytes, so it is tried with one value: alone,
      // which makes the root hash wrong, and together with the root hash of the new message.
      if (inMessage(c, at)) {
        const value = bytes[at] ^ 0xff;
        assert.equal(readerSays(c, withByte(bytes, at, value)), "root-hash", `${c.id}: byte ${at} of the message changed`);
        assert.equal(readerSays(c, withMessageByte(bytes, at, value)), undefined, `${c.id}: byte ${at} of the message changed with the root hash`);
        continue;
      }
      const row = rowAt118(c, at);
      if (row === undefined) free += 1;
      for (const value of [0x01, 0x80, 0xff]) {
        if (bytes[at] === value) continue;
        const faulty = withByte(bytes, at, value);
        // Outside every row a byte is free. In a row of zero bytes it is padding, and in any
        // other row the table says whether the row takes the new value.
        const expected = row === undefined ? undefined : row.holds === undefined ? "padding" : table118(c.label, faulty);
        assert.equal(readerSays(c, faulty), expected, `${c.id}: byte ${at} changed to ${value}`);
      }
    }
    // By hand: the time, the root hash and the map, the restart number, and in VotePassed two
    // maps, three times, and the action without its label, version and code.
    const expected = c.label === "VotePassed" ? 2 + 3 * 8 + lengthsOf(c.input.actionCode).n - 6 : ({ RootLanded: 8, RootConfirmed: 33, BackupSwitched: 8 } as Record<string, number>)[c.label];
    assert.equal(free, expected, `${c.id}: the bytes outside every row`);
  }
});

test("the reader reads each number and code of ADR-118's table as the ADR has it: values chosen by hand for every such byte of a good case", () => {
  const code = "unknown-code";
  const byHand: [id: string, at: number, has: number, tries: [value: number, says: string | undefined][]][] = [
    // Where the message starts is the number 96, and its length is 564, which is 0x0234.
    ["root-landed-normal", 63, 0x60, [[0x00, "padding"], [0x5f, "padding"], [0x61, "padding"], [0x80, "padding"], [0xe0, "padding"]]],
    ["root-landed-normal", 126, 0x02, [[0x00, "length"], [0x01, "length"], [0x03, "length"], [0xff, "length"]]],
    ["root-landed-normal", 127, 0x34, [[0x00, "length"], [0x33, "length"], [0x35, "length"], [0xff, "length"]]],
    // Where the action starts is the number 224. This action has code 0x0003 and 84 bytes.
    ["vote-passed-longer-hold", 31, 0xe0, [[0x00, "padding"], [0xc0, "padding"], [0xdf, "padding"], [0xe1, "padding"], [0xff, "padding"]]],
    // The length: an n below 60, the n of other codes, and one less and one more.
    ["vote-passed-longer-hold", 255, 84, [[0, "length"], [59, "length"], [60, "length"], [76, "length"], [83, "length"], [85, "length"], [86, "length"], [96, "length"], [108, "length"], [255, "length"]]],
    // The label 0x0508 and the interface version 0x0100.
    ["vote-passed-longer-hold", 256, 0x05, [[0x00, code], [0x04, code], [0x06, code], [0xff, code]]],
    ["vote-passed-longer-hold", 257, 0x08, [[0x00, code], [0x01, code], [0x07, code], [0x09, code], [0xff, code]]],
    ["vote-passed-longer-hold", 258, 0x01, [[0x00, "version"], [0x02, "version"], [0xff, "version"]]],
    ["vote-passed-longer-hold", 259, 0x00, [[0x01, "version"], [0x80, "version"], [0xff, "version"]]],
    // The code: 0x0001 has 84 bytes too, 0x0002 has 76, 0x0008 has 108 and 0x001c has 88.
    // 0x0000, the retired 0x0018 and 0x001d are no codes.
    ["vote-passed-longer-hold", 314, 0x00, [[0x01, code], [0x80, code], [0xff, code]]],
    ["vote-passed-longer-hold", 315, 0x03, [[0x00, code], [0x01, undefined], [0x02, "length"], [0x08, "length"], [0x18, code], [0x1c, "length"], [0x1d, code], [0xff, code]]],
  ];
  for (const [id, at, has, tries] of byHand) {
    const c = plain(id);
    const bytes = eventData(c.label, c.input);
    assert.ok(bytes[at] === has, `${id}: what byte ${at} of the good bytes holds`);
    for (const [value, says] of tries) assert.equal(readerSays(c, withByte(bytes, at, value)), says, `${id}: byte ${at} changed to ${value}`);
  }
});

test("the reader refuses each of the bits 20 to 31 of the validator map of VotePassed as seats and takes each of the bits 0 to 19", () => {
  const c = plain("vote-passed-longer-hold");
  const bytes = eventData(c.label, c.input);
  assert.ok(bytes.subarray(124, 128).every((byte) => byte === 0), "the good case has no validator seat");
  const withMap = (map: number): Uint8Array => {
    const other = Uint8Array.from(bytes);
    other.set(fromHex("0x" + map.toString(16).padStart(8, "0")), 124);
    return other;
  };
  // The lowest bit is seat 0 and stands in byte 127. Bit 20 is 0x10 in byte 125.
  assert.ok(hex(withMap(2 ** 20)) === hex(withByte(bytes, 125, 0x10)), "bit 20");
  for (let bit = 0; bit < 32; bit++) assert.equal(readerSays(c, withMap(2 ** bit)), bit < 20 ? undefined : "seats", `bit ${bit}`);
  // All twenty seats, and each bit above them beside all twenty.
  assert.equal(readerSays(c, withMap(0x000fffff)), undefined, "all twenty seats");
  for (let bit = 20; bit < 32; bit++) assert.equal(readerSays(c, withMap(0x000fffff + 2 ** bit)), "seats", `bit ${bit} beside all twenty seats`);
  assert.equal(readerSays(c, withMap(0xffffffff)), "seats", "every bit");
});

test("the reader takes every value of a map of owner or watcher seats, also a bit for a seat that does not exist: RootConfirmed with 0x20 and VotePassed with 0x80 for the owners", () => {
  // Owners have seats 0 to 6 and watchers 0 to 4. The maps are byte 63 of RootConfirmed, and bytes 63 and 95 of VotePassed.
  const confirmed = plain("root-confirmed-one-seat");
  const vote = plain("vote-passed-longer-hold");
  const [ofConfirmed, ofVote] = [eventData(confirmed.label, confirmed.input), eventData(vote.label, vote.input)];
  assert.equal(readerSays(confirmed, withByte(ofConfirmed, 63, 0x20)), undefined, "RootConfirmed with the map 0x20");
  assert.equal(readerSays(vote, withByte(ofVote, 63, 0x80)), undefined, "VotePassed with the owners' map 0x80");
  for (let map = 0; map < 256; map++) {
    assert.equal(readerSays(confirmed, withByte(ofConfirmed, 63, map)), undefined, `RootConfirmed with the map ${map}`);
    assert.equal(readerSays(vote, withByte(ofVote, 63, map)), undefined, `VotePassed with the owners' map ${map}`);
    assert.equal(readerSays(vote, withByte(ofVote, 95, map)), undefined, `VotePassed with the watchers' map ${map}`);
  }
  assert.equal(readerSays(vote, withByte(withByte(ofVote, 63, 0xff), 95, 0xff)), undefined, "every bit of both maps");
});

test("the reader takes an action of each of the 27 codes with its own length, and refuses it as length under the code or the length of another code", () => {
  let shorter = 0;
  for (const own of actionCodes) {
    const c = voteAround(own);
    const bytes = eventData(c.label, c.input);
    const { n, data } = lengthsOf(own);
    assert.deepEqual([bytes.length, bytes[255], hex(bytes.subarray(314, 316))], [data, n, own], `${own}: the length and the code in the data`);
    assert.equal(readerSays(c, bytes), undefined, own);
    for (const [otherN, codes, otherP, otherData] of lengths118) {
      // The code of another action in the same data: taken where both have as many bytes, and a
      // wrong length otherwise, also where the event data has as many bytes for both.
      for (const other of codes) {
        if (other === own) continue;
        const under = withByte(bytes, 315, Number(other));
        assert.equal(readerSays(c, under), otherN === n ? undefined : "length", `${own}: under the code ${other}`);
        // A shorter action in as many bytes of data leaves bytes of the longer one where the zero
        // bytes of the shorter would end the data: the length is read before them.
        if (otherN < n && otherData === data && under.subarray(256 + otherN).some((byte) => byte !== 0)) shorter += 1;
      }
      if (otherN === n) continue;
      // The length of another code in byte 255, in the same data and in data cut or filled to the size of that length.
      assert.equal(readerSays(c, withByte(bytes, 255, otherN)), "length", `${own}: with ${otherN} as the length`);
      const resized = new Uint8Array(otherData);
      resized.set(bytes.subarray(0, Math.min(data, otherData)));
      resized[255] = otherN;
      resized.fill(0, 256 + otherN, 256 + otherN + otherP);
      assert.equal(readerSays(c, resized), "length", `${own}: in data of ${otherData} bytes with ${otherN} as the length`);
    }
  }
  assert.ok(shorter > 0, "a shorter action in the same data with bytes behind it that are not zero was tried");
  // The case that the second choice of 1 January 2027 on SIE-612 names: code 0x0003 read as 0x0002.
  const hold = plain("vote-passed-longer-hold");
  const under = withByte(eventData(hold.label, hold.input), 315, 0x02);
  assert.ok(under.length === 352 && under.subarray(332, 340).some((byte) => byte !== 0), "the number of the hold stands where code 0x0002 has zero bytes");
  assert.equal(readerSays(hold, under), "length");
  // Data that ends before the code, or holds only the seven words in front of the length.
  for (const length of [224, 256, 314, 315]) assert.equal(readerSays(hold, under.subarray(0, length)), "length", `${length} bytes`);
});

// ---- The program on the four events: faults and stops, one case at a time.

test("a changed byte of one of the four events is a fault where ADR-118 fixes the byte and does not take its new value: every offset of every good case", () => {
  const cases = good118();
  for (const name of fourNames) assert.ok(cases.some((c) => c.label === name), name);
  for (const base of cases) {
    const goodBytes = eventData(base.label, base.input);
    for (let at = 0; at < goodBytes.length; at++) {
      const c = changed(base.id, `byte ${at} changed`, changedByte(at));
      const faulty = withByte(goodBytes, at, 0x01);
      const reason = table118(base.label, faulty);
      if (rowAt118(base, at) === undefined && !inMessage(base, at)) assert.equal(stopOf(c), noPaddingByte, c.id);
      else if (goodBytes[at] === 0x01) assert.equal(stopOf(c), sameValue, c.id);
      else if (reason === undefined) assert.equal(stopOf(c), noRefusalNamed, c.id);
      else {
        const worked = workOut(c.label, c.input) as Fields;
        assert.equal(worked.refused, reason, c.id);
        assert.ok(worked.bytes === hex(faulty), `${c.id}: the bytes with the fault`);
      }
    }
  }
  // Each of the three stops and each reason of the table is met on the way, by hand: the time,
  // a map of watchers, the restart number, the version 0x0100, the code 0x0001 of an action with
  // as many bytes, seat 0 of the validators, and the rows of the ADR.
  const met = (id: string, at: number): string | undefined => {
    const c = changed(id, `byte ${at} changed`, changedByte(at));
    return stopOf(c) ?? `refused: ${(workOut(c.label, c.input) as Fields).refused}`;
  };
  const hold = "vote-passed-longer-hold";
  assert.deepEqual(
    [met("root-landed-normal", 88), met("root-confirmed-one-seat", 63), met("backup-switched", 24), met(hold, 258), met(hold, 315), met(hold, 127)],
    [noPaddingByte, noPaddingByte, noPaddingByte, sameValue, noRefusalNamed, noRefusalNamed],
  );
  assert.deepEqual(
    [met("root-landed-normal", 0), met("root-landed-normal", 128), met("root-landed-normal", 691), met("root-landed-normal", 63), met("root-landed-normal", 126), met("root-confirmed-one-seat", 62), met("backup-switched", 23)],
    ["refused: root-hash", "refused: root-hash", "refused: root-hash", "refused: padding", "refused: length", "refused: padding", "refused: padding"],
  );
  assert.deepEqual(
    [met(hold, 31), met(hold, 124), met(hold, 255), met(hold, 256), met(hold, 259), met(hold, 314), met(hold, 340)],
    ["refused: padding", "refused: seats", "refused: length", "refused: unknown-code", "refused: version", "refused: unknown-code", "refused: padding"],
  );
});

test("missing and added bytes of one of the four events are always a wrong length, with the bytes that are left", () => {
  for (const base of [...good118(), voteAround("0x0015"), voteAround("0x0019")]) {
    const goodBytes = eventData(base.label, base.input);
    const faults: Fields[] = [
      { extraBytes: "0x00" },
      { extraBytes: "0x0000" },
      // For VotePassed 32 zero bytes more are the size of a longer action.
      { extraBytes: bytes32("00") },
      { extraBytes: bytes32("ee") },
      { missingBytes: "2" },
      { missingBytes: "32" },
      { missingBytes: String(goodBytes.length) },
    ];
    for (const fault of faults) {
      const c = { id: `${base.id}, ${JSON.stringify(fault)}`, label: base.label, input: { ...base.input, ...fault } };
      const worked = workOut(c.label, c.input) as Fields;
      assert.equal(worked.refused, "length", c.id);
      assert.ok(worked.bytes === hex(withFault(goodBytes, c.input)), `${c.id}: the bytes with the fault`);
      assert.deepEqual(Object.keys(worked), ["bytes", "refused"], c.id);
    }
  }
});

test("an input of one of the four events with a map bit for a seat that does not exist stops the program, and every seat that exists is worked out", () => {
  // Owners have seats 0 to 6, watchers 0 to 4 and validators 0 to 19.
  const tries: [id: string, name: string, stop: string[], taken: string[]][] = [
    ["vote-passed-hold", "ownerSeats", ["0x80", "0x84", "0xff"], ["0x00", "0x40", "0x7f"]],
    ["vote-passed-hold", "watcherSeats", ["0x20", "0x40", "0x80", "0x31", "0xff"], ["0x00", "0x10", "0x1f"]],
    ["root-confirmed-one-seat", "watcherSeats", ["0x20", "0x40", "0x80", "0x24", "0xff"], ["0x01", "0x10", "0x1f"]],
    ["vote-passed-validators", "validatorSeats", ["0x00100000", "0x00200000", "0x00800000", "0x01000000", "0x80000000", "0x001fffff", "0xffffffff"], ["0x00000000", "0x00000001", "0x00080000", "0x000fffff"]],
  ];
  for (const [id, name, stop, taken] of tries) {
    for (const map of stop) assert.equal(stopOf(changed(id, `${name} ${map}`, (c) => (c.input[name] = map))), ruledOut(name), `${id}: ${name} ${map}`);
    for (const map of taken) {
      const c = changed(id, `${name} ${map}`, (other) => (other.input[name] = map));
      const worked = workOut(c.label, c.input) as Fields;
      assert.ok(worked.refused === undefined && worked.bytes === hex(eventData(c.label, c.input)), `${c.id}: bytes`);
    }
  }
});

test("a case of one of the four events stops without any one of its fields, with an unknown field, with a value that has not the bytes of its field, and with a message or an action that gives no good bytes", () => {
  const bases = [...Object.keys(dataOf).map((label) => good118(label)[0]), plain("vote-passed-longer-hold"), plain("vote-passed-watchers")];
  for (const base of bases) {
    assert.equal(stopOf(base), undefined, base.id);
    for (const name of Object.keys(base.input)) {
      assert.equal(stopOf(changed(base.id, `without ${name}`, (c) => delete c.input[name])), `field ${name} is missing in input`, `${base.id} without ${name}`);
    }
    assert.equal(stopOf(changed(base.id, "unknown field", (c) => colour(c.input))), "unknown field colour in input", base.id);
    assert.equal(stopOf(changed(base.id, "the topic given", (c) => (c.input.topic = bytes32("01")))), "unknown field topic in input", base.id);
    assert.equal(stopOf(changed(base.id, "a length of the record", (c) => (c.input.recordLength = "202"))), `recordLength stands in a case of ${base.label}`, base.id);
    assert.equal(stopOf(changed(base.id, "two faults", (c) => Object.assign(c.input, { extraBytes: "0xff", missingBytes: "1" }))), twoFaults, base.id);
    assert.equal(stopOf(changed(base.id, "the byte behind the last", changedByte(eventData(base.label, base.input).length))), "offset in changedByte is outside the data", base.id);
  }
  const stopsWith = (id: string, what: string, change: (input: Fields) => void, message: string): void =>
    assert.equal(stopOf(changed(id, what, (c) => change(c.input))), message, `${id}, ${what}`);
  // RootLanded gives no root hash: the program works it out.
  stopsWith("root-landed-normal", "the root hash given", (input) => (input.rootHash = bytes32("01")), "unknown field rootHash in input");
  // A number above its 8 bytes, and a hash or a map of other bytes.
  const above = String(2n ** 64n);
  stopsWith("root-landed-normal", "time 2^64", (input) => (input.time = above), "time in input does not fit 8 bytes");
  stopsWith("backup-switched", "restart number 2^64", (input) => (input.restartNumber = above), "restartNumber in input does not fit 8 bytes");
  for (const name of ["takesEffectAt", "lapsesAt", "endsAt"]) stopsWith("vote-passed-hold", `${name} 2^64`, (input) => (input[name] = above), `${name} in input does not fit 8 bytes`);
  stopsWith("root-confirmed-one-seat", "a root hash of 31 bytes", (input) => (input.rootHash = input.rootHash.slice(0, -2)), noGoodBytes("length"));
  stopsWith("root-confirmed-one-seat", "a map of 2 bytes", (input) => (input.watcherSeats = "0x0004"), noGoodBytes("length"));
  stopsWith("vote-passed-hold", "a validator map of 3 bytes", (input) => (input.validatorSeats = "0x000000"), noGoodBytes("length"));
  stopsWith("vote-passed-hold", "a map in decimal", (input) => (input.ownerSeats = "4"), "ownerSeats in input is not lower-case hex");
  // A message that its decoder refuses, and an action that is refused, give no good bytes.
  stopsWith("root-landed-normal", "kind 5", (input) => (input.kind = "5"), noGoodBytes("unknown-code"));
  stopsWith("root-landed-normal", "another interface version", (input) => (input.interfaceVersion = "0x0101"), noGoodBytes("version"));
  stopsWith("vote-passed-hold", "another interface version", (input) => (input.interfaceVersion = "0x0101"), noGoodBytes("version"));
  stopsWith("vote-passed-at-once", "a root hash of 33 bytes", (input) => (input.rootHash += "00"), noGoodBytes("length"));
  // A good VotePassed has a code of the list of 27, and the own values of that code alone.
  for (const code of ["0x0000", "0x0018", "0x001d", "0x00", "0x000003"]) stopsWith("vote-passed-hold", `the code ${code}`, (input) => (input.actionCode = code), ruledOut("actionCode"));
  stopsWith("vote-passed-hold", "the code as a JSON number", (input) => (input.actionCode = 2), "actionCode in input is not lower-case hex");
  stopsWith("vote-passed-hold", "the own value of another code", (input) => (input.holdActionNumber = "1"), "unknown field holdActionNumber in input");
  stopsWith("vote-passed-longer-hold", "under a code without an own value", (input) => (input.actionCode = "0x0002"), "unknown field holdActionNumber in input");
  // The largest time and restart number are worked out.
  const largest = String(2n ** 64n - 1n);
  for (const [id, name] of [["root-landed-normal", "time"], ["backup-switched", "restartNumber"], ["vote-passed-hold", "takesEffectAt"], ["vote-passed-hold", "lapsesAt"], ["vote-passed-hold", "endsAt"]]) {
    const c = changed(id, `${name} 2^64 - 1`, (other) => (other.input[name] = largest));
    const worked = workOut(c.label, c.input) as Fields;
    assert.ok(worked.refused === undefined && worked.bytes === hex(eventData(c.label, c.input)), `${c.id}: bytes`);
  }
});

// ---- The seven events of ADR-119: QuickLanded, Paid, ForcedRevealed, ExitRevealed,
// RequestReopened, ValidatorChangeScheduled and ClosingStarted. What the test expects is typed
// from points 1 and 3 of ADR-119, apart from the program's table.

const texts119: Record<string, string> = {
  QuickLanded: "QuickLanded(uint64,uint64,uint64,bytes32,bytes,uint64,address,uint16,uint64,uint32)",
  Paid: "Paid(bytes32,bytes32,uint8,uint96,uint96,uint96,address,uint96,uint96)",
  ForcedRevealed: "ForcedRevealed(bytes)",
  ExitRevealed: "ExitRevealed(bytes)",
  RequestReopened: "RequestReopened(uint64,uint64)",
  ValidatorChangeScheduled: "ValidatorChangeScheduled(bytes32,bytes,uint64)",
  ClosingStarted: "ClosingStarted(uint64)",
};
// Point 1: the bytes of the event data of the six events that have one length.
const dataOf119: Record<string, number> = { Paid: 288, ForcedRevealed: 320, ExitRevealed: 320, RequestReopened: 64, ValidatorChangeScheduled: 1568, ClosingStarted: 32 };
// Point 1: a batch of n lines has p = (32 - 162 x n mod 32) mod 32 zero bytes behind its lines,
// and 352 + 162 x n + p bytes of event data.
const fillOf = (n: number): number => (32 - ((162 * n) % 32)) % 32;
const quickData = (n: number): number => 352 + 162 * n + fillOf(n);
// The same by hand, for the batches that the ADR checked: lines, p and the bytes of the data.
const lengths119: [n: number, p: number, data: number][] = [[1, 30, 544], [2, 28, 704], [16, 0, 2944], [31, 2, 5376], [32, 0, 5536]];

// Point 1: the event data of a case, from the fields of its input. A line is that of section 5
// with its label, the record that of section 7, and the keys are the set of section 9 without
// its label. The set hash is Keccak-256 of the label 0x0503 and the keys.
function eventData119(label: string, input: Fields): Uint8Array {
  if (label === "QuickLanded") {
    const lines: Uint8Array[] = input.lines.map((line: Fields) => expectedBytes("0x0302", line));
    const head = [word(input.restartNumber), word(input.batchNumber), word(input.taggingBlockNumber), fromHex(input.taggingBlockHash), word(320)];
    const values = [input.landingTime, input.lander, input.landingPart, input.quickNumber, input.leftOut].map(word);
    return joined(...head, ...values, word(162 * lines.length), ...lines, new Uint8Array(fillOf(lines.length)));
  }
  if (label === "Paid") {
    const values = [input.route, input.amountSent, input.quickFee, input.tip, input.sender, input.landerPart, input.amountOwed].map(word);
    return joined(fromHex(input.lineId), fromHex(input.marker), ...values);
  }
  if (label === "ForcedRevealed" || label === "ExitRevealed") return joined(word(32), word(225), expectedBytes("0x0602", input), new Uint8Array(31));
  if (label === "RequestReopened") return joined(word(input.requestNumber), word(input.place));
  if (label === "ClosingStarted") return word(input.startTime);
  assert.equal(label, "ValidatorChangeScheduled");
  const set = expectedBytes("0x0503", input);
  return joined(keccak256(set), word(96), word(input.startTime), word(1440), set.subarray(2));
}

// Point 3: the rows of the table, apart from the length of the whole, in the form of the rows of
// ADR-118 above. The keys of ValidatorChangeScheduled stand in the row of the set hash.
const setHashHolds = (bytes: Uint8Array): boolean => hex(bytes.subarray(0, 32)) === hex(keccak256(joined(fromHex("0x0503"), bytes.subarray(128, 1568))));
const recordRows = (kind: number): Row118[] => [
  { from: 0, to: 31, reason: "padding", holds: (value) => value === 32n, wrong: [0x01, 0x21] },
  zero118(32, 62),
  { from: 63, to: 63, reason: "length", holds: (value) => value === 225n, wrong: [0xe0, 0xe2] },
  // Kind 1 is a request and kind 2 a claim: each event takes its own and not the other's.
  { from: 68, to: 68, reason: "unknown-code", holds: (value) => value === BigInt(kind), wrong: [0x00, 3 - kind] },
  zero118(289, 319),
];
const rows119: Record<string, Row118[]> = {
  Paid: [
    zero118(64, 94),
    { from: 95, to: 95, reason: "unknown-code", holds: (value) => value >= 1n && value <= 6n, wrong: [0x00, 0x07] },
    zero118(96, 115),
    zero118(128, 147),
    zero118(160, 179),
    zero118(192, 203),
    zero118(224, 243),
    zero118(256, 275),
  ],
  ForcedRevealed: recordRows(1),
  ExitRevealed: recordRows(2),
  RequestReopened: [zero118(0, 23), zero118(32, 55)],
  ValidatorChangeScheduled: [
    // The test of the rows changes one bit of the hash, whatever the hash holds.
    { from: 0, to: 31, reason: "set-hash", holds: (_, bytes) => setHashHolds(bytes), wrong: [0x01, 0xff] },
    { from: 32, to: 63, reason: "padding", holds: (value) => value === 96n, wrong: [0x01, 0x61] },
    zero118(64, 87),
    zero118(96, 125),
    { from: 126, to: 127, reason: "length", holds: (value) => value === 1440n, wrong: [0x04, 0xa1] },
  ],
  ClosingStarted: [zero118(0, 23)],
};
// The rows of a batch of n lines. The values in `wrong` break the map and the length of a batch
// of one line: bit 31 and bit 1, and a length that 162 does not divide.
const rowsOfQuick = (n: number): Row118[] => [
  zero118(0, 23),
  zero118(32, 55),
  zero118(64, 87),
  { from: 128, to: 159, reason: "padding", holds: (value) => value === 320n, wrong: [0x01, 0x41] },
  zero118(160, 183),
  zero118(192, 203),
  zero118(224, 253),
  zero118(256, 279),
  zero118(288, 315),
  { from: 316, to: 319, reason: "line-count", holds: (value) => value >> BigInt(n) === 0n, wrong: [0x80, 0x02] },
  { from: 320, to: 351, reason: "length", holds: (value) => value === BigInt(162 * n), wrong: [0x01, 0xa3] },
  ...(fillOf(n) === 0 ? [] : [zero118(352 + 162 * n, quickData(n) - 1)]),
];
const rowsOf119 = (c: Case): Row118[] => (c.label === "QuickLanded" ? rowsOfQuick(c.input.lines.length) : rows119[c.label]);
const inKeys = (c: Case, at: number): boolean => c.label === "ValidatorChangeScheduled" && at >= 128 && at <= 1567;
const rowAt119 = (c: Case, at: number): Row118 | undefined => rowsOf119(c).find(({ from, to }) => at >= from && at <= to);

// Point 3 as the test reads it: the reason for which the table refuses event data, or undefined
// where it takes them. The length field of the lines says how many lines there are: data that
// ends before it has a wrong length, a number that 162 does not divide is a wrong length, and
// no line or more than 32 is a wrong number of lines.
function table119(label: string, bytes: Uint8Array): string | undefined {
  let rows = rows119[label];
  if (label === "QuickLanded") {
    if (bytes.length < 352) return "length";
    const lengthOfLines = BigInt(hex(bytes.subarray(320, 352)));
    if (lengthOfLines % 162n !== 0n) return "length";
    const n = lengthOfLines / 162n;
    if (n < 1n || n > 32n) return "line-count";
    if (bytes.length !== quickData(Number(n))) return "length";
    rows = rowsOfQuick(Number(n));
  } else if (bytes.length !== dataOf119[label]) return "length";
  return rows.find(({ from, to, holds = (value) => value === 0n }) => !holds(BigInt(hex(bytes.subarray(from, to + 1))), bytes))?.reason;
}

const good119 = (label?: string): Case[] => good.filter((c) => (label === undefined ? sevenNames.includes(c.label) : c.label === label)).map((c) => plain(c.id));
// One good case of each event, with a batch of one line.
const oneOfEach119 = (): Case[] => ["quick-landed-1", "paid-quick", "forced-revealed", "exit-revealed", "request-reopened", "validator-change-scheduled", "closing-started"].map(plain);
// A batch of n lines, made of the lines of the batch of 32, with a map chosen here.
const batchOf = (n: number, leftOut = "0x00000000"): Case => {
  const base = plain("quick-landed-32");
  const lines = Array.from({ length: n }, (_, i) => structuredClone(base.input.lines[i % 32]));
  return { id: `QuickLanded with ${n} lines and the map ${leftOut}`, label: "QuickLanded", input: { ...base.input, lines, leftOut } };
};
const mapOf = (map: number): string => "0x" + map.toString(16).padStart(8, "0");
// The event data with one byte of the keys changed and the set hash of the new keys.
function withKeyByte(bytes: Uint8Array, at: number, value: number): Uint8Array {
  const other = withByte(bytes, at, value);
  other.set(keccak256(joined(fromHex("0x0503"), other.subarray(128, 1568))), 0);
  return other;
}
const anotherMultiple = "changedByte in input makes the length of lines another multiple of 162";
const goodOf = (c: Case): void => {
  const worked = workOut(c.label, c.input) as Fields;
  assert.ok(worked.refused === undefined && worked.bytes === hex(eventData119(c.label, c.input)), `${c.id}: good, with the bytes of the ADR`);
  assert.equal(readerSays(c, fromHex(worked.bytes)), undefined, `${c.id}: the reader takes them`);
};

test("the test's table of ADR-119's lengths has the zero bytes that fill the last word, and the lengths that the ADR gives for 1 and for 32 lines", () => {
  for (const [n, p, data] of lengths119) {
    assert.deepEqual([fillOf(n), quickData(n)], [p, data], `${n} lines`);
    assert.ok(p >= 0 && p < 32 && (162 * n + p) % 32 === 0, `${n} lines: p fills the last word`);
  }
  // The ADR: 544 bytes for 1 line with p = 30, and 5,536 for 32 lines with p = 0.
  assert.deepEqual([quickData(1), fillOf(1), quickData(32), fillOf(32)], [544, 30, 5536, 0]);
  // No line and 33 lines, built whole: the 11 words in front alone, and 5,346 bytes of lines with 30 behind them.
  assert.deepEqual([quickData(0), quickData(33)], [352, 5728]);
  // Sections 5, 7 and 9: a line has 162 bytes, a record 225 and a set 1,440 behind its label.
  assert.deepEqual([lengthOf["0x0302"], lengthOf["0x0602"], lengthOf["0x0503"]! - 2], [162, 225, 1440]);
  assert.equal(64 + 225 + 31, dataOf119.ForcedRevealed);
  assert.equal(128 + 1440, dataOf119.ValidatorChangeScheduled);
});

test("the program's table has the seven events of ADR-119 with the length, the event text and the fixed bytes typed here, and QuickLanded with a row for any number of lines", () => {
  const table: Fields = names;
  const check = (name: string, row: Fields, bytes: number, rows: Row118[]): void => {
    assert.equal(row.bytes, bytes, name);
    assert.equal(row.event, texts119[name.split(" ")[0]], name);
    const widths = row.pieces.reduce((sum: number, piece: number | Fields) => sum + (typeof piece === "number" ? piece : piece.bytes), 0);
    assert.equal(widths, bytes, `${name}: the fields and the padding fill the length`);
    assert.deepEqual(row.fixedBytes.map(({ from, to, reason }: Fields) => [from, to, reason]), rows.map(({ from, to, reason }) => [from, to, reason]), `${name}: the fixed bytes`);
  };
  for (const [name, bytes] of Object.entries(dataOf119)) {
    // The keys stand in the program's table as a second row of the set hash.
    const keys: Row118[] = name === "ValidatorChangeScheduled" ? [{ from: 128, to: 1567, reason: "set-hash", wrong: [0x01, 0xff] }] : [];
    check(name, table[name], bytes, [...rows119[name], ...keys]);
  }
  assert.deepEqual(Object.keys(table.QuickLanded), ["lines"]);
  for (const n of [0, 1, 2, 16, 31, 32, 33, 64]) check(`QuickLanded of ${n} lines`, table.QuickLanded.lines(n), quickData(n), rowsOfQuick(n));
  for (const [n, , data] of lengths119) assert.equal(table.QuickLanded.lines(n).bytes, data, `${n} lines`);
});

test("each case of the seven events in the files is good with the event data and the topic of ADR-119, or refused with the reason that the file names and the bytes of its good case with the one fault", () => {
  const cases = ownCases.filter((c) => sevenNames.includes(c.label));
  assert.equal(cases.length, given.cases.filter((c) => sevenNames.includes(c.label)).length);
  const reasons = new Set<string>();
  let wholeBatches = 0;
  for (const c of cases) {
    const from = given.cases.find((other) => other.id === c.id)!;
    if (from.refused === undefined) {
      assert.ok(c.bytes === hex(eventData119(c.label, c.input)), `${c.id}: bytes`);
      assert.ok(c.topic === hex(keccak256(ascii(texts119[c.label]))), `${c.id}: topic`);
      assert.equal(bytesOf(c.bytes!), c.label === "QuickLanded" ? quickData(c.input.lines.length) : dataOf119[c.label], `${c.id}: length`);
      assert.equal(table119(c.label, fromHex(c.bytes!)), undefined, `${c.id}: the table takes the good bytes`);
      assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
      continue;
    }
    // The reason is read here, from the file, and never by the program.
    assert.equal(c.refused, from.refused, c.id);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "refused"], c.id);
    const base = given.cases.find((other) => other.id === from.madeFrom);
    assert.ok(base !== undefined && base.label === c.label && base.refused === undefined, `${c.id}: made from a good case of ${c.label}`);
    reasons.add(`${c.label} ${from.refused}`);
    const goodBytes = eventData119(base.label, base.input);
    if (!faultFields.some((name) => Object.hasOwn(c.input, name))) {
      // The README's exception: the list of lines is the change, and the data is built whole.
      assert.equal(c.label, "QuickLanded", c.id);
      assert.ok(c.input.lines.length === 0 || c.input.lines.length > 32, `${c.id}: no line or more than 32`);
      assert.deepEqual({ ...c.input, lines: base.input.lines }, base.input, c.id);
      const whole = eventData119(c.label, c.input);
      assert.ok(c.bytes === hex(whole), `${c.id}: the whole data of its lines`);
      assert.equal(whole.length, quickData(c.input.lines.length), `${c.id}: length`);
      assert.deepEqual([table119(c.label, whole), from.refused], ["line-count", "line-count"], c.id);
      wholeBatches += 1;
      continue;
    }
    assert.deepEqual(withoutFault(c.input), base.input, c.id);
    const faulty = withFault(goodBytes, c.input);
    assert.ok(hex(faulty) !== hex(goodBytes), `${c.id}: the fault changes the bytes`);
    assert.ok(c.bytes === hex(faulty), `${c.id}: the bytes of ${base.id} with the fault`);
    assert.equal(table119(c.label, faulty), from.refused, `${c.id}: the table of the ADR gives the reason of the file`);
    if (c.input.extraBytes !== undefined || c.input.missingBytes !== undefined) assert.equal(c.refused, "length", c.id);
  }
  // "Shared cases" of ADR-119: the good cases of each event, and a refused one for each reason of the table.
  const goodCases = cases.filter((c) => c.refused === undefined);
  for (const name of sevenNames) assert.ok(goodCases.some((c) => c.label === name), `the files have a good case of ${name}`);
  const batches = goodCases.filter((c) => c.label === "QuickLanded").map((c) => ({ n: c.input.lines.length as number, map: BigInt(c.input.leftOut), shares: c.input.lines.map((line: Fields) => line.share) as string[] }));
  for (const n of [1, 32]) assert.ok(batches.some((batch) => batch.n === n), `a good batch of ${n} lines`);
  assert.ok(batches.some(({ n, map }) => (map & 1n) === 1n && ((map >> BigInt(n - 1)) & 1n) === 1n), "a good batch with the first and the last line left out");
  assert.ok(batches.some(({ map, shares }) => shares.some((share, i) => share === "0" && ((map >> BigInt(i)) & 1n) === 1n)), "a good batch with a left-out line of the share 0");
  for (const route of ["1", "2", "3", "4", "5", "6"]) assert.ok(goodCases.some((c) => c.label === "Paid" && c.input.route === route), `a good Paid of route ${route}`);
  const emptySeats = goodCases.filter((c) => c.label === "ValidatorChangeScheduled").map((c) => c.input.seats.filter((seat: Fields) => BigInt(seat.leanSphincsKey) === 0n && BigInt(seat.slhDsaKey) === 0n).length);
  assert.deepEqual(emptySeats.sort(), [0, 1], "a set of 20 filled seats and one with an empty seat");
  assert.equal(wholeBatches, 2, "a batch without a line and one of more than 32");
  assert.deepEqual([...reasons].sort(), [
    "ClosingStarted length",
    "ClosingStarted padding",
    "ExitRevealed length",
    "ExitRevealed padding",
    "ExitRevealed unknown-code",
    "ForcedRevealed length",
    "ForcedRevealed padding",
    "ForcedRevealed unknown-code",
    "Paid length",
    "Paid padding",
    "Paid unknown-code",
    "QuickLanded length",
    "QuickLanded line-count",
    "QuickLanded padding",
    "RequestReopened length",
    "RequestReopened padding",
    "ValidatorChangeScheduled length",
    "ValidatorChangeScheduled padding",
    "ValidatorChangeScheduled set-hash",
  ]);
});

test("QuickLanded with 1, 2, 16, 31 and 32 lines is worked out with the lengths of ADR-119, and with no line, 33 or 64 lines it is built whole and refused as line-count", (t) => {
  const goodBatches = lengths119.map(([n]) => batchOf(n));
  const refusedBatches = [0, 33, 64].map((n) => batchOf(n));
  const worked = workedOut(t, [...goodBatches, ...refusedBatches]);
  for (const [i, [n, p, data]] of lengths119.entries()) {
    const c = worked[i];
    const bytes = fromHex(c.bytes!);
    assert.ok(c.bytes === hex(eventData119(c.label, c.input)), `${c.id}: bytes`);
    assert.equal(bytes.length, data, `${c.id}: length`);
    // The length field holds 162 for each line, and p zero bytes end the data.
    assert.ok(BigInt(hex(bytes.subarray(320, 352))) === BigInt(162 * n), `${c.id}: the length of the lines`);
    assert.ok(isZero(bytes.subarray(352 + 162 * n)) && bytes.length - 352 - 162 * n === p, `${c.id}: ${p} zero bytes behind the lines`);
    assert.ok(c.topic === hex(keccak256(ascii(texts119.QuickLanded))), `${c.id}: topic`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
    assert.equal(readerSays(c, bytes), undefined, c.id);
  }
  for (const [i, n] of [0, 33, 64].entries()) {
    const c = worked[lengths119.length + i];
    const bytes = fromHex(c.bytes!);
    assert.ok(c.bytes === hex(eventData119(c.label, c.input)), `${c.id}: bytes`);
    assert.equal(bytes.length, quickData(n), `${c.id}: length`);
    assert.ok(BigInt(hex(bytes.subarray(320, 352))) === BigInt(162 * n), `${c.id}: the length of the lines`);
    assert.equal(c.refused, "line-count", c.id);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "refused"], c.id);
    assert.equal(readerSays(c, bytes), "line-count", c.id);
  }
});

// ---- The reader of the seven events alone, on bytes.

test("the reader takes the good event data of the seven events and refuses them as length with one byte less, with one more, with a word more or less and with none", () => {
  const cases = [...good119(), ...lengths119.map(([n]) => batchOf(n))];
  for (const name of sevenNames) assert.ok(cases.some((c) => c.label === name), name);
  for (const c of cases) {
    const bytes = eventData119(c.label, c.input);
    assert.equal(readerSays(c, bytes), undefined, c.id);
    assert.equal(table119(c.label, bytes), undefined, `${c.id}: the table takes the good bytes`);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 1)), "length", `${c.id}: one byte less`);
    for (const more of [0x00, 0xff]) assert.equal(readerSays(c, joined(bytes, Uint8Array.of(more))), "length", `${c.id}: one byte more`);
    assert.equal(readerSays(c, joined(bytes, new Uint8Array(32))), "length", `${c.id}: 32 zero bytes more`);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 32)), "length", `${c.id}: 32 bytes less`);
    assert.equal(readerSays(c, new Uint8Array(0)), "length", `${c.id}: no bytes`);
  }
  // A batch that ends in its length field, and one that ends right behind it.
  const batch = plain("quick-landed-1");
  const bytes = eventData119(batch.label, batch.input);
  for (const length of [320, 351, 352, 514]) assert.equal(readerSays(batch, bytes.subarray(0, length)), "length", `${length} bytes`);
});

test("the reader refuses the first and the last byte of each row of ADR-119's table with the reason of the row, and takes the bytes beside a row", () => {
  for (const c of oneOfEach119()) {
    const bytes = eventData119(c.label, c.input);
    for (const { from, to, reason, wrong } of rowsOf119(c)) {
      const [first, last] = reason === "set-hash" ? [bytes[from] ^ 0x01, bytes[to] ^ 0x01] : wrong;
      assert.ok(bytes[from] !== first && bytes[to] !== last, `${c.id}: the row from ${from} to ${to} is tried with other values than it holds`);
      assert.equal(readerSays(c, withByte(bytes, from, first)), reason, `${c.id}: byte ${from}, the first of its row`);
      assert.equal(readerSays(c, withByte(bytes, to, last)), reason, `${c.id}: byte ${to}, the last of its row`);
      for (const at of [from - 1, to + 1]) {
        if (at < 0 || at >= bytes.length || rowAt119(c, at) !== undefined || inKeys(c, at)) continue;
        assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0xff)), undefined, `${c.id}: byte ${at}, beside the row from ${from} to ${to}`);
      }
    }
    // The set hash covers bytes 128 to 1,567: the first and the last byte of the keys.
    if (c.label !== "ValidatorChangeScheduled") continue;
    for (const at of [128, 1567]) assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0x01)), "set-hash", `${c.id}: byte ${at} of the keys`);
  }
  // The zero bytes behind the lines of a batch of 31: the two bytes at its end.
  const batch = plain("quick-landed-31");
  const bytes = eventData119(batch.label, batch.input);
  assert.equal(bytes.length, 5376);
  for (const at of [5374, 5375]) assert.equal(readerSays(batch, withByte(bytes, at, 0x01)), "padding", `quick-landed-31: byte ${at}`);
  assert.equal(readerSays(batch, withByte(bytes, 5373, bytes[5373] ^ 0xff)), undefined, "quick-landed-31: the last byte of the last line");
});

test("the reader refuses each byte that ADR-119's table fixes with the reason of its row, and takes any value in every other byte: every byte of a good case of each event and of a batch of 32 lines", () => {
  // By hand, the bytes outside every row: three numbers, a hash, a time, an address, a part and
  // a number around the lines, which have 162 each. Two hashes, five amounts and an address. The
  // record without its kind. Two numbers. The start time, twice.
  const byHand: Record<string, number> = { Paid: 32 + 32 + 5 * 12 + 20, ForcedRevealed: 224, ExitRevealed: 224, RequestReopened: 16, ValidatorChangeScheduled: 8, ClosingStarted: 8 };
  for (const c of [...oneOfEach119(), plain("quick-landed-32")]) {
    const bytes = eventData119(c.label, c.input);
    let free = 0;
    for (const at of bytes.keys()) {
      // A byte of the keys costs a hash of 1,442 bytes, so it is tried with one value: alone,
      // which makes the set hash wrong, and together with the set hash of the new keys.
      if (inKeys(c, at)) {
        const value = bytes[at] ^ 0xff;
        assert.equal(readerSays(c, withByte(bytes, at, value)), "set-hash", `${c.id}: byte ${at} of the keys changed`);
        assert.equal(readerSays(c, withKeyByte(bytes, at, value)), undefined, `${c.id}: byte ${at} of the keys changed with the set hash`);
        continue;
      }
      const row = rowAt119(c, at);
      if (row === undefined) free += 1;
      // The batch of 32 lines is tried with one value for each byte.
      for (const value of bytes.length > 5000 ? [bytes[at] ^ 0xff] : [0x01, 0x80, 0xff]) {
        if (bytes[at] === value) continue;
        const faulty = withByte(bytes, at, value);
        const expected = row === undefined ? undefined : row.holds === undefined ? "padding" : table119(c.label, faulty);
        assert.equal(readerSays(c, faulty), expected, `${c.id}: byte ${at} changed to ${value}`);
      }
    }
    const expected = c.label === "QuickLanded" ? 3 * 8 + 32 + 8 + 20 + 2 + 8 + 162 * c.input.lines.length : byHand[c.label];
    assert.equal(free, expected, `${c.id}: the bytes outside every row`);
  }
});

test("the reader reads each number and code of ADR-119's table as the ADR has it: values chosen by hand for every such byte of a good case", () => {
  const code = "unknown-code";
  const byHand: [id: string, at: number, has: number, tries: [value: number, says: string | undefined][]][] = [
    // Where the lines start is the number 320, which is 0x0140.
    ["quick-landed-1", 158, 0x01, [[0x00, "padding"], [0x02, "padding"], [0xff, "padding"]]],
    ["quick-landed-1", 159, 0x40, [[0x00, "padding"], [0x3f, "padding"], [0x41, "padding"], [0x60, "padding"], [0xff, "padding"]]],
    // The length of one line is 162, which is 0xa2. 324 is the length of two lines, in as many bytes of data.
    ["quick-landed-1", 351, 0xa2, [[0x01, "length"], [0xa0, "length"], [0xa1, "length"], [0xa3, "length"], [0xff, "length"]]],
    // The route: 1 to 6, and nothing else.
    ["paid-quick", 95, 0x01, [[0x00, code], [0x02, undefined], [0x03, undefined], [0x04, undefined], [0x05, undefined], [0x06, undefined], [0x07, code], [0x08, code], [0x80, code], [0xff, code]]],
    // Where the record starts is the number 32, and its length is 225, which is 0xe1.
    ["forced-revealed", 31, 0x20, [[0x00, "padding"], [0x1f, "padding"], [0x21, "padding"], [0x40, "padding"], [0xff, "padding"]]],
    ["forced-revealed", 63, 0xe1, [[0x00, "length"], [0xcb, "length"], [0xe0, "length"], [0xe2, "length"], [0xff, "length"]]],
    ["exit-revealed", 31, 0x20, [[0x00, "padding"], [0x21, "padding"]]],
    ["exit-revealed", 63, 0xe1, [[0x00, "length"], [0xe0, "length"], [0xe2, "length"]]],
    // The kind of the record: a request is 1 and a claim is 2, and each event takes its own alone.
    ["forced-revealed", 68, 0x01, [[0x00, code], [0x02, code], [0x03, code], [0xff, code]]],
    ["exit-revealed", 68, 0x02, [[0x00, code], [0x01, code], [0x03, code], [0xff, code]]],
    // Where the keys start is the number 96, and their length is 1,440, which is 0x05a0.
    ["validator-change-scheduled", 63, 0x60, [[0x00, "padding"], [0x5f, "padding"], [0x61, "padding"], [0x80, "padding"]]],
    ["validator-change-scheduled", 126, 0x05, [[0x00, "length"], [0x04, "length"], [0x06, "length"], [0xff, "length"]]],
    ["validator-change-scheduled", 127, 0xa0, [[0x00, "length"], [0x9f, "length"], [0xa1, "length"], [0xa2, "length"], [0xff, "length"]]],
  ];
  for (const [id, at, has, tries] of byHand) {
    const c = plain(id);
    const bytes = eventData119(c.label, c.input);
    assert.ok(bytes[at] === has, `${id}: what byte ${at} of the good bytes holds`);
    for (const [value, says] of tries) assert.equal(readerSays(c, withByte(bytes, at, value)), says, `${id}: byte ${at} changed to ${value}`);
  }
  // Every value of the route and of the two kinds.
  const [paid, forced, exit] = ["paid-quick", "forced-revealed", "exit-revealed"].map(plain);
  const [ofPaid, ofForced, ofExit] = [paid, forced, exit].map((c) => eventData119(c.label, c.input));
  for (let value = 0; value < 256; value++) {
    assert.equal(readerSays(paid, withByte(ofPaid, 95, value)), value >= 1 && value <= 6 ? undefined : code, `Paid with the route ${value}`);
    assert.equal(readerSays(forced, withByte(ofForced, 68, value)), value === 1 ? undefined : code, `ForcedRevealed with the kind ${value}`);
    assert.equal(readerSays(exit, withByte(ofExit, 68, value)), value === 2 ? undefined : code, `ExitRevealed with the kind ${value}`);
  }
  // The same record under the other name is refused: the two layouts differ in the kind alone.
  assert.equal(readerSays({ ...forced, label: "ExitRevealed" }, ofForced), code, "a request as ExitRevealed");
  assert.equal(readerSays({ ...exit, label: "ForcedRevealed" }, ofExit), code, "a claim as ForcedRevealed");
});

test("the reader takes each bit of the map of QuickLanded for a line that the batch has, also all of them, and refuses each bit n and above as line-count", () => {
  for (const [n] of lengths119) {
    const c = batchOf(n);
    const bytes = eventData119(c.label, c.input);
    const withMap = (map: number): Uint8Array => {
      const other = Uint8Array.from(bytes);
      other.set(fromHex(mapOf(map)), 316);
      return other;
    };
    // The lowest bit is the first line and stands in byte 319.
    assert.ok(hex(withMap(2)) === hex(withByte(bytes, 319, 0x02)), "bit 1");
    for (let bit = 0; bit < 32; bit++) assert.equal(readerSays(c, withMap(2 ** bit)), bit < n ? undefined : "line-count", `${n} lines: bit ${bit}`);
    const all = 2 ** n - 1;
    assert.equal(readerSays(c, withMap(all)), undefined, `${n} lines: all ${n} bits`);
    for (let bit = n; bit < 32; bit++) assert.equal(readerSays(c, withMap(all + 2 ** bit)), "line-count", `${n} lines: bit ${bit} beside all ${n}`);
    assert.equal(readerSays(c, withMap(0xffffffff)), n === 32 ? undefined : "line-count", `${n} lines: every bit`);
  }
  // By hand, for 1 and for 31 lines: all n bits, and bit n.
  const [one, thirtyOne] = [batchOf(1), batchOf(31)];
  const withWord = (c: Case, map: string): Uint8Array => {
    const other = eventData119(c.label, c.input);
    other.set(fromHex(map), 316);
    return other;
  };
  assert.equal(readerSays(one, withWord(one, "0x00000001")), undefined);
  assert.equal(readerSays(one, withWord(one, "0x00000002")), "line-count");
  assert.equal(readerSays(thirtyOne, withWord(thirtyOne, "0x7fffffff")), undefined);
  assert.equal(readerSays(thirtyOne, withWord(thirtyOne, "0x80000000")), "line-count");
});

test("the reader finds the number of lines of QuickLanded in the bytes: a length that 162 does not divide is a wrong length, no line and 33 lines are line-count, and the lines of another batch in the same data are refused", () => {
  const whole = (n: number): Uint8Array => {
    const c = batchOf(n);
    return eventData119(c.label, c.input);
  };
  const c = batchOf(1);
  const withLength = (bytes: Uint8Array, length: number): Uint8Array => {
    const other = Uint8Array.from(bytes);
    other.set(word(length), 320);
    return other;
  };
  for (let n = 0; n <= 40; n++) {
    const bytes = whole(n);
    assert.equal(bytes.length, 352 + 162 * n + ((32 - ((162 * n) % 32)) % 32), `${n} lines: the whole data`);
    assert.equal(readerSays(c, bytes), n >= 1 && n <= 32 ? undefined : "line-count", `${n} lines`);
    // One byte of lines less or more than 162 for each line, in the same data.
    for (const length of [162 * n + 1, 162 * n - 1, 160 * n, 161 * n + 1].filter((length) => length >= 0 && length % 162 !== 0)) {
      assert.equal(readerSays(c, withLength(bytes, length)), "length", `${n} lines with ${length} as the length of the lines`);
    }
    // The length of another batch in the same data: ADR-119 leaves open which of the two reasons it has.
    for (const other of [0, 1, 2, 16, 31, 32, 33, 40].filter((other) => other !== n)) {
      const says = readerSays(c, withLength(bytes, 162 * other));
      assert.ok(says === "length" || says === "line-count", `${n} lines with the length of ${other} lines`);
      if (other < 1 || other > 32) continue;
      // Data cut or filled to the size of that batch leaves lines that end in another place.
      const resized = new Uint8Array(quickData(other));
      resized.set(bytes.subarray(0, Math.min(bytes.length, resized.length)));
      resized.set(word(162 * other), 320);
      resized.fill(0, 352 + 162 * other);
      assert.equal(readerSays(c, resized), undefined, `${n} lines cut or filled to ${other} lines`);
    }
  }
  // 33 lines whose last line was left out of the length: the data is too long for 32 lines.
  assert.equal(readerSays(c, withLength(whole(33), 162 * 32)), "length");
  // A length with a high byte, which 162 does not divide.
  assert.equal(readerSays(c, withByte(whole(1), 320, 0x01)), "length");
});

test("what is inside the lines, the record and the keys never refuses an event: another label, a share of 0, a position of 2^34 and a seat with one zero key, given to the reader as bytes", () => {
  const [batch, forced, exit, change] = ["quick-landed-1", "forced-revealed", "exit-revealed", "validator-change-scheduled"].map(plain);
  const ofBatch = eventData119(batch.label, batch.input);
  // Section 5: the label of a line is its first two bytes, and its share stands at offset 66, in 12 bytes.
  assert.ok(hex(ofBatch.subarray(352, 354)) === "0x0302", "the label of the line");
  const tag = Uint8Array.from(ofBatch);
  tag.set(fromHex("0x0301"), 352);
  assert.equal(readerSays(batch, tag), undefined, "a line with the label of a tag");
  assert.equal(readerSays(batch, withByte(ofBatch, 352, 0xff)), undefined, "a line with a label that nothing has");
  const noShare = Uint8Array.from(ofBatch);
  noShare.fill(0, 352 + 66, 352 + 78);
  assert.ok(!isZero(ofBatch.subarray(352 + 66, 352 + 78)) && hex(noShare) !== hex(ofBatch), "the good line has a share");
  assert.equal(readerSays(batch, noShare), undefined, "a line with the share 0");
  const noLine = Uint8Array.from(ofBatch);
  noLine.fill(0, 352, 514);
  assert.equal(readerSays(batch, noLine), undefined, "a line of zero bytes");
  for (const c of [forced, exit]) {
    const bytes = eventData119(c.label, c.input);
    // Section 7: the label of the record, and its position at offset 85, in 8 bytes.
    assert.ok(hex(bytes.subarray(64, 66)) === "0x0602", `${c.id}: the label of the record`);
    const deposit = Uint8Array.from(bytes);
    deposit.set(fromHex("0x0601"), 64);
    assert.equal(readerSays(c, deposit), undefined, `${c.id}: a record with the label of a deposit record`);
    const far = Uint8Array.from(bytes);
    far.set(fromHex("0x0000000400000000"), 64 + 85);
    assert.ok(hex(bytes.subarray(64 + 85, 64 + 93)) === hex(word(c.input.position).subarray(24)), `${c.id}: where the position stands`);
    assert.equal(readerSays(c, far), undefined, `${c.id}: a position of 2^34`);
    far.fill(0xff, 64 + 85, 64 + 93);
    assert.equal(readerSays(c, far), undefined, `${c.id}: the highest position`);
  }
  // Section 9: seat 0 has its leanSPHINCS key in the first 40 bytes of the keys and its SLH-DSA key in the next 32.
  const ofChange = eventData119(change.label, change.input);
  for (const [from, to, what] of [[128, 168, "leanSPHINCS"], [168, 200, "SLH-DSA"], [1496, 1536, "leanSPHINCS"], [1536, 1568, "SLH-DSA"]] as [number, number, string][]) {
    const oneZero = Uint8Array.from(ofChange);
    oneZero.fill(0, from, to);
    assert.ok(hex(oneZero) !== hex(ofChange), `the good set has a ${what} key from ${from}`);
    assert.equal(readerSays(change, oneZero), "set-hash", `a zero ${what} key from ${from} under the old set hash`);
    oneZero.set(keccak256(joined(fromHex("0x0503"), oneZero.subarray(128, 1568))), 0);
    assert.equal(readerSays(change, oneZero), undefined, `a seat with a zero ${what} key from ${from} and a fitting set hash`);
  }
  const noKeys = Uint8Array.from(ofChange);
  noKeys.fill(0, 128);
  noKeys.set(keccak256(joined(fromHex("0x0503"), new Uint8Array(1440))), 0);
  assert.equal(readerSays(change, noKeys), undefined, "a set of 20 empty seats with a fitting set hash");
  // The set hash has its label in front: the hash of the keys alone is refused.
  const unlabelled = Uint8Array.from(ofChange);
  unlabelled.set(keccak256(ofChange.subarray(128, 1568)), 0);
  assert.equal(readerSays(change, unlabelled), "set-hash", "the hash of the keys without the label");
});

// ---- The program on the seven events: values, faults and stops, one case at a time.

test("the values that ADR-119 lists as merely not fitting together are worked out and taken by the reader", () => {
  const most8 = String(2n ** 64n - 1n);
  const most12 = String(2n ** 96n - 1n);
  const tries: [id: string, what: string, change: (input: Fields) => void][] = [
    // A quick fee or a lander's part on another route than 1, a lander's part above the quick fee, and an amount owed on route 1.
    ["paid-slow-first", "a quick fee on route 2", (input) => (input.quickFee = "4000000")],
    ["paid-slow-first", "a lander's part on route 2", (input) => (input.landerPart = "3000000")],
    ["paid-deposit-refund", "a quick fee and a lander's part on route 6", (input) => Object.assign(input, { quickFee: "7", landerPart: "5" })],
    ["paid-quick", "a lander's part above the quick fee", (input) => (input.landerPart = "4000001")],
    ["paid-quick", "an amount owed on route 1", (input) => (input.amountOwed = "1")],
    // Amounts, line ID, marker or sender of 0.
    ["paid-quick", "every amount 0", (input) => Object.assign(input, { amountSent: "0", quickFee: "0", tip: "0", landerPart: "0", amountOwed: "0" })],
    ["paid-quick", "an amount sent of 0", (input) => (input.amountSent = "0")],
    ["paid-quick", "a line ID of 0", (input) => (input.lineId = bytes32("00"))],
    ["paid-quick", "a marker of 0", (input) => (input.marker = bytes32("00"))],
    ["paid-quick", "a sender of 0", (input) => (input.sender = address20(0))],
    ["paid-quick", "everything 0 but the route", (input) => Object.assign(input, { lineId: bytes32("00"), marker: bytes32("00"), sender: address20(0), amountSent: "0", quickFee: "0", tip: "0", landerPart: "0", amountOwed: "0" })],
    ["paid-quick", "the highest amounts", (input) => Object.assign(input, { amountSent: most12, quickFee: most12, tip: most12, landerPart: most12, amountOwed: most12 })],
    // A landing part above 10,000, any landing time, and a map that does not fit the lines' own values.
    ["quick-landed-1", "a landing part of 10,001", (input) => (input.landingPart = "10001")],
    ["quick-landed-1", "the highest landing part", (input) => (input.landingPart = "65535")],
    ["quick-landed-1", "a landing time of 0", (input) => (input.landingTime = "0")],
    ["quick-landed-1", "the highest landing time", (input) => (input.landingTime = most8)],
    ["quick-landed-1", "its one line left out", (input) => (input.leftOut = "0x00000001")],
    ["quick-landed-31", "the line with the share 0 not left out", (input) => (input.leftOut = "0x00000000")],
    ["quick-landed-31", "all 31 lines left out", (input) => (input.leftOut = "0x7fffffff")],
    ["quick-landed-32", "all 32 lines left out", (input) => (input.leftOut = "0xffffffff")],
    ["quick-landed-1", "a lander of 0", (input) => (input.lander = address20(0))],
    // A restart number, batch number, Quick number, request number or place of 0.
    ["quick-landed-1", "a restart number of 0", (input) => (input.restartNumber = "0")],
    ["quick-landed-1", "a batch number of 0", (input) => (input.batchNumber = "0")],
    ["quick-landed-1", "a Quick number of 0", (input) => (input.quickNumber = "0")],
    ["quick-landed-1", "a tagging block of 0", (input) => Object.assign(input, { taggingBlockNumber: "0", taggingBlockHash: bytes32("00") })],
    ["quick-landed-1", "the highest numbers", (input) => Object.assign(input, { restartNumber: most8, batchNumber: most8, quickNumber: most8, taggingBlockNumber: most8 })],
    ["request-reopened", "a request number of 0", (input) => (input.requestNumber = "0")],
    ["request-reopened", "a place of 0", (input) => (input.place = "0")],
    ["request-reopened", "the highest number and place", (input) => Object.assign(input, { requestNumber: most8, place: most8 })],
    // A start time that is not what the block's time gives.
    ["validator-change-scheduled", "a start time of 0", (input) => (input.startTime = "0")],
    ["validator-change-scheduled", "the highest start time", (input) => (input.startTime = most8)],
    ["closing-started", "a start time of 0", (input) => (input.startTime = "0")],
    ["closing-started", "the highest start time", (input) => (input.startTime = most8)],
  ];
  for (const [id, what, change] of tries) goodOf(changed(id, what, (c) => change(c.input)));
  // A line with the share 0 is built like any other, left out or not, in any place of the batch.
  const share = (c: Case, line: number): void => Object.assign(c.input.lines[line], { share: "0", quickFee: "0", payoutTip: "0" });
  goodOf(changed("quick-landed-1", "the share 0", (c) => share(c, 0)));
  goodOf(changed("quick-landed-32", "the share 0 in the first and the last line", (c) => [0, 31].forEach((line) => share(c, line))));
  goodOf(changed("quick-landed-32", "the share 0 in every line", (c) => c.input.lines.forEach((_: Fields, line: number) => share(c, line))));
  // The bytes of such a line hold 12 zero bytes where the share stands.
  const zeroShare = changed("quick-landed-1", "the share 0", (c) => share(c, 0));
  assert.ok(isZero(fromHex((workOut(zeroShare.label, zeroShare.input) as Fields).bytes).subarray(352 + 66, 352 + 78)), "the share of the line in the event data");
});

test("a share of 0 is lifted in QuickLanded alone: a line, a tag, all lines, a batch message and payExit go on refusing it, and every other rule for a line still stops a QuickLanded", () => {
  const line = { ...plain("quick-landed-1").input.lines[0], share: "0", quickFee: "0", payoutTip: "0" };
  assert.deepEqual(workOut("0x0302", line), { refused: "share-zero" });
  assert.deepEqual(workOut("0x0303", { lines: [line] }), { refused: "share-zero" });
  const { withdrawalTag, ...tag } = line;
  assert.deepEqual(workOut("0x0301", { ...tag, oneTimeKey: withdrawalTag }), { refused: "share-zero" });
  const batch = firstGood("0x0502", false);
  assert.deepEqual(workOut("0x0502", { ...batch.input, lines: [line] }), { refused: "share-zero" });
  const exit = changed("pay-exit-slow-debt", "the share 0", (c) => Object.assign(c.input, { share: "0", quickFee: "0", payoutTip: "0" }));
  assert.equal(stopOf(exit), noGoodBytes("share-zero"));
  // In QuickLanded: fees above the share, also above a share of 0, and more than two significant digits.
  const inLine = (what: string, values: Fields, line = 0): Case => changed("quick-landed-32", what, (c) => Object.assign(c.input.lines[line], values));
  assert.equal(stopOf(inLine("a tip above the share 0", { share: "0", quickFee: "0", payoutTip: "1" })), noGoodBytes("fee-above-share"));
  assert.equal(stopOf(inLine("a quick fee above the share 0", { share: "0", quickFee: "1", payoutTip: "0" }, 31)), noGoodBytes("fee-above-share"));
  assert.equal(stopOf(inLine("fees above the share", { share: "100", quickFee: "60", payoutTip: "41" })), noGoodBytes("fee-above-share"));
  assert.equal(stopOf(inLine("fees equal to the share", { share: "100", quickFee: "60", payoutTip: "40" })), undefined);
  assert.equal(stopOf(inLine("a quick fee of three digits", { quickFee: "1230" }, 17)), noGoodBytes("digits"));
  assert.equal(stopOf(inLine("a tip of three digits", { payoutTip: "101" }, 31)), noGoodBytes("digits"));
  assert.equal(stopOf(inLine("a share above 12 bytes", { share: String(2n ** 96n) })), noGoodBytes("amount"));
  assert.equal(stopOf(inLine("a marker of 31 bytes", { marker: "0x" + "11".repeat(31) })), noGoodBytes("length"));
  assert.equal(stopOf(inLine("an unknown field", { colour: "1" })), "unknown field colour in lines");
  assert.equal(stopOf(changed("quick-landed-32", "a line without its share", (c) => delete c.input.lines[5].share)), "field share is missing in lines");
});

test("a changed byte of one of the seven events is a fault where ADR-119 fixes the byte and does not take its new value: every offset of every good case, and ten bytes of the keys", () => {
  // Seat 0, the two keys of seat 1, a seat in the middle and the last seat.
  const keyBytes = [128, 167, 168, 199, 200, 240, 847, 1496, 1536, 1567];
  const cases = good119();
  for (const name of sevenNames) assert.ok(cases.some((c) => c.label === name), name);
  for (const base of cases) {
    const goodBytes = eventData119(base.label, base.input);
    for (let at = 0; at < goodBytes.length; at++) {
      if (inKeys(base, at) && !keyBytes.includes(at)) continue;
      const c = changed(base.id, `byte ${at} changed`, changedByte(at));
      const faulty = withByte(goodBytes, at, 0x01);
      const reason = table119(base.label, faulty);
      if (rowAt119(base, at) === undefined && !inKeys(base, at)) assert.equal(stopOf(c), noPaddingByte, c.id);
      else if (goodBytes[at] === 0x01) assert.equal(stopOf(c), sameValue, c.id);
      else if (reason === undefined) assert.equal(stopOf(c), noRefusalNamed, c.id);
      else {
        const worked = workOut(c.label, c.input) as Fields;
        assert.equal(worked.refused, reason, c.id);
        assert.ok(worked.bytes === hex(faulty), `${c.id}: the bytes with the fault`);
        assert.deepEqual(Object.keys(worked), ["bytes", "refused"], c.id);
      }
    }
  }
  // Each stop and each reason of the table is met on the way, by hand.
  const met = (id: string, at: number, value = "0x01"): string | undefined => {
    const c = changed(id, `byte ${at} changed to ${value}`, changedByte(at, value));
    return stopOf(c) ?? `refused: ${(workOut(c.label, c.input) as Fields).refused}`;
  };
  // A restart number, a line ID, the label of a record, a request number and two start times.
  assert.deepEqual(
    [met("quick-landed-1", 24), met("quick-landed-1", 352), met("paid-quick", 0), met("forced-revealed", 64), met("request-reopened", 24), met("validator-change-scheduled", 88), met("closing-started", 24)],
    Array.from({ length: 7 }, () => noPaddingByte),
  );
  // Route 1 again, another route, a bit of the map for the one line, and its own kind.
  assert.deepEqual([met("paid-quick", 95), met("paid-quick", 95, "0x02"), met("quick-landed-1", 319), met("forced-revealed", 68)], [sameValue, noRefusalNamed, noRefusalNamed, sameValue]);
  assert.deepEqual(
    [met("quick-landed-1", 0), met("quick-landed-1", 159), met("quick-landed-1", 316), met("quick-landed-1", 319, "0x02"), met("quick-landed-31", 316, "0x80"), met("quick-landed-1", 320), met("quick-landed-1", 351), met("quick-landed-1", 514)],
    ["refused: padding", "refused: padding", "refused: line-count", "refused: line-count", "refused: line-count", "refused: length", "refused: length", "refused: padding"],
  );
  assert.deepEqual(
    [met("paid-quick", 94), met("paid-quick", 95, "0x00"), met("paid-quick", 95, "0x07"), met("forced-revealed", 31), met("forced-revealed", 63), met("forced-revealed", 68, "0x02"), met("exit-revealed", 68), met("exit-revealed", 319), met("request-reopened", 55), met("closing-started", 23)],
    ["refused: padding", "refused: unknown-code", "refused: unknown-code", "refused: padding", "refused: length", "refused: unknown-code", "refused: unknown-code", "refused: padding", "refused: padding", "refused: padding"],
  );
  // The set hash and the keys under it: one bit of a byte, whatever it holds.
  const change = plain("validator-change-scheduled");
  const ofChange = eventData119(change.label, change.input);
  const otherBit = (at: number): string => "0x" + (ofChange[at] ^ 0x01).toString(16).padStart(2, "0");
  assert.deepEqual(
    [0, 31, 128, 1567].map((at) => met(change.id, at, otherBit(at))),
    Array.from({ length: 4 }, () => "refused: set-hash"),
  );
  assert.deepEqual([met(change.id, 63), met(change.id, 87), met(change.id, 126), met(change.id, 127)], ["refused: padding", "refused: padding", "refused: length", "refused: length"]);
  // The length of the lines as another multiple of 162: no line, 129 lines, and 33 in a batch of 32.
  assert.deepEqual([met("quick-landed-1", 351, "0x00"), met("quick-landed-1", 350, "0x51"), met("quick-landed-32", 351, "0xe2"), met("quick-landed-32", 350, "0x00")], [anotherMultiple, anotherMultiple, anotherMultiple, "refused: length"]);
});

test("missing and added bytes of one of the seven events are always a wrong length, with the bytes that are left", () => {
  for (const base of [...good119(), batchOf(2), batchOf(16)]) {
    const goodBytes = eventData119(base.label, base.input);
    const faults: Fields[] = [
      { extraBytes: "0x00" },
      { extraBytes: "0x0000" },
      { extraBytes: bytes32("00") },
      { extraBytes: bytes32("ee") },
      // For QuickLanded 162 bytes more or less are a line.
      { extraBytes: "0x" + "00".repeat(162) },
      { missingBytes: "1" },
      { missingBytes: "2" },
      { missingBytes: "32" },
      ...(goodBytes.length > 192 ? [{ missingBytes: "162" }, { missingBytes: "192" }] : []),
      { missingBytes: String(goodBytes.length) },
    ];
    for (const fault of faults) {
      const c = { id: `${base.id}, ${JSON.stringify(fault)}`, label: base.label, input: { ...base.input, ...fault } };
      const worked = workOut(c.label, c.input) as Fields;
      assert.equal(worked.refused, "length", c.id);
      assert.ok(worked.bytes === hex(withFault(goodBytes, c.input)), `${c.id}: the bytes with the fault`);
      assert.deepEqual(Object.keys(worked), ["bytes", "refused"], c.id);
    }
  }
});

test("an input of QuickLanded with a map bit for a line that the batch does not have stops the program, and every line that it has is worked out", () => {
  for (const [n] of lengths119) {
    for (let bit = 0; bit < 32; bit++) {
      const c = batchOf(n, mapOf(2 ** bit));
      if (bit < n) goodOf(c);
      else assert.equal(stopOf(c), ruledOut("leftOut"), c.id);
    }
    goodOf(batchOf(n, mapOf(2 ** n - 1)));
    if (n < 32) assert.equal(stopOf(batchOf(n, mapOf(2 ** n - 1 + 2 ** n))), ruledOut("leftOut"), `${n} lines: bit ${n} beside all ${n}`);
  }
  assert.equal(stopOf(batchOf(1, "0x00000002")), ruledOut("leftOut"));
  assert.equal(stopOf(batchOf(31, "0x80000000")), ruledOut("leftOut"));
  assert.equal(stopOf(batchOf(31, "0xffffffff")), ruledOut("leftOut"));
  // No line has no bit, and of 33 lines each bit is one of the first 32.
  assert.equal(stopOf(batchOf(0, "0x00000001")), ruledOut("leftOut"));
  assert.equal((workOut("QuickLanded", batchOf(33, "0xffffffff").input) as Fields).refused, "line-count");
  assert.equal(stopOf(batchOf(1, "0x000001")), noGoodBytes("length"));
  assert.equal(stopOf(changed("quick-landed-1", "a map in decimal", (c) => (c.input.leftOut = "1"))), "leftOut in input is not lower-case hex");
});

test("a case of one of the seven events stops without any one of its fields, with an unknown field, with a value that has not the bytes of its field, and with a record or a set that gives no good bytes", () => {
  for (const base of [...oneOfEach119(), plain("validator-change-scheduled-empty-seat"), plain("quick-landed-31")]) {
    assert.equal(stopOf(base), undefined, base.id);
    for (const name of Object.keys(base.input)) {
      assert.equal(stopOf(changed(base.id, `without ${name}`, (c) => delete c.input[name])), `field ${name} is missing in input`, `${base.id} without ${name}`);
    }
    assert.equal(stopOf(changed(base.id, "unknown field", (c) => colour(c.input))), "unknown field colour in input", base.id);
    assert.equal(stopOf(changed(base.id, "the topic given", (c) => (c.input.topic = bytes32("01")))), "unknown field topic in input", base.id);
    assert.equal(stopOf(changed(base.id, "a length of the record", (c) => (c.input.recordLength = "202"))), `recordLength stands in a case of ${base.label}`, base.id);
    assert.equal(stopOf(changed(base.id, "two faults", (c) => Object.assign(c.input, { extraBytes: "0xff", missingBytes: "1" }))), twoFaults, base.id);
    assert.equal(stopOf(changed(base.id, "the byte behind the last", changedByte(eventData119(base.label, base.input).length))), "offset in changedByte is outside the data", base.id);
  }
  const stopsWith = (id: string, what: string, change: (input: Fields) => void, message: string): void =>
    assert.equal(stopOf(changed(id, what, (c) => change(c.input))), message, `${id}, ${what}`);
  const above8 = String(2n ** 64n);
  const above12 = String(2n ** 96n);
  // QuickLanded: its numbers, its hash, its address, and a list of lines that is none.
  for (const name of ["restartNumber", "batchNumber", "taggingBlockNumber", "landingTime", "quickNumber"]) stopsWith("quick-landed-1", `${name} 2^64`, (input) => (input[name] = above8), `${name} in input does not fit 8 bytes`);
  stopsWith("quick-landed-1", "a landing part of 2^16", (input) => (input.landingPart = "65536"), "landingPart in input does not fit 2 bytes");
  stopsWith("quick-landed-1", "a hash of 31 bytes", (input) => (input.taggingBlockHash = input.taggingBlockHash.slice(0, -2)), noGoodBytes("length"));
  stopsWith("quick-landed-1", "a lander of 21 bytes", (input) => (input.lander += "00"), noGoodBytes("length"));
  stopsWith("quick-landed-1", "lines as hex", (input) => (input.lines = "0x"), "lines is not a list");
  stopsWith("quick-landed-1", "lines as an object", (input) => (input.lines = { 0: input.lines[0] }), "lines is not a list");
  stopsWith("quick-landed-1", "a line that is a list", (input) => (input.lines = [[]]), "lines is not an object");
  stopsWith("quick-landed-1", "the number of lines given", (input) => (input.numberOfLines = "1"), "unknown field numberOfLines in input");
  // A batch without a line or of more than 32 has no fault field: its list is the change.
  for (const [n, fault] of [[0, { missingBytes: "1" }], [0, { extraBytes: "0x00" }], [33, { changedByte: { offset: "0", value: "0x01" } }], [40, { missingBytes: "1" }]] as [number, Fields][]) {
    const c = batchOf(n);
    Object.assign(c.input, fault);
    assert.equal(stopOf(c), `${Object.keys(fault)[0]} stands in a case of QuickLanded without 1 to 32 lines`, `${n} lines with ${Object.keys(fault)[0]}`);
  }
  // Paid: a route that does not exist, and an amount above its 12 bytes.
  for (const route of ["0", "7", "255"]) stopsWith("paid-quick", `route ${route}`, (input) => (input.route = route), ruledOut("route"));
  stopsWith("paid-quick", "route 256", (input) => (input.route = "256"), "route in input does not fit 1 bytes");
  for (const name of ["amountSent", "quickFee", "tip", "landerPart", "amountOwed"]) stopsWith("paid-quick", `${name} 2^96`, (input) => (input[name] = above12), `${name} in input does not fit 12 bytes`);
  stopsWith("paid-quick", "a line ID of 33 bytes", (input) => (input.lineId += "00"), noGoodBytes("length"));
  stopsWith("paid-quick", "a sender of 19 bytes", (input) => (input.sender = input.sender.slice(0, -2)), noGoodBytes("length"));
  stopsWith("paid-quick", "the receiver of PayoutRefused", (input) => (input.receiver = address20(1)), "unknown field receiver in input");
  // A record that its decoder refuses gives no good bytes, and so does the kind of the other event.
  for (const id of ["forced-revealed", "exit-revealed"]) {
    stopsWith(id, "a position of 2^34", (input) => (input.position = String(2n ** 34n)), noGoodBytes("position"));
    for (const kind of ["0", "3"]) stopsWith(id, `kind ${kind}`, (input) => (input.kind = kind), noGoodBytes("unknown-code"));
    stopsWith(id, "an amount above 12 bytes", (input) => (input.amount = above12), noGoodBytes("amount"));
    stopsWith(id, "a marker of 31 bytes", (input) => (input.marker = input.marker.slice(0, -2)), noGoodBytes("length"));
    goodOf(changed(id, "the highest position", (c) => (c.input.position = String(2n ** 34n - 1n))));
  }
  stopsWith("forced-revealed", "the kind of a claim", (input) => (input.kind = "2"), "kind in input is not 1 for ForcedRevealed");
  stopsWith("exit-revealed", "the kind of a request", (input) => (input.kind = "1"), "kind in input is not 2 for ExitRevealed");
  // The same record under the other name stops as well.
  assert.equal(stopOf({ ...plain("forced-revealed"), label: "ExitRevealed" }), "kind in input is not 2 for ExitRevealed");
  assert.equal(stopOf({ ...plain("exit-revealed"), label: "ForcedRevealed" }), "kind in input is not 1 for ForcedRevealed");
  // RequestReopened and ClosingStarted: numbers above their 8 bytes.
  for (const name of ["requestNumber", "place"]) stopsWith("request-reopened", `${name} 2^64`, (input) => (input[name] = above8), `${name} in input does not fit 8 bytes`);
  stopsWith("closing-started", "a start time of 2^64", (input) => (input.startTime = above8), "startTime in input does not fit 8 bytes");
  stopsWith("closing-started", "a start time in hex", (input) => (input.startTime = "0x6b2c"), "startTime in input is not a whole number in decimal text");
  // ValidatorChangeScheduled gives no set hash, has 20 seats, and a seat with one zero key gives no good bytes.
  const change = "validator-change-scheduled";
  stopsWith(change, "the set hash given", (input) => (input.setHash = bytes32("01")), "unknown field setHash in input");
  stopsWith(change, "the keys given", (input) => (input.keys = "0x"), "unknown field keys in input");
  stopsWith(change, "19 seats", (input) => input.seats.pop(), "seats does not have 20 entries");
  stopsWith(change, "21 seats", (input) => input.seats.push(input.seats[0]), "seats does not have 20 entries");
  stopsWith(change, "a start time of 2^64", (input) => (input.startTime = above8), "startTime in input does not fit 8 bytes");
  for (const seat of [0, 7, 19]) {
    stopsWith(change, `seat ${seat} with a zero SLH-DSA key`, (input) => (input.seats[seat].slhDsaKey = bytes32("00")), noGoodBytes("seat-keys"));
    stopsWith(change, `seat ${seat} with a zero leanSPHINCS key`, (input) => (input.seats[seat].leanSphincsKey = "0x" + "00".repeat(40)), noGoodBytes("seat-keys"));
    goodOf(changed(change, `seat ${seat} empty`, (c) => Object.assign(c.input.seats[seat], { leanSphincsKey: "0x" + "00".repeat(40), slhDsaKey: bytes32("00") })));
  }
  stopsWith(change, "a key of 39 bytes", (input) => (input.seats[4].leanSphincsKey = input.seats[4].leanSphincsKey.slice(0, -2)), noGoodBytes("length"));
  stopsWith(change, "an unknown field in a seat", (input) => colour(input.seats[4]), "unknown field colour in seats");
  // Fewer than 14 filled seats and one key in two seats are the contract's business alone.
  goodOf(changed(change, "20 empty seats", (c) => c.input.seats.forEach((seat: Fields) => Object.assign(seat, { leanSphincsKey: "0x" + "00".repeat(40), slhDsaKey: bytes32("00") }))));
  goodOf(changed(change, "the keys of seat 0 in seat 1 too", (c) => (c.input.seats[1] = structuredClone(c.input.seats[0]))));
});

test("the set hash of ValidatorChangeScheduled covers its label and every key: another key in any seat gives another set hash, and the start time changes its own 8 bytes alone", () => {
  const base = plain("validator-change-scheduled");
  const bytes = fromHex((workOut(base.label, base.input) as Fields).bytes);
  assert.ok(hex(bytes.subarray(0, 32)) === hex(keccak256(joined(fromHex("0x0503"), bytes.subarray(128, 1568)))), "the set hash is Keccak-256 of the label and bytes 128 to 1,567");
  const differing = (c: Case): number[] => {
    const other = fromHex((workOut(c.label, c.input) as Fields).bytes);
    assert.ok(hex(other) === hex(eventData119(c.label, c.input)), `${c.id}: bytes`);
    return [...bytes.keys()].filter((at) => bytes[at] !== other[at]);
  };
  for (const seat of [0, 1, 19]) {
    // Section 9: a seat has 72 bytes, the leanSPHINCS key of 40 first.
    const lean = differing(changed(base.id, `another leanSPHINCS key in seat ${seat}`, (c) => (c.input.seats[seat].leanSphincsKey = otherLastDigit(c.input.seats[seat].leanSphincsKey))));
    assert.ok(lean.some((at) => at < 32) && lean.includes(128 + 72 * seat + 39) && lean.every((at) => at < 32 || at === 128 + 72 * seat + 39), `seat ${seat}: the set hash and the last byte of the leanSPHINCS key differ`);
    const slh = differing(changed(base.id, `another SLH-DSA key in seat ${seat}`, (c) => (c.input.seats[seat].slhDsaKey = otherLastDigit(c.input.seats[seat].slhDsaKey))));
    assert.ok(slh.some((at) => at < 32) && slh.includes(128 + 72 * seat + 71) && slh.every((at) => at < 32 || at === 128 + 72 * seat + 71), `seat ${seat}: the set hash and the last byte of the SLH-DSA key differ`);
  }
  const later = differing(changed(base.id, "start time one more", (c) => (c.input.startTime = oneMore(c.input.startTime))));
  assert.ok(later.length > 0 && later.every((at) => at >= 88 && at < 96), "the start time stands in bytes 88 to 95");
});

test("ForcedRevealed and ExitRevealed have one layout and two topics, and each value of Paid stands in its own word", (t) => {
  const [forced, exit] = [plain("forced-revealed"), plain("exit-revealed")];
  const asClaim = { id: "the record of forced-revealed as a claim", label: "ExitRevealed", input: { ...forced.input, kind: "2" } };
  const worked = workedOut(t, [forced, asClaim, exit]);
  const [first, second] = worked.map((c) => fromHex(c.bytes!));
  assert.deepEqual([...first.keys()].filter((at) => first[at] !== second[at]), [68], "the two differ in the kind at byte 68 alone");
  assert.ok(worked[0].topic !== worked[1].topic && worked[1].topic === worked[2].topic, "ExitRevealed has its own topic");
  // Paid: a value that is changed moves the bytes of its own word, and of no other.
  const base = plain("paid-quick");
  const bytes = fromHex((workOut(base.label, base.input) as Fields).bytes);
  const order = ["lineId", "marker", "route", "amountSent", "quickFee", "tip", "sender", "landerPart", "amountOwed"];
  assert.deepEqual(Object.keys(base.input).sort(), [...order].sort());
  for (const [i, name] of order.entries()) {
    const c = changed(base.id, `another ${name}`, (other) => (other.input[name] = name === "route" ? "2" : base.input[name].startsWith("0x") ? otherLastDigit(base.input[name]) : oneMore(base.input[name])));
    const other = fromHex((workOut(c.label, c.input) as Fields).bytes);
    const differing = [...bytes.keys()].filter((at) => bytes[at] !== other[at]);
    assert.ok(differing.length > 0 && differing.every((at) => at >= 32 * i && at < 32 * i + 32), `${name} stands in word ${i}`);
  }
});

// ---- The eleven events of ADR-122: DataPosted, RootFinished, QuickRejected, PaymentFailed,
// Sealed, KeyTakenOver, VoteEnded, ExitOpened, PayAddressSet, ListCreated and ListUpdated. What
// the test expects is typed from points 1 to 3 of ADR-122 and from section 9 of ADR-101, apart
// from the program's table.

const texts122: Record<string, string> = {
  DataPosted: "DataPosted(address,uint64,bytes32[])",
  RootFinished: "RootFinished(bytes32,uint64)",
  QuickRejected: "QuickRejected(uint64)",
  PaymentFailed: "PaymentFailed(bytes32,address)",
  Sealed: "Sealed(bytes32,uint64)",
  KeyTakenOver: "KeyTakenOver(bytes32,address)",
  VoteEnded: "VoteEnded(uint64,uint8)",
  ExitOpened: "ExitOpened(bytes32,uint64)",
  PayAddressSet: "PayAddressSet(bytes32,address,uint64)",
  ListCreated: "ListCreated(uint64,bytes32,bytes)",
  ListUpdated: "ListUpdated(bytes32,bytes)",
};
// Point 1: the bytes of the event data of the eight events that have one length.
const dataOf122: Record<string, number> = { RootFinished: 64, QuickRejected: 32, PaymentFailed: 64, Sealed: 64, KeyTakenOver: 64, VoteEnded: 64, ExitOpened: 64, PayAddressSet: 96 };
const listNames = ["ListCreated", "ListUpdated"];
// Point 1: p = (32 - bytes mod 32) mod 32 zero bytes fill the last word behind a bytes value.
const fill122 = (bytes: number): number => (32 - (bytes % 32)) % 32;
// With n hashes 128 + 32 x n bytes. With n addresses 128 + 20 x n + p. A message of k additions
// and removals together has m = 116 + 20 x k bytes, and the event data 96 + m + p.
const postedData = (n: number): number => 128 + 32 * n;
const createdData = (n: number): number => 128 + 20 * n + fill122(20 * n);
const messageBytes = (k: number): number => 116 + 20 * k;
const updatedData = (k: number): number => 96 + messageBytes(k) + fill122(messageBytes(k));
// The same by hand: the hashes and the bytes of the data, and for the lists the addresses, p and
// the bytes of the data. Nine lists in a row meet every p that 20 bytes for each address can give.
const posted122: [n: number, data: number][] = [[0, 128], [1, 160], [2, 192], [6, 320], [7, 352], [100, 3328]];
const created122: [n: number, p: number, data: number][] = [[1, 12, 160], [2, 24, 192], [3, 4, 192], [4, 16, 224], [5, 28, 256], [6, 8, 256], [7, 20, 288], [8, 0, 288], [9, 12, 320], [127, 20, 2688]];
const updated122: [k: number, p: number, data: number][] = [[1, 24, 256], [2, 4, 256], [3, 16, 288], [4, 28, 320], [5, 8, 320], [6, 20, 352], [7, 0, 352], [8, 12, 384], [9, 24, 416]];

// The last bytes of a number of 32 bytes.
const tail = (value: string | number, bytes: number): Uint8Array => word(value).subarray(32 - bytes);
const addressBytes = (list: Fields[]): Uint8Array => joined(...list.map((entry) => fromHex(entry.address)));
// Section 9 of ADR-101: the update 0x050e. Label, interface version, chain ID (32), list contract
// (20), update number, file date and day made (8 each), the state hash before (32), the numbers
// of additions and of removals (2 each), the additions and the removals.
function message050e(input: Fields): Uint8Array {
  return joined(
    fromHex("0x050e"),
    fromHex(input.interfaceVersion),
    word(input.chainId),
    fromHex(input.listContract),
    tail(input.updateNumber, 8),
    tail(input.fileDate, 8),
    tail(input.dayMade, 8),
    fromHex(input.stateHashBefore),
    tail(input.additions.length, 2),
    tail(input.removals.length, 2),
    addressBytes(input.additions),
    addressBytes(input.removals),
  );
}

// Point 1: the event data of a case, from the fields of its input. Point 2: the state hash of
// ListCreated is Keccak-256 of the label 0x050D and the addresses, and that of ListUpdated is
// Keccak-256 of the message. An address is taken with the bytes that it has.
function eventData122(label: string, input: Fields): Uint8Array {
  if (label === "DataPosted") {
    const hashes: Uint8Array[] = input.blobs.map((blob: Fields) => fromHex(blob.versionedHash));
    return joined(word(input.uploader), word(input.uploadNumber), word(96), word(hashes.length), ...hashes);
  }
  if (label === "RootFinished") return joined(fromHex(input.rootHash), word(input.rootHeight));
  if (label === "QuickRejected") return word(input.quickNumber);
  if (label === "PaymentFailed") return joined(fromHex(input.lineId), word(input.receiver));
  if (label === "Sealed") return joined(fromHex(input.seal), word(input.time));
  if (label === "KeyTakenOver") return joined(fromHex(input.marker), word(input.sender));
  if (label === "VoteEnded") return joined(word(input.actionNumber), word(input.voteResult));
  if (label === "ExitOpened") return joined(fromHex(input.rootHash), word(input.time));
  if (label === "PayAddressSet") return joined(fromHex(input.slhDsaKey), word(input.payAddress), word(input.messageNumber));
  if (label === "ListCreated") {
    const list = addressBytes(input.addresses);
    return joined(word(input.fileDate), keccak256(joined(fromHex("0x050d"), list)), word(96), word(list.length), list, new Uint8Array(fill122(list.length)));
  }
  assert.equal(label, "ListUpdated");
  const message = message050e(input);
  return joined(keccak256(message), word(64), word(message.length), message, new Uint8Array(fill122(message.length)));
}

// Point 3: the rows of the table, apart from the length of the whole, in the form of the rows of
// ADR-118 above. `wrong` holds a value for the first and one for the last byte of a row.
const is = (number: number): ((value: bigint) => boolean) => (value) => value === BigInt(number);
const rows122: Record<string, Row118[]> = {
  RootFinished: [zero118(32, 55)],
  QuickRejected: [zero118(0, 23)],
  PaymentFailed: [zero118(32, 43)],
  Sealed: [zero118(32, 55)],
  KeyTakenOver: [zero118(32, 43)],
  VoteEnded: [zero118(0, 23), zero118(32, 62), { from: 63, to: 63, reason: "unknown-code", holds: (value) => value >= 1n && value <= 3n, wrong: [0x00, 0x04] }],
  ExitOpened: [zero118(32, 55)],
  PayAddressSet: [zero118(32, 43), zero118(64, 87)],
};
const rowsOfPosted = (n: number): Row118[] => [
  zero118(0, 11),
  zero118(32, 55),
  { from: 64, to: 95, reason: "padding", holds: is(96), wrong: [0x01, 0x61] },
  { from: 96, to: 127, reason: "length", holds: is(n), wrong: [0x01, n + 1] },
];
// The state hash of n addresses: Keccak-256 of the label 0x050D and bytes 128 to 127 + 20 x n.
const createdHashHolds = (n: number) => (_: bigint, bytes: Uint8Array): boolean => hex(bytes.subarray(32, 64)) === hex(keccak256(joined(fromHex("0x050d"), bytes.subarray(128, 128 + 20 * n))));
const rowsOfCreated = (n: number): Row118[] => [
  zero118(0, 23),
  { from: 32, to: 63, reason: "state-hash", holds: createdHashHolds(n), wrong: [0x01, 0xff] },
  { from: 64, to: 95, reason: "padding", holds: is(96), wrong: [0x01, 0x61] },
  { from: 96, to: 127, reason: "length", holds: is(20 * n), wrong: [0x01, (20 * n + 1) % 256] },
  ...(fill122(20 * n) === 0 ? [] : [zero118(128 + 20 * n, createdData(n) - 1)]),
];
// The state hash of a message of m bytes: Keccak-256 of bytes 96 to 95 + m.
const updatedHashHolds = (k: number) => (_: bigint, bytes: Uint8Array): boolean => hex(bytes.subarray(0, 32)) === hex(keccak256(bytes.subarray(96, 96 + messageBytes(k))));
const rowsOfUpdated = (k: number): Row118[] => [
  { from: 0, to: 31, reason: "state-hash", holds: updatedHashHolds(k), wrong: [0x01, 0xff] },
  { from: 32, to: 63, reason: "padding", holds: is(64), wrong: [0x01, 0x41] },
  { from: 64, to: 95, reason: "length", holds: is(messageBytes(k)), wrong: [0x01, (messageBytes(k) + 1) % 256] },
  ...(fill122(messageBytes(k)) === 0 ? [] : [zero118(96 + messageBytes(k), updatedData(k) - 1)]),
];
const addressesOf = (c: Case): number => (c.label === "ListCreated" ? c.input.addresses.length : c.input.additions.length + c.input.removals.length);
const rowsOf122 = (c: Case): Row118[] =>
  c.label === "DataPosted" ? rowsOfPosted(c.input.blobs.length) : c.label === "ListCreated" ? rowsOfCreated(addressesOf(c)) : c.label === "ListUpdated" ? rowsOfUpdated(addressesOf(c)) : rows122[c.label];
const rowAt122 = (c: Case, at: number): Row118 | undefined => rowsOf122(c).find(({ from, to }) => at >= from && at <= to);
// The bytes that a state hash covers: the addresses of ListCreated and the message of ListUpdated.
const coveredFrom: Record<string, number> = { ListCreated: 128, ListUpdated: 96 };
const coveredBytes = (c: Case): number => (c.label === "ListCreated" ? 20 * addressesOf(c) : c.label === "ListUpdated" ? messageBytes(addressesOf(c)) : 0);
const isCovered = (c: Case, at: number): boolean => listNames.includes(c.label) && at >= coveredFrom[c.label] && at < coveredFrom[c.label] + coveredBytes(c);
// The length field of the two bytes values, and whether a number has the form of such a length:
// 20 x n, or 116 + 20 x k, from no address on.
const lengthAt: Record<string, number> = { ListCreated: 96, ListUpdated: 64 };
const leastLength: Record<string, bigint> = { ListCreated: 0n, ListUpdated: 116n };
const formed122 = (label: string, length: bigint): boolean => length >= leastLength[label] && (length - leastLength[label]) % 20n === 0n;
const lengthIn = (label: string, bytes: Uint8Array): bigint => BigInt(hex(bytes.subarray(lengthAt[label], lengthAt[label] + 32)));

// Point 3 as the test reads it: the reason for which the table refuses event data, or undefined
// where it takes them. DataPosted has the hashes that its length gives. In the two list events
// the length field says how many addresses there are: data that ends before it has a wrong
// length, and so has a number that is not 20 x n or 116 + 20 x k with at least one address.
function table122(label: string, bytes: Uint8Array): string | undefined {
  let rows = rows122[label];
  if (label === "DataPosted") {
    if (bytes.length < 128 || bytes.length % 32 !== 0) return "length";
    rows = rowsOfPosted((bytes.length - 128) / 32);
  } else if (listNames.includes(label)) {
    if (bytes.length < lengthAt[label] + 32) return "length";
    const length = lengthIn(label, bytes);
    if (!formed122(label, length) || length === leastLength[label]) return "length";
    const n = (length - leastLength[label]) / 20n;
    if (n > BigInt(bytes.length)) return "length";
    if (bytes.length !== (label === "ListCreated" ? createdData(Number(n)) : updatedData(Number(n)))) return "length";
    rows = label === "ListCreated" ? rowsOfCreated(Number(n)) : rowsOfUpdated(Number(n));
  } else if (bytes.length !== dataOf122[label]) return "length";
  return rows.find(({ from, to, holds = (value) => value === 0n }) => !holds(BigInt(hex(bytes.subarray(from, to + 1))), bytes))?.reason;
}

const good122 = (label?: string): Case[] => good.filter((c) => (label === undefined ? elevenNames.includes(c.label) : c.label === label)).map((c) => plain(c.id));
// One good case of each event, with one hash, one address, and one addition and one removal.
const oneOfEach122 = (): Case[] => ["data-posted-1", "root-finished", "quick-rejected", "payment-failed", "sealed", "key-taken-over", "vote-ended-carried-out", "exit-opened", "pay-address-set", "list-created-1", "list-updated-1-and-1"].map(plain);
// Cases made here: n hashes, n addresses, and a additions with r removals.
const postedOf = (n: number): Case => ({
  id: `DataPosted with ${n} hashes`,
  label: "DataPosted",
  input: { ...plain("data-posted-1").input, blobs: Array.from({ length: n }, (_, i) => ({ versionedHash: "0x01" + (i + 1).toString(16).padStart(62, "0") })) },
});
const createdOf = (n: number): Case => ({ id: `ListCreated with ${n} addresses`, label: "ListCreated", input: { ...plain("list-created-1").input, addresses: rising(0x1000, n) } });
const updatedOf = (a: number, r: number): Case => ({
  id: `ListUpdated with ${a} additions and ${r} removals`,
  label: "ListUpdated",
  input: { ...plain("list-updated-1-and-1").input, additions: rising(0x1000, a), removals: rising(0x9000, r) },
});
// The event data with the state hash of the addresses or of the message that stand in it now.
function withStateHash(c: Case, bytes: Uint8Array): Uint8Array {
  const other = Uint8Array.from(bytes);
  const covered = other.subarray(coveredFrom[c.label], coveredFrom[c.label] + coveredBytes(c));
  if (c.label === "ListCreated") other.set(keccak256(joined(fromHex("0x050d"), covered)), 32);
  else other.set(keccak256(covered), 0);
  return other;
}
const anotherLength = "changedByte in input makes the length that of another number of addresses";
const listRefused = (fault: string, label: string): string => `${fault} stands in a case of ${label} without an address or with an address that is not 20 bytes`;
const lengthsAddUp = "an address in input is not 20 bytes, and the length that follows is that of whole addresses";
const goodOf122 = (c: Case): void => {
  const worked = workOut(c.label, c.input) as Fields;
  assert.ok(worked.refused === undefined && worked.bytes === hex(eventData122(c.label, c.input)), `${c.id}: good, with the bytes of the ADR`);
  assert.ok(worked.topic === hex(keccak256(ascii(texts122[c.label]))), `${c.id}: topic`);
  assert.deepEqual(Object.keys(worked), ["bytes", "topic"], c.id);
  assert.equal(readerSays(c, fromHex(worked.bytes)), undefined, `${c.id}: the reader takes them`);
};
const address21 = "0x" + "a1".repeat(21);
const address19 = "0x" + "a1".repeat(19);

test("the test's table of ADR-122's lengths has the zero bytes that fill the last word, the lengths that the ADR gives, and in nine lists every length of the padding", () => {
  for (const [n, data] of posted122) assert.equal(postedData(n), data, `${n} hashes`);
  for (const [n, p, data] of created122) {
    assert.deepEqual([fill122(20 * n), createdData(n)], [p, data], `${n} addresses`);
    assert.ok(p >= 0 && p < 32 && (20 * n + p) % 32 === 0, `${n} addresses: p fills the last word`);
  }
  for (const [k, p, data] of updated122) {
    assert.deepEqual([fill122(messageBytes(k)), updatedData(k)], [p, data], `${k} additions and removals`);
    assert.ok(p >= 0 && p < 32 && (messageBytes(k) + p) % 32 === 0, `${k} additions and removals: p fills the last word`);
  }
  // The ADR: 160 bytes for 1 hash and 320 for 6. 160 for 1 address, 192 for 2 and 2,688 for 127.
  // 256 for one addition, for one removal and for one of each.
  assert.deepEqual([postedData(1), postedData(6), createdData(1), createdData(2), createdData(127), updatedData(1), updatedData(2)], [160, 320, 160, 192, 2688, 256, 256]);
  // 20 bytes for each address leave 0, 4, 8 and so on to 28 zero bytes, and 1 to 9 addresses meet each.
  const every = [0, 4, 8, 12, 16, 20, 24, 28];
  assert.deepEqual([...new Set(created122.slice(0, 9).map(([, p]) => p))].sort((a, b) => a - b), every);
  assert.deepEqual([...new Set(updated122.map(([, p]) => p))].sort((a, b) => a - b), every);
  assert.deepEqual([created122.slice(0, 9).map(([n]) => n), updated122.map(([k]) => k)], [[1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 6, 7, 8, 9]]);
  // Section 9: the update has 116 bytes in front of its addresses, and the first list its label alone.
  assert.deepEqual([fixedBytes["0x050e"], fixedBytes["0x050d"]], [116, 2]);
});

test("the program's table has the eleven events of ADR-122 with the length, the event text and the fixed bytes typed here, and DataPosted, ListCreated and ListUpdated with a row for any size", () => {
  const table: Fields = names;
  const check = (name: string, row: Fields, bytes: number, rows: { from: number; to: number; reason: string }[]): void => {
    assert.equal(row.bytes, bytes, name);
    assert.equal(row.event, texts122[name.split(" ")[0]], name);
    const widths = row.pieces.reduce((sum: number, piece: number | Fields) => sum + (typeof piece === "number" ? piece : piece.bytes), 0);
    assert.equal(widths, bytes, `${name}: the fields and the padding fill the length`);
    assert.deepEqual(row.fixedBytes.map(({ from, to, reason }: Fields) => [from, to, reason]), rows.map(({ from, to, reason }) => [from, to, reason]), `${name}: the fixed bytes`);
  };
  assert.deepEqual(Object.keys(texts122), elevenNames);
  for (const [name, bytes] of Object.entries(dataOf122)) check(name, table[name], bytes, rows122[name]);
  for (const name of ["DataPosted", ...listNames]) assert.ok(typeof table[name].sized.row === "function" && table[name].bytes === undefined, `${name}: a row for each size`);
  for (const [n, data] of posted122) {
    check(`DataPosted of ${n} hashes`, table.DataPosted.sized.row(n), postedData(n), rowsOfPosted(n));
    assert.equal(table.DataPosted.sized.row(n).bytes, data, `${n} hashes`);
  }
  // What a state hash covers stands in the program's table as a second row of the state hash,
  // behind the length field. The rows of the lists are made for the bytes of their bytes value.
  for (const [n, , data] of created122) {
    const rows = rowsOfCreated(n);
    check(`ListCreated of ${n} addresses`, table.ListCreated.sized.row(20 * n), createdData(n), [...rows.slice(0, 4), { from: 128, to: 127 + 20 * n, reason: "state-hash" }, ...rows.slice(4)]);
    assert.equal(table.ListCreated.sized.row(20 * n).bytes, data, `${n} addresses`);
  }
  for (const [k, , data] of updated122) {
    const rows = rowsOfUpdated(k);
    check(`ListUpdated of ${k} addresses`, table.ListUpdated.sized.row(messageBytes(k)), updatedData(k), [...rows.slice(0, 3), { from: 96, to: 95 + messageBytes(k), reason: "state-hash" }, ...rows.slice(3)]);
    assert.equal(table.ListUpdated.sized.row(messageBytes(k)).bytes, data, `${k} additions and removals`);
  }
});

test("each case of the eleven events in the files is good with the event data and the topic of ADR-122, or refused with the reason that the file names and the bytes of its good case with the one fault", () => {
  const cases = ownCases.filter((c) => elevenNames.includes(c.label));
  assert.equal(cases.length, given.cases.filter((c) => elevenNames.includes(c.label)).length);
  assert.equal(cases.length, 96);
  const reasons = new Set<string>();
  const wholeLists: string[] = [];
  for (const c of cases) {
    const from = given.cases.find((other) => other.id === c.id)!;
    if (from.refused === undefined) {
      assert.ok(c.bytes === hex(eventData122(c.label, c.input)), `${c.id}: bytes`);
      assert.ok(c.topic === hex(keccak256(ascii(texts122[c.label]))), `${c.id}: topic`);
      const expected = c.label === "DataPosted" ? postedData(c.input.blobs.length) : c.label === "ListCreated" ? createdData(addressesOf(c)) : c.label === "ListUpdated" ? updatedData(addressesOf(c)) : dataOf122[c.label];
      assert.equal(bytesOf(c.bytes!), expected, `${c.id}: length`);
      assert.equal(table122(c.label, fromHex(c.bytes!)), undefined, `${c.id}: the table takes the good bytes`);
      assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
      continue;
    }
    // The reason is read here, from the file, and never by the program.
    assert.equal(c.refused, from.refused, c.id);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "refused"], c.id);
    const base = given.cases.find((other) => other.id === from.madeFrom);
    assert.ok(base !== undefined && base.label === c.label && base.refused === undefined, `${c.id}: made from a good case of ${c.label}`);
    reasons.add(`${c.label} ${from.refused}`);
    if (!faultFields.some((name) => Object.hasOwn(c.input, name))) {
      // The README's exception: the list is the change, and the data is built whole to fit it.
      assert.ok(listNames.includes(c.label), c.id);
      const lists: Fields[] = c.label === "ListCreated" ? c.input.addresses : [...c.input.additions, ...c.input.removals];
      const lengths = lists.map((entry) => bytesOf(entry.address));
      assert.ok(lengths.length === 0 || (lengths.length === 1 && lengths[0] === 21), `${c.id}: no address, or one of 21 bytes`);
      const others = c.label === "ListCreated" ? { addresses: base.input.addresses } : { additions: base.input.additions, removals: base.input.removals };
      assert.deepEqual({ ...c.input, ...others }, base.input, c.id);
      const whole = eventData122(c.label, c.input);
      assert.ok(c.bytes === hex(whole), `${c.id}: the whole data of its list`);
      const listed = lengths.reduce((sum, bytes) => sum + bytes, c.label === "ListCreated" ? 0 : 116);
      assert.equal(whole.length, lengthAt[c.label] + 32 + listed + fill122(listed), `${c.id}: length`);
      assert.ok(lengthIn(c.label, whole) === BigInt(listed), `${c.id}: the length field`);
      assert.deepEqual([table122(c.label, whole), from.refused], ["length", "length"], c.id);
      wholeLists.push(`${c.label} ${lengths.length}`);
      continue;
    }
    assert.deepEqual(withoutFault(c.input), base.input, c.id);
    const goodBytes = eventData122(base.label, base.input);
    const faulty = withFault(goodBytes, c.input);
    assert.ok(hex(faulty) !== hex(goodBytes), `${c.id}: the fault changes the bytes`);
    assert.ok(c.bytes === hex(faulty), `${c.id}: the bytes of ${base.id} with the fault`);
    assert.equal(table122(c.label, faulty), from.refused, `${c.id}: the table of the ADR gives the reason of the file`);
    if (c.input.extraBytes !== undefined || c.input.missingBytes !== undefined) assert.equal(c.refused, "length", c.id);
  }
  // "Shared cases" of ADR-122: the good cases of each event, and a refused one for each reason of the table.
  const goodCases = cases.filter((c) => c.refused === undefined);
  for (const name of elevenNames) assert.ok(goodCases.some((c) => c.label === name), `the files have a good case of ${name}`);
  const count = (label: string, of: (input: Fields) => unknown): string[] => goodCases.filter((c) => c.label === label).map((c) => String(of(c.input))).sort();
  assert.deepEqual(count("DataPosted", (input) => input.blobs.length), ["0", "1", "6", "7"]);
  assert.deepEqual(count("VoteEnded", (input) => input.voteResult), ["1", "2", "3"]);
  assert.ok(goodCases.some((c) => c.label === "ExitOpened" && c.input.rootHash === bytes32("00")), "an ExitOpened with the hash of root 0");
  assert.deepEqual(count("ListCreated", (input) => input.addresses.length), ["1", "127", "2"]);
  assert.deepEqual(count("ListUpdated", (input) => `${input.additions.length} and ${input.removals.length}`), ["0 and 1", "1 and 0", "1 and 1"]);
  assert.deepEqual(wholeLists.sort(), ["ListCreated 0", "ListCreated 1", "ListUpdated 0", "ListUpdated 1"]);
  assert.deepEqual([...reasons].sort(), [
    "DataPosted length",
    "DataPosted padding",
    "ExitOpened length",
    "ExitOpened padding",
    "KeyTakenOver length",
    "KeyTakenOver padding",
    "ListCreated length",
    "ListCreated padding",
    "ListCreated state-hash",
    "ListUpdated length",
    "ListUpdated padding",
    "ListUpdated state-hash",
    "PayAddressSet length",
    "PayAddressSet padding",
    "PaymentFailed length",
    "PaymentFailed padding",
    "QuickRejected length",
    "QuickRejected padding",
    "RootFinished length",
    "RootFinished padding",
    "Sealed length",
    "Sealed padding",
    "VoteEnded length",
    "VoteEnded padding",
    "VoteEnded unknown-code",
  ]);
});

test("DataPosted with 0, 1, 2, 6, 7 and 100 hashes is worked out with the lengths of ADR-122, and the number of its hashes stands in bytes 96 to 127", (t) => {
  const worked = workedOut(t, posted122.map(([n]) => postedOf(n)));
  for (const [i, [n, data]] of posted122.entries()) {
    const c = worked[i];
    const bytes = fromHex(c.bytes!);
    assert.ok(c.bytes === hex(eventData122(c.label, c.input)), `${c.id}: bytes`);
    assert.equal(bytes.length, data, `${c.id}: length`);
    assert.ok(BigInt(hex(bytes.subarray(96, 128))) === BigInt(n), `${c.id}: the number of hashes`);
    // Hash i starts at 128 + 32 x i.
    for (const j of n === 0 ? [] : [0, n - 1]) assert.ok(hex(bytes.subarray(128 + 32 * j, 160 + 32 * j)) === c.input.blobs[j].versionedHash, `${c.id}: hash ${j}`);
    assert.ok(c.topic === hex(keccak256(ascii(texts122.DataPosted))), `${c.id}: topic`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
    assert.equal(readerSays(c, bytes), undefined, c.id);
    assert.equal(table122(c.label, bytes), undefined, c.id);
  }
});

test("ListCreated with 1 to 9 addresses and ListUpdated with 1 to 9 additions and removals together are worked out with the lengths of ADR-122, and meet every length of the padding", (t) => {
  // The additions and removals together: 1 to 9, as additions alone, removals alone and both.
  const updates: [a: number, r: number][] = [[1, 0], [0, 2], [2, 1], [1, 3], [5, 0], [0, 6], [3, 4], [4, 4], [8, 1]];
  assert.deepEqual(updates.map(([a, r]) => a + r), updated122.map(([k]) => k));
  const lists = created122.slice(0, 9);
  const worked = workedOut(t, [...lists.map(([n]) => createdOf(n)), ...updates.map(([a, r]) => updatedOf(a, r))]);
  for (const [i, [n, p, data]] of lists.entries()) {
    const c = worked[i];
    const bytes = fromHex(c.bytes!);
    assert.ok(c.bytes === hex(eventData122(c.label, c.input)), `${c.id}: bytes`);
    assert.equal(bytes.length, data, `${c.id}: length`);
    assert.ok(BigInt(hex(bytes.subarray(96, 128))) === BigInt(20 * n), `${c.id}: the length of the addresses`);
    // Address i starts at 128 + 20 x i, and p zero bytes end the data.
    for (const i of [0, n - 1]) assert.ok(hex(bytes.subarray(128 + 20 * i, 148 + 20 * i)) === c.input.addresses[i].address, `${c.id}: address ${i}`);
    assert.ok(isZero(bytes.subarray(128 + 20 * n)) && bytes.length - 128 - 20 * n === p, `${c.id}: ${p} zero bytes behind the addresses`);
    assert.ok(hex(bytes.subarray(32, 64)) === hex(keccak256(joined(fromHex("0x050d"), bytes.subarray(128, 128 + 20 * n)))), `${c.id}: the state hash`);
    assert.ok(c.topic === hex(keccak256(ascii(texts122.ListCreated))), `${c.id}: topic`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
    assert.equal(readerSays(c, bytes), undefined, c.id);
  }
  for (const [i, [k, p, data]] of updated122.entries()) {
    const c = worked[lists.length + i];
    const [a, r] = updates[i];
    const bytes = fromHex(c.bytes!);
    const m = 116 + 20 * k;
    assert.ok(c.bytes === hex(eventData122(c.label, c.input)), `${c.id}: bytes`);
    assert.equal(bytes.length, data, `${c.id}: length`);
    assert.ok(BigInt(hex(bytes.subarray(64, 96))) === BigInt(m), `${c.id}: the length of the message`);
    // The message starts at 96 with its label, and its counts are at 208 and 210.
    assert.ok(hex(bytes.subarray(96, 98)) === "0x050e", `${c.id}: the label of the message`);
    assert.deepEqual([bytes[208] * 256 + bytes[209], bytes[210] * 256 + bytes[211]], [a, r], `${c.id}: the counts`);
    assert.ok(isZero(bytes.subarray(96 + m)) && bytes.length - 96 - m === p, `${c.id}: ${p} zero bytes behind the message`);
    assert.ok(hex(bytes.subarray(0, 32)) === hex(keccak256(bytes.subarray(96, 96 + m))), `${c.id}: the state hash`);
    assert.ok(c.topic === hex(keccak256(ascii(texts122.ListUpdated))), `${c.id}: topic`);
    assert.deepEqual(Object.keys(c), ["id", "label", "input", "bytes", "topic"], c.id);
    assert.equal(readerSays(c, bytes), undefined, c.id);
  }
});

// ---- The reader of the eleven events alone, on bytes.

test("the reader takes the good event data of the eleven events and refuses them as length with one byte less, with one more, with a word more or less and with none", () => {
  const cases = [...good122(), ...posted122.map(([n]) => postedOf(n)), ...created122.map(([n]) => createdOf(n)), ...updated122.map(([k]) => updatedOf(k >> 1, k - (k >> 1)))];
  for (const name of elevenNames) assert.ok(cases.some((c) => c.label === name), name);
  for (const c of cases) {
    const bytes = eventData122(c.label, c.input);
    assert.equal(readerSays(c, bytes), undefined, c.id);
    assert.equal(table122(c.label, bytes), undefined, `${c.id}: the table takes the good bytes`);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 1)), "length", `${c.id}: one byte less`);
    for (const more of [0x00, 0xff]) assert.equal(readerSays(c, joined(bytes, Uint8Array.of(more))), "length", `${c.id}: one byte more`);
    assert.equal(readerSays(c, joined(bytes, new Uint8Array(32))), "length", `${c.id}: 32 zero bytes more`);
    assert.equal(readerSays(c, bytes.subarray(0, bytes.length - 32)), "length", `${c.id}: 32 bytes less`);
    assert.equal(readerSays(c, new Uint8Array(0)), "length", `${c.id}: no bytes`);
  }
  // Data that ends in or right behind the number of hashes or the length field.
  for (const [id, lengths] of [["data-posted-1", [96, 127, 128, 159]], ["list-created-1", [96, 127, 128, 148]], ["list-updated-1-and-1", [64, 95, 96, 252]]] as [string, number[]][]) {
    const c = plain(id);
    const bytes = eventData122(c.label, c.input);
    for (const length of lengths) assert.equal(readerSays(c, bytes.subarray(0, length)), "length", `${id}: ${length} bytes`);
  }
});

test("the reader refuses the first and the last byte of each row of ADR-122's table with the reason of the row, and takes the bytes beside a row", () => {
  // A list of each length of the padding has its own rows for the zero bytes behind it.
  for (const c of [...oneOfEach122(), postedOf(0), postedOf(6), plain("list-created-127"), plain("list-updated-addition"), ...created122.slice(0, 9).map(([n]) => createdOf(n)), ...updated122.map(([k]) => updatedOf(k, 0))]) {
    const bytes = eventData122(c.label, c.input);
    for (const { from, to, reason, wrong } of rowsOf122(c)) {
      const [first, last] = reason === "state-hash" ? [bytes[from] ^ 0x01, bytes[to] ^ 0x01] : wrong;
      assert.ok(bytes[from] !== first && bytes[to] !== last, `${c.id}: the row from ${from} to ${to} is tried with other values than it holds`);
      assert.equal(readerSays(c, withByte(bytes, from, first)), reason, `${c.id}: byte ${from}, the first of its row`);
      assert.equal(readerSays(c, withByte(bytes, to, last)), reason, `${c.id}: byte ${to}, the last of its row`);
      assert.deepEqual([table122(c.label, withByte(bytes, from, first)), table122(c.label, withByte(bytes, to, last))], [reason, reason], `${c.id}: the test's table on the row from ${from} to ${to}`);
      for (const at of [from - 1, to + 1]) {
        if (at < 0 || at >= bytes.length || rowAt122(c, at) !== undefined || isCovered(c, at)) continue;
        assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0xff)), undefined, `${c.id}: byte ${at}, beside the row from ${from} to ${to}`);
      }
    }
    // The first and the last byte that the state hash covers.
    if (!listNames.includes(c.label)) continue;
    for (const at of [coveredFrom[c.label], coveredFrom[c.label] + coveredBytes(c) - 1]) assert.equal(readerSays(c, withByte(bytes, at, bytes[at] ^ 0x01)), "state-hash", `${c.id}: byte ${at} under the state hash`);
  }
  // By hand: the 12 zero bytes behind one address, and the 4 behind a message of 156 bytes.
  const [created, updated] = [plain("list-created-1"), plain("list-updated-1-and-1")];
  const [ofCreated, ofUpdated] = [created, updated].map((c) => eventData122(c.label, c.input));
  assert.deepEqual([ofCreated.length, ofUpdated.length], [160, 256]);
  for (const at of [148, 159]) assert.equal(readerSays(created, withByte(ofCreated, at, 0x01)), "padding", `list-created-1: byte ${at}`);
  for (const at of [252, 255]) assert.equal(readerSays(updated, withByte(ofUpdated, at, 0x01)), "padding", `list-updated-1-and-1: byte ${at}`);
});

test("the reader refuses each byte that ADR-122's table fixes with the reason of its row, and takes any value in every other byte, in a list event together with the state hash: every byte of a good case of each event", () => {
  // By hand, the bytes outside every row and outside what a state hash covers: an address, a
  // number and a hash. A hash and a number. A number. A hash and an address. A number, with the
  // result in a row. A key, an address and a number. The file date. Nothing.
  const free: Record<string, number> = { DataPosted: 20 + 8 + 32, RootFinished: 40, QuickRejected: 8, PaymentFailed: 52, Sealed: 40, KeyTakenOver: 52, VoteEnded: 8, ExitOpened: 40, PayAddressSet: 60, ListCreated: 8, ListUpdated: 0 };
  const covered: Record<string, number> = { ListCreated: 20, ListUpdated: 156 };
  for (const c of oneOfEach122()) {
    const bytes = eventData122(c.label, c.input);
    const found = { free: 0, covered: 0 };
    for (const at of bytes.keys()) {
      // A byte of the addresses or of the message: alone it makes the state hash wrong, and
      // together with the state hash of the new bytes it is taken, whatever it holds.
      if (isCovered(c, at)) {
        found.covered += 1;
        for (const value of [0x00, 0x01, 0x80, 0xff]) {
          if (bytes[at] === value) continue;
          const faulty = withByte(bytes, at, value);
          assert.equal(readerSays(c, faulty), "state-hash", `${c.id}: byte ${at} changed to ${value}`);
          assert.equal(readerSays(c, withStateHash(c, faulty)), undefined, `${c.id}: byte ${at} changed to ${value} with the state hash`);
        }
        continue;
      }
      const row = rowAt122(c, at);
      if (row === undefined) found.free += 1;
      for (const value of [0x00, 0x01, 0x80, 0xff]) {
        if (bytes[at] === value) continue;
        const faulty = withByte(bytes, at, value);
        const expected = row === undefined ? undefined : row.holds === undefined ? "padding" : table122(c.label, faulty);
        assert.ok(row === undefined || expected !== undefined, `${c.id}: the test's table refuses byte ${at} changed to ${value}`);
        assert.equal(readerSays(c, faulty), expected, `${c.id}: byte ${at} changed to ${value}`);
      }
    }
    assert.deepEqual([found.free, found.covered], [free[c.label], covered[c.label] ?? 0], `${c.id}: the bytes outside every row, and those under the state hash`);
  }
});

test("the reader reads each number and code of ADR-122's table as the ADR has it: values chosen by hand for every such byte of a good case", () => {
  const code = "unknown-code";
  const byHand: [id: string, at: number, has: number, tries: [value: number, says: string | undefined][]][] = [
    // Where the hashes start is the number 96, which is 0x60, and one hash follows.
    ["data-posted-1", 95, 0x60, [[0x00, "padding"], [0x5f, "padding"], [0x61, "padding"], [0x80, "padding"], [0xff, "padding"]]],
    ["data-posted-1", 127, 0x01, [[0x00, "length"], [0x02, "length"], [0x06, "length"], [0xff, "length"]]],
    ["data-posted-6", 127, 0x06, [[0x00, "length"], [0x01, "length"], [0x05, "length"], [0x07, "length"]]],
    // Where the addresses start is 96, and one address has 20 bytes, which is 0x14. No address is refused.
    ["list-created-1", 95, 0x60, [[0x00, "padding"], [0x5f, "padding"], [0x61, "padding"], [0x80, "padding"]]],
    ["list-created-1", 127, 0x14, [[0x00, "length"], [0x01, "length"], [0x13, "length"], [0x15, "length"], [0x20, "length"], [0xff, "length"]]],
    // Where the message starts is 64, and one of two addresses has 156 bytes, which is 0x9c. One of 116 has no address.
    ["list-updated-1-and-1", 63, 0x40, [[0x00, "padding"], [0x3f, "padding"], [0x41, "padding"], [0x60, "padding"]]],
    ["list-updated-1-and-1", 95, 0x9c, [[0x00, "length"], [0x14, "length"], [0x28, "length"], [0x73, "length"], [0x74, "length"], [0x9b, "length"], [0x9d, "length"], [0xff, "length"]]],
    // A result: 1, 2 or 3.
    ["vote-ended-cancelled", 63, 0x02, [[0x00, code], [0x01, undefined], [0x03, undefined], [0x04, code], [0xff, code]]],
  ];
  for (const [id, at, has, tries] of byHand) {
    const c = plain(id);
    const bytes = eventData122(c.label, c.input);
    assert.ok(bytes[at] === has, `${id}: what byte ${at} of the good bytes holds`);
    for (const [value, says] of tries) assert.equal(readerSays(c, withByte(bytes, at, value)), says, `${id}: byte ${at} changed to ${value}`);
  }
  // Every value of the result.
  const ended = plain("vote-ended-carried-out");
  const ofEnded = eventData122(ended.label, ended.input);
  for (let value = 0; value < 256; value++) assert.equal(readerSays(ended, withByte(ofEnded, 63, value)), value >= 1 && value <= 3 ? undefined : code, `VoteEnded with the result ${value}`);
  // The number of hashes is the one that follows, whatever it is: no reader refuses more than 6.
  for (const n of [0, 1, 2, 6, 7, 8, 100]) {
    const c = postedOf(n);
    const bytes = eventData122(c.label, c.input);
    for (const other of [0, 1, 2, 5, 6, 7, 8, 99, 100, 101].filter((other) => other !== n)) {
      const faulty = Uint8Array.from(bytes);
      faulty.set(word(other), 96);
      assert.equal(readerSays(c, faulty), "length", `${n} hashes with the number ${other}`);
    }
    assert.equal(readerSays(c, withByte(bytes, 96, 0x01)), "length", `${n} hashes with a high byte in their number`);
  }
});

test("the reader finds the length of addresses and of message in the bytes: at least one address, a length that is not 20 x n or 116 + 20 x k is a wrong length, and the length of another list in the same data is refused", () => {
  const withLength = (c: Case, bytes: Uint8Array, length: number): Uint8Array => {
    const other = Uint8Array.from(bytes);
    other.set(word(length), lengthAt[c.label]);
    return other;
  };
  const either = (says: string | undefined, what: string): void => assert.ok(says === "length" || says === "state-hash" || says === "padding", `${what}: refused, with one of the reasons of its two faults`);
  for (let n = 0; n <= 12; n++) {
    // A list without an address is built here as the ADR lays out the others: whole, with its state hash.
    for (const [c, least] of [[createdOf(n), 0], [updatedOf(n >> 1, n - (n >> 1)), 116]] as [Case, number][]) {
      const bytes = eventData122(c.label, c.input);
      assert.equal(bytes.length, lengthAt[c.label] + 32 + least + 20 * n + fill122(least + 20 * n), `${c.id}: the whole data`);
      assert.ok(table122(c.label, bytes) === (n >= 1 ? undefined : "length"), `${c.id}: the test's table`);
      assert.equal(readerSays(c, bytes), n >= 1 ? undefined : "length", c.id);
      // A length that is not one of whole addresses, in the same data.
      for (const length of [least + 20 * n + 1, least + 20 * n - 1, least + 19 * n + 7, least + 20 * n + 10, 20 * n + 3].filter((length) => length >= 0 && (length < least || (length - least) % 20 !== 0))) {
        assert.equal(readerSays(c, withLength(c, bytes, length)), "length", `${c.id} with ${length} as the length`);
      }
      // The length of another list in the same data: the ADR leaves open which reason two faults have.
      for (const other of [0, 1, 2, 3, 9, 12, 127].filter((other) => other !== n)) either(readerSays(c, withLength(c, bytes, least + 20 * other)), `${c.id} with the length of ${other} addresses`);
    }
  }
  // An update whose length is below the 116 bytes in front of its addresses, also one that 20 divides.
  const update = plain("list-updated-addition");
  const ofUpdate = eventData122(update.label, update.input);
  for (const length of [0, 20, 96, 100, 115, 116, 117]) assert.equal(readerSays(update, withLength(update, ofUpdate, length)), "length", `a message of ${length} bytes`);
  // A length with a high byte, whatever form it has.
  for (const c of [plain("list-created-1"), update]) {
    const bytes = eventData122(c.label, c.input);
    for (const value of [0x01, 0x80, 0xff]) assert.equal(readerSays(c, withByte(bytes, lengthAt[c.label], value)), "length", `${c.id}: a high byte of ${value} in the length`);
    assert.equal(readerSays(c, withByte(bytes, lengthAt[c.label] + 30, 0xff)), "length", `${c.id}: 0xff in the second lowest byte of the length`);
  }
  // Two addresses read as three: the data has the same length, and the zero bytes behind two are no address.
  const two = createdOf(2);
  const asThree = withLength(two, eventData122(two.label, two.input), 60);
  assert.equal(asThree.length, createdData(3));
  either(readerSays(two, asThree), "two addresses with the length of three");
  assert.equal(readerSays(two, withStateHash(createdOf(3), asThree)), undefined, "two addresses and a zero address, with the state hash of the three");
});

test("what is inside addresses and message never refuses an event: addresses that do not rise, another label, another version and counts that do not fit, given to the reader as bytes with a fitting state hash", () => {
  const tried = (c: Case, bytes: Uint8Array, what: string): void => {
    assert.equal(readerSays(c, bytes), "state-hash", `${c.id}: ${what} under the old state hash`);
    assert.equal(readerSays(c, withStateHash(c, bytes)), undefined, `${c.id}: ${what} with a fitting state hash`);
    assert.equal(table122(c.label, withStateHash(c, bytes)), undefined, `${c.id}: ${what}, by the test's table`);
  };
  const withBytesAt = (bytes: Uint8Array, at: number, values: Uint8Array): Uint8Array => {
    const other = Uint8Array.from(bytes);
    other.set(values, at);
    return other;
  };
  // ListCreated: the two addresses the other way round, the same address twice, and zero addresses.
  const created = plain("list-created-2");
  const ofCreated = eventData122(created.label, created.input);
  const [first, second] = [ofCreated.slice(128, 148), ofCreated.slice(148, 168)];
  assert.ok(BigInt(hex(first)) < BigInt(hex(second)), "the good list rises");
  tried(created, withBytesAt(ofCreated, 128, joined(second, first)), "addresses that fall");
  tried(created, withBytesAt(ofCreated, 128, joined(second, second)), "one address twice");
  tried(created, withBytesAt(ofCreated, 128, new Uint8Array(40)), "two zero addresses");
  // The state hash has its label in front: the hash of the addresses alone is refused.
  const unlabelled = withBytesAt(ofCreated, 32, keccak256(ofCreated.subarray(128, 168)));
  assert.equal(readerSays(created, unlabelled), "state-hash", "the hash of the addresses without the label");
  assert.equal(readerSays(created, withBytesAt(ofCreated, 32, keccak256(joined(fromHex("0x050e"), ofCreated.subarray(128, 168))))), "state-hash", "the hash of the addresses behind the label of an update");
  // ListUpdated: section 9 has the label at offset 0 of the message, the version at 2, the update
  // number at 56, the file date at 64 and the counts at 112 and 114, which the ADR names as 208 and 210.
  const updated = plain("list-updated-1-and-1");
  const ofUpdated = eventData122(updated.label, updated.input);
  assert.ok(hex(ofUpdated.subarray(96, 100)) === "0x050e0100" && hex(ofUpdated.subarray(208, 212)) === "0x00010001", "the label, the version and the counts of the good message");
  tried(updated, withBytesAt(ofUpdated, 96, fromHex("0x050d")), "a message with the label of the first list");
  tried(updated, withBytesAt(ofUpdated, 96, fromHex("0xffff")), "a message with a label that nothing has");
  tried(updated, withBytesAt(ofUpdated, 98, fromHex("0x0101")), "a message of another version");
  tried(updated, withBytesAt(ofUpdated, 208, fromHex("0x00050007")), "counts of 5 and 7 over two addresses");
  tried(updated, withBytesAt(ofUpdated, 208, fromHex("0x00000000")), "counts of 0 and 0 over two addresses");
  tried(updated, withBytesAt(ofUpdated, 208, fromHex("0xffffffff")), "the highest counts");
  tried(updated, withBytesAt(ofUpdated, 96 + 56, new Uint8Array(8)), "an update number of 0");
  tried(updated, withBytesAt(ofUpdated, 96 + 64, tail(86401, 8)), "a file date that is not the start of a day");
  tried(updated, withBytesAt(ofUpdated, 96, new Uint8Array(156)), "a message of zero bytes");
  const twoAdditions = updatedOf(2, 0);
  const ofTwo = eventData122(twoAdditions.label, twoAdditions.input);
  tried(twoAdditions, withBytesAt(ofTwo, 212, joined(ofTwo.slice(232, 252), ofTwo.slice(212, 232))), "additions that fall");
  // The state hash is that of the message, which starts with its label: a second label in front is refused.
  const relabelled = withBytesAt(ofUpdated, 0, keccak256(joined(fromHex("0x050e"), ofUpdated.subarray(96, 252))));
  assert.equal(readerSays(updated, relabelled), "state-hash", "the hash of the message behind a second label");
  assert.equal(readerSays(updated, withBytesAt(ofUpdated, 0, keccak256(ofUpdated.subarray(98, 252)))), "state-hash", "the hash of the message without its label");
  assert.equal(readerSays(updated, withBytesAt(ofUpdated, 0, keccak256(ofUpdated.subarray(96)))), "state-hash", "the hash of the message with the zero bytes behind it");
});

// ---- The program on the eleven events: values, faults and stops, one case at a time.

test("the values that ADR-122 lists as merely not fitting together are worked out and taken by the reader", () => {
  const most8 = String(2n ** 64n - 1n);
  const tries: [id: string, what: string, change: (input: Fields) => void][] = [
    // A DataPosted with no hash, and one with more than 6.
    ["data-posted-1", "no hash", (input) => (input.blobs = [])],
    ["data-posted-6", "a seventh hash", (input) => input.blobs.push({ versionedHash: bytes32("77") })],
    ["data-posted-1", "a hash that does not start with 0x01", (input) => (input.blobs[0].versionedHash = bytes32("ff"))],
    ["data-posted-1", "a zero hash", (input) => (input.blobs[0].versionedHash = bytes32("00"))],
    ["data-posted-6", "one hash six times", (input) => (input.blobs = input.blobs.map(() => structuredClone(input.blobs[0])))],
    // A number, height, time or date of 0, and a date that is not the start of a day.
    ["data-posted-1", "an upload number of 0", (input) => (input.uploadNumber = "0")],
    ["data-posted-1", "the highest upload number", (input) => (input.uploadNumber = most8)],
    ["root-finished", "a height of 0", (input) => (input.rootHeight = "0")],
    ["root-finished", "the highest height", (input) => (input.rootHeight = most8)],
    ["quick-rejected", "a Quick number of 0", (input) => (input.quickNumber = "0")],
    ["quick-rejected", "the highest Quick number", (input) => (input.quickNumber = most8)],
    ["sealed", "a time of 0", (input) => (input.time = "0")],
    ["sealed", "the highest time", (input) => (input.time = most8)],
    ["vote-ended-carried-out", "an action number of 0", (input) => (input.actionNumber = "0")],
    ["vote-ended-vetoed", "the highest action number", (input) => (input.actionNumber = most8)],
    ["exit-opened", "a time of 0", (input) => (input.time = "0")],
    ["exit-opened", "the highest time", (input) => (input.time = most8)],
    ["pay-address-set", "a number of 0", (input) => (input.messageNumber = "0")],
    ["pay-address-set", "the highest number", (input) => (input.messageNumber = most8)],
    ["list-created-1", "a file date of 0", (input) => (input.fileDate = "0")],
    ["list-created-1", "a file date one second into a day", (input) => (input.fileDate = oneMore(input.fileDate))],
    ["list-created-2", "the highest file date", (input) => (input.fileDate = most8)],
    // A zero uploader, receiver, sender or pay address, and a zero seal, marker, line ID or key.
    ["data-posted-1", "a zero uploader", (input) => (input.uploader = address20(0))],
    ["payment-failed", "a zero receiver", (input) => (input.receiver = address20(0))],
    ["key-taken-over", "a zero sender", (input) => (input.sender = address20(0))],
    ["pay-address-set", "a zero pay address", (input) => (input.payAddress = address20(0))],
    ["sealed", "a zero seal", (input) => (input.seal = bytes32("00"))],
    ["key-taken-over", "a zero marker", (input) => (input.marker = bytes32("00"))],
    ["payment-failed", "a zero line ID", (input) => (input.lineId = bytes32("00"))],
    ["pay-address-set", "a zero key", (input) => (input.slhDsaKey = bytes32("00"))],
    ["pay-address-set", "everything zero", (input) => Object.assign(input, { slhDsaKey: bytes32("00"), payAddress: address20(0), messageNumber: "0" })],
    // A zero root hash, which ExitOpened can hold.
    ["exit-opened", "a zero root hash", (input) => (input.rootHash = bytes32("00"))],
    ["root-finished", "a zero root hash", (input) => (input.rootHash = bytes32("00"))],
    // A list with a zero address, and the three results.
    ["list-created-1", "a zero address", (input) => (input.addresses[0].address = address20(0))],
    ["vote-ended-carried-out", "the result 2", (input) => (input.voteResult = "2")],
    ["vote-ended-carried-out", "the result 3", (input) => (input.voteResult = "3")],
    ["vote-ended-vetoed", "the result 1", (input) => (input.voteResult = "1")],
  ];
  for (const [id, what, change] of tries) goodOf122(changed(id, what, (c) => change(c.input)));
  for (const c of [...good122(), ...posted122.map(([n]) => postedOf(n)), createdOf(127), updatedOf(100, 500)]) goodOf122(c);
  // Section 9: with 100 additions and 500 removals the message has 12,116 bytes.
  const large = updatedOf(100, 500);
  assert.equal(eventData122(large.label, large.input).length, 96 + 12116 + fill122(12116));
});

test("a changed byte of one of the eleven events is a fault where ADR-122 fixes the byte and does not take its new value, and a byte under a state hash always is: every offset of every good case", () => {
  const cases = good122();
  for (const name of elevenNames) assert.ok(cases.some((c) => c.label === name), name);
  for (const base of cases) {
    const goodBytes = eventData122(base.label, base.input);
    for (let at = 0; at < goodBytes.length; at++) {
      const c = changed(base.id, `byte ${at} changed`, changedByte(at));
      const faulty = withByte(goodBytes, at, 0x01);
      const reason = table122(base.label, faulty);
      const inLength = listNames.includes(base.label) && at >= lengthAt[base.label] && at < lengthAt[base.label] + 32;
      if (rowAt122(base, at) === undefined && !isCovered(base, at)) assert.equal(stopOf(c), noPaddingByte, c.id);
      else if (goodBytes[at] === 0x01) assert.equal(stopOf(c), sameValue, c.id);
      else if (inLength && formed122(base.label, lengthIn(base.label, faulty))) assert.equal(stopOf(c), anotherLength, c.id);
      else if (reason === undefined) assert.equal(stopOf(c), noRefusalNamed, c.id);
      else {
        const worked = workOut(c.label, c.input) as Fields;
        assert.equal(worked.refused, reason, c.id);
        assert.ok(worked.bytes === hex(faulty), `${c.id}: the bytes with the fault`);
        assert.deepEqual(Object.keys(worked), ["bytes", "refused"], c.id);
        if (isCovered(base, at)) assert.equal(reason, "state-hash", c.id);
      }
    }
  }
  // Each stop and each reason of the table is met on the way, by hand.
  const met = (id: string, at: number, value = "0x01"): string | undefined => {
    const c = changed(id, `byte ${at} changed to ${value}`, changedByte(at, value));
    return stopOf(c) ?? `refused: ${(workOut(c.label, c.input) as Fields).refused}`;
  };
  // An uploader, an upload number, a hash, a root hash, a height, a Quick number, a line ID, a
  // receiver, a seal, a marker, an action number, a key, a pay address and a file date.
  assert.deepEqual(
    [met("data-posted-1", 12), met("data-posted-1", 56), met("data-posted-1", 128), met("root-finished", 0), met("root-finished", 56), met("quick-rejected", 24), met("payment-failed", 0), met("payment-failed", 44), met("sealed", 31), met("key-taken-over", 0), met("vote-ended-vetoed", 24), met("pay-address-set", 0), met("pay-address-set", 44), met("list-created-1", 24)],
    Array.from({ length: 14 }, () => noPaddingByte),
  );
  // Result 1 again, another result, and the number of hashes that follows.
  assert.deepEqual([met("vote-ended-carried-out", 63), met("vote-ended-carried-out", 63, "0x02"), met("vote-ended-vetoed", 63, "0x01"), met("data-posted-1", 127), met("data-posted-6", 127, "0x06")], [sameValue, noRefusalNamed, noRefusalNamed, sameValue, sameValue]);
  assert.deepEqual(
    [met("data-posted-1", 0), met("data-posted-1", 11), met("data-posted-1", 55), met("data-posted-1", 64), met("data-posted-1", 95, "0x61"), met("root-finished", 32), met("sealed", 55), met("exit-opened", 55), met("quick-rejected", 23), met("payment-failed", 43), met("key-taken-over", 32), met("vote-ended-vetoed", 23), met("vote-ended-vetoed", 62), met("pay-address-set", 43), met("pay-address-set", 87)],
    Array.from({ length: 15 }, () => "refused: padding"),
  );
  assert.deepEqual([met("vote-ended-carried-out", 63, "0x00"), met("vote-ended-carried-out", 63, "0x04"), met("vote-ended-vetoed", 63, "0xff")], Array.from({ length: 3 }, () => "refused: unknown-code"));
  // The number of hashes of DataPosted is always a wrong length: none, one more, 6 as 7, and a high byte.
  assert.deepEqual(
    [met("data-posted-1", 127, "0x00"), met("data-posted-1", 127, "0x02"), met("data-posted-6", 127, "0x07"), met("data-posted-0", 127), met("data-posted-7", 127, "0x06"), met("data-posted-1", 96)],
    Array.from({ length: 6 }, () => "refused: length"),
  );
  // The lists: the zero bytes, where the bytes value starts, the state hash and what it covers.
  assert.deepEqual(
    [met("list-created-1", 0), met("list-created-1", 23), met("list-created-1", 64), met("list-created-1", 95, "0x61"), met("list-created-1", 148), met("list-created-1", 159), met("list-created-2", 168), met("list-created-127", 2668), met("list-created-127", 2687)],
    Array.from({ length: 9 }, () => "refused: padding"),
  );
  assert.deepEqual(
    [met("list-updated-1-and-1", 32), met("list-updated-1-and-1", 63, "0x41"), met("list-updated-1-and-1", 252), met("list-updated-1-and-1", 255), met("list-updated-addition", 232), met("list-updated-removal", 255)],
    Array.from({ length: 6 }, () => "refused: padding"),
  );
  assert.deepEqual(
    [met("list-created-1", 32), met("list-created-1", 63), met("list-created-1", 128, "0x00"), met("list-created-1", 147), met("list-created-2", 167), met("list-created-127", 2667), met("list-updated-1-and-1", 0), met("list-updated-1-and-1", 31), met("list-updated-1-and-1", 96), met("list-updated-1-and-1", 97, "0x0d"), met("list-updated-1-and-1", 99), met("list-updated-1-and-1", 209, "0x02"), met("list-updated-1-and-1", 251)],
    Array.from({ length: 13 }, () => "refused: state-hash"),
  );
  // The length of addresses and of message. A length that is not one of whole addresses is a
  // wrong length. One that is stops the program, because the state hash no longer fits either:
  // no address, two for one, one for two, a message of 116 bytes, one of 136 and one of 176.
  assert.deepEqual(
    [met("list-created-1", 127, "0x15"), met("list-created-1", 127, "0x13"), met("list-created-1", 96), met("list-created-2", 127, "0x29"), met("list-updated-1-and-1", 95, "0x9d"), met("list-updated-1-and-1", 95, "0x14"), met("list-updated-1-and-1", 95, "0x00"), met("list-updated-1-and-1", 64), met("list-updated-addition", 95, "0x87")],
    Array.from({ length: 9 }, () => "refused: length"),
  );
  assert.deepEqual(
    [met("list-created-1", 127, "0x00"), met("list-created-1", 127, "0x28"), met("list-created-2", 127, "0x14"), met("list-created-2", 127, "0x3c"), met("list-created-1", 126, "0xff"), met("list-updated-1-and-1", 95, "0x74"), met("list-updated-1-and-1", 95, "0x88"), met("list-updated-1-and-1", 95, "0xb0"), met("list-updated-addition", 95, "0x74")],
    Array.from({ length: 9 }, () => anotherLength),
  );
});

test("missing and added bytes of one of the eleven events are always a wrong length, with the bytes that are left", () => {
  for (const base of [...good122(), postedOf(2), createdOf(3), createdOf(8), updatedOf(2, 1), updatedOf(7, 0)]) {
    const goodBytes = eventData122(base.label, base.input);
    const faults: Fields[] = [
      { extraBytes: "0x00" },
      { extraBytes: "0x0000" },
      // For the lists 20 bytes more or less are an address, and for DataPosted 32 are a hash.
      { extraBytes: "0x" + "00".repeat(20) },
      { extraBytes: bytes32("00") },
      { extraBytes: bytes32("ee") },
      { missingBytes: "1" },
      { missingBytes: "2" },
      { missingBytes: "20" },
      { missingBytes: "32" },
      { missingBytes: String(goodBytes.length) },
    ];
    for (const fault of faults) {
      const c = { id: `${base.id}, ${JSON.stringify(fault)}`, label: base.label, input: { ...base.input, ...fault } };
      const worked = workOut(c.label, c.input) as Fields;
      assert.equal(worked.refused, "length", c.id);
      assert.ok(worked.bytes === hex(withFault(goodBytes, c.input)), `${c.id}: the bytes with the fault`);
      assert.deepEqual(Object.keys(worked), ["bytes", "refused"], c.id);
    }
  }
});

test("a list without an address and a list with an address that is not 20 bytes are built whole and refused as length, and the program stops where the lengths add up again or a fault field stands beside them", () => {
  const entry = (address: string): Fields => ({ address });
  const built = (c: Case): void => {
    const worked = workOut(c.label, c.input) as Fields;
    const whole = eventData122(c.label, c.input);
    assert.ok(worked.bytes === hex(whole), `${c.id}: the whole data of its list`);
    assert.equal(worked.refused, "length", c.id);
    assert.deepEqual(Object.keys(worked), ["bytes", "refused"], c.id);
    assert.equal(table122(c.label, whole), "length", `${c.id}: the test's table`);
    assert.equal(readerSays(c, whole), "length", c.id);
  };
  const lists = (label: string, what: string, addresses: Fields[], removals: Fields[] = []): Case =>
    label === "ListCreated" ? changed("list-created-1", what, (c) => (c.input.addresses = addresses)) : changed("list-updated-1-and-1", what, (c) => Object.assign(c.input, { additions: addresses, removals }));
  const [low, high] = rising(0x1000, 2);
  for (const label of listNames) {
    // No address: the length field holds 0 or 116, and the state hash is that of what is there.
    const none = lists(label, "no address", []);
    built(none);
    const ofNone = fromHex((workOut(none.label, none.input) as Fields).bytes);
    assert.equal(ofNone.length, label === "ListCreated" ? 128 : 224, `${label}: the data without an address`);
    assert.ok(hex(withStateHash(none, ofNone)) === hex(ofNone), `${label}: the state hash without an address`);
    // An address of 21 or of 19 bytes, alone and beside others of 20, and two such addresses.
    built(lists(label, "an address of 21 bytes", [entry(address21)]));
    built(lists(label, "an address of 19 bytes", [entry(address19)]));
    built(lists(label, "an address of 21 bytes behind one of 20", [low, entry(address21)]));
    built(lists(label, "an address of 1 byte in front of two of 20", [entry("0xff"), low, high]));
    // Such a list still rises, each address read as a number: one that does not gives no good bytes.
    assert.equal(stopOf(lists(label, "an address of 1 byte behind two of 20", [low, high, entry("0xff")])), noGoodBytes("order"), label);
    built(lists(label, "two addresses of 21 bytes", [entry("0x" + "a0".repeat(21)), entry(address21)]));
    // The data is built to fit the list: 21 bytes have 11 zero bytes behind them in ListCreated.
    const long = lists(label, "an address of 21 bytes", [entry(address21)]);
    const ofLong = fromHex((workOut(long.label, long.input) as Fields).bytes);
    assert.deepEqual([ofLong.length, Number(lengthIn(label, ofLong))], label === "ListCreated" ? [160, 21] : [256, 137], `${label}: the data with an address of 21 bytes`);
    // The lengths add up again: 40 bytes, no byte, and 19 beside 21.
    assert.equal(stopOf(lists(label, "an address of 40 bytes", [entry("0x" + "a1".repeat(40))])), lengthsAddUp, label);
    assert.equal(stopOf(lists(label, "an address of no byte", [entry("0x")])), lengthsAddUp, label);
    assert.equal(stopOf(lists(label, "an address of no byte beside one of 20", [entry("0x"), low])), lengthsAddUp, label);
    assert.equal(stopOf(lists(label, "addresses of 19 and of 21 bytes", [entry(address19), entry(address21)])), lengthsAddUp, label);
    assert.equal(stopOf(lists(label, "an address of 60 bytes behind one of 20", [low, entry("0x" + "a1".repeat(60))])), lengthsAddUp, label);
    // A fault field beside a list that is refused already.
    for (const fault of [{ missingBytes: "1" }, { extraBytes: "0x00" }, { changedByte: { offset: "0", value: "0x01" } }] as Fields[]) {
      const name = Object.keys(fault)[0];
      for (const addresses of [[], [entry(address21)], [low, entry(address19)]]) {
        const c = lists(label, `${addresses.length} addresses with ${name}`, addresses);
        Object.assign(c.input, fault);
        assert.equal(stopOf(c), listRefused(name, label), c.id);
      }
    }
  }
  // In ListUpdated the two lists count together: a removal alone is an address, and so is a wrong one.
  goodOf122(lists("ListUpdated", "one removal", [], [low]));
  built(lists("ListUpdated", "a removal of 21 bytes", [], [entry(address21)]));
  built(lists("ListUpdated", "a removal of 21 bytes beside an addition", [low], [entry(address21)]));
  assert.equal(stopOf(lists("ListUpdated", "an addition of 19 and a removal of 21 bytes", [entry(address19)], [entry(address21)])), lengthsAddUp);
  // The counts of such a message are those of its lists.
  const counted = fromHex((workOut("ListUpdated", lists("ListUpdated", "a removal of 21 bytes beside an addition", [low], [entry(address21)]).input) as Fields).bytes);
  assert.ok(hex(counted.subarray(208, 212)) === "0x00010001", "one addition and one removal");
  // An address of another length in any other event gives no good bytes.
  assert.equal(stopOf(changed("data-posted-1", "an uploader of 21 bytes", (c) => (c.input.uploader = address21))), noGoodBytes("length"));
  assert.equal(stopOf(changed("pay-address-set", "a pay address of 19 bytes", (c) => (c.input.payAddress = address19))), noGoodBytes("length"));
});

test("an address that is not 20 bytes is built in ListCreated and ListUpdated alone: the labels 0x050d and 0x050e go on refusing it and addresses that do not rise, and take a list without an address", () => {
  const [low, high] = rising(0x1000, 2);
  const update = { ...plain("list-updated-1-and-1").input };
  for (const address of [address21, address19, "0x", "0x" + "a1".repeat(40)]) {
    assert.deepEqual(workOut("0x050d", { addresses: [{ address }] }), { refused: "length" }, `0x050d with an address of ${bytesOf(address)} bytes`);
    assert.deepEqual(workOut("0x050d", { addresses: [low, { address }] }), { refused: "length" }, `0x050d with an address of ${bytesOf(address)} bytes behind one of 20`);
    assert.deepEqual(workOut("0x050e", { ...update, additions: [{ address }] }), { refused: "length" }, `0x050e with an addition of ${bytesOf(address)} bytes`);
    assert.deepEqual(workOut("0x050e", { ...update, removals: [{ address }] }), { refused: "length" }, `0x050e with a removal of ${bytesOf(address)} bytes`);
  }
  assert.deepEqual(workOut("0x050d", { addresses: [high, low] }), { refused: "order" });
  assert.deepEqual(workOut("0x050d", { addresses: [low, low] }), { refused: "order" });
  assert.deepEqual(workOut("0x050e", { ...update, additions: [high, low] }), { refused: "order" });
  assert.deepEqual(workOut("0x050e", { ...update, removals: [high, low] }), { refused: "order" });
  // A list without an address is read by both labels, as section 9 and the decoders have it.
  const first = workOut("0x050d", { addresses: [] }) as Fields;
  assert.ok(first.refused === undefined && first.bytes === "0x050d", "0x050d without an address");
  const empty = workOut("0x050e", { ...update, additions: [], removals: [] }) as Fields;
  assert.ok(empty.refused === undefined && bytesOf(empty.bytes) === 116, "0x050e without an address");
  // The first list and the update of the good cases are what the events hold.
  const created = plain("list-created-2");
  const list = workOut("0x050d", { addresses: created.input.addresses }) as Fields;
  assert.ok(list.bytes === hex(joined(fromHex("0x050d"), eventData122(created.label, created.input).subarray(128, 168))), "the first list of list-created-2");
  assert.ok(list.result === hex(eventData122(created.label, created.input).subarray(32, 64)), "its hash is the state hash of the event");
  const message = workOut("0x050e", update) as Fields;
  const ofUpdate = eventData122("ListUpdated", update);
  assert.ok(message.bytes === hex(ofUpdate.subarray(96, 252)) && message.result === hex(ofUpdate.subarray(0, 32)), "the update of list-updated-1-and-1 and its hash");
});

test("a case of one of the eleven events stops without any one of its fields, with an unknown field, with a value that has not the bytes of its field, with a result that is none, and with a list or a message that its label refuses", () => {
  for (const base of [...oneOfEach122(), plain("list-created-127"), plain("list-updated-addition"), plain("data-posted-0")]) {
    assert.equal(stopOf(base), undefined, base.id);
    for (const name of Object.keys(base.input)) {
      assert.equal(stopOf(changed(base.id, `without ${name}`, (c) => delete c.input[name])), `field ${name} is missing in input`, `${base.id} without ${name}`);
    }
    assert.equal(stopOf(changed(base.id, "unknown field", (c) => colour(c.input))), "unknown field colour in input", base.id);
    assert.equal(stopOf(changed(base.id, "the topic given", (c) => (c.input.topic = bytes32("01")))), "unknown field topic in input", base.id);
    assert.equal(stopOf(changed(base.id, "a length of the record", (c) => (c.input.recordLength = "202"))), `recordLength stands in a case of ${base.label}`, base.id);
    assert.equal(stopOf(changed(base.id, "two faults", (c) => Object.assign(c.input, { extraBytes: "0xff", missingBytes: "1" }))), twoFaults, base.id);
    assert.equal(stopOf(changed(base.id, "the byte behind the last", changedByte(eventData122(base.label, base.input).length))), "offset in changedByte is outside the data", base.id);
  }
  const stopsWith = (id: string, what: string, change: (input: Fields) => void, message: string): void =>
    assert.equal(stopOf(changed(id, what, (c) => change(c.input))), message, `${id}, ${what}`);
  const above8 = String(2n ** 64n);
  // Every number has 8 bytes.
  for (const [id, name] of [["data-posted-1", "uploadNumber"], ["root-finished", "rootHeight"], ["quick-rejected", "quickNumber"], ["sealed", "time"], ["vote-ended-carried-out", "actionNumber"], ["exit-opened", "time"], ["pay-address-set", "messageNumber"], ["list-created-1", "fileDate"]]) {
    stopsWith(id, `${name} 2^64`, (input) => (input[name] = above8), `${name} in input does not fit 8 bytes`);
    stopsWith(id, `${name} in hex`, (input) => (input[name] = "0x01"), `${name} in input is not a whole number in decimal text`);
  }
  // Every hash has 32 bytes and every address 20.
  for (const [id, name] of [["root-finished", "rootHash"], ["payment-failed", "lineId"], ["sealed", "seal"], ["key-taken-over", "marker"], ["exit-opened", "rootHash"], ["pay-address-set", "slhDsaKey"], ["data-posted-1", "uploader"], ["payment-failed", "receiver"], ["key-taken-over", "sender"], ["pay-address-set", "payAddress"]]) {
    stopsWith(id, `${name} one byte longer`, (input) => (input[name] += "00"), noGoodBytes("length"));
    stopsWith(id, `${name} one byte shorter`, (input) => (input[name] = input[name].slice(0, -2)), noGoodBytes("length"));
    stopsWith(id, `${name} in decimal`, (input) => (input[name] = "1"), `${name} in input is not lower-case hex`);
  }
  // DataPosted: blobs is a list of objects, each with versionedHash alone, of 32 bytes.
  stopsWith("data-posted-1", "blobs as hex", (input) => (input.blobs = "0x"), "blobs is not a list");
  stopsWith("data-posted-1", "a blob that is a list", (input) => (input.blobs = [[]]), "blobs is not an object");
  stopsWith("data-posted-1", "a blob that is its hash", (input) => (input.blobs = [input.blobs[0].versionedHash]), "blobs is not an object");
  stopsWith("data-posted-1", "an unknown field in a blob", (input) => colour(input.blobs[0]), "unknown field colour in blobs");
  stopsWith("data-posted-1", "a blob without its hash", (input) => delete input.blobs[0].versionedHash, "field versionedHash is missing in blobs");
  stopsWith("data-posted-6", "a hash of 31 bytes", (input) => (input.blobs[5].versionedHash = input.blobs[5].versionedHash.slice(0, -2)), noGoodBytes("length"));
  stopsWith("data-posted-6", "a hash of 33 bytes", (input) => (input.blobs[0].versionedHash += "00"), noGoodBytes("length"));
  stopsWith("data-posted-1", "the number of hashes given", (input) => (input.numberOfHashes = "1"), "unknown field numberOfHashes in input");
  stopsWith("data-posted-1", "the hashes under the ADR's name", (input) => (input.versionedHashes = []), "unknown field versionedHashes in input");
  // VoteEnded: a result other than 1, 2 or 3, and the name of the published key.
  for (const result of ["0", "4", "255"]) stopsWith("vote-ended-carried-out", `result ${result}`, (input) => (input.voteResult = result), ruledOut("voteResult"));
  stopsWith("vote-ended-carried-out", "result 256", (input) => (input.voteResult = "256"), "voteResult in input does not fit 1 bytes");
  stopsWith("vote-ended-carried-out", "result beside voteResult", (input) => (input.result = "1"), "unknown field result in input");
  // The names of other events for the same values.
  stopsWith("root-finished", "height for rootHeight", (input) => (input.height = "1"), "unknown field height in input");
  stopsWith("pay-address-set", "number for messageNumber", (input) => (input.number = "1"), "unknown field number in input");
  // The lists give no state hash and no bytes value, and their lists hold objects with address alone.
  for (const id of ["list-created-1", "list-updated-1-and-1"]) {
    const list = id === "list-created-1" ? "addresses" : "additions";
    stopsWith(id, "the state hash given", (input) => (input.stateHash = bytes32("01")), "unknown field stateHash in input");
    stopsWith(id, "the message given", (input) => (input.message = "0x"), "unknown field message in input");
    stopsWith(id, "the list as hex", (input) => (input[list] = "0x"), `${list} is not a list`);
    stopsWith(id, "an entry that is its address", (input) => (input[list] = [input[list][0].address]), `${list} is not an object`);
    stopsWith(id, "an unknown field in an entry", (input) => colour(input[list][0]), `unknown field colour in ${list}`);
    stopsWith(id, "an entry without its address", (input) => delete input[list][0].address, `field address is missing in ${list}`);
    stopsWith(id, "an address in capitals", (input) => (input[list][0].address = input[list][0].address.toUpperCase().replace("X", "x")), `address in ${list} is not lower-case hex`);
    stopsWith(id, "an address in decimal", (input) => (input[list][0].address = "1"), `address in ${list} is not lower-case hex`);
  }
  stopsWith("list-updated-1-and-1", "removals as hex", (input) => (input.removals = "0x"), "removals is not a list");
  stopsWith("list-updated-1-and-1", "the addresses of ListCreated", (input) => (input.addresses = []), "unknown field addresses in input");
  // Addresses in the input that do not rise give no good bytes, in each list.
  const [low, high] = rising(0x1000, 2);
  stopsWith("list-created-1", "addresses that fall", (input) => (input.addresses = [high, low]), noGoodBytes("order"));
  stopsWith("list-created-1", "one address twice", (input) => (input.addresses = [low, low]), noGoodBytes("order"));
  stopsWith("list-created-127", "the last two addresses the other way round", (input) => input.addresses.push(input.addresses.splice(125, 1)[0]), noGoodBytes("order"));
  stopsWith("list-updated-1-and-1", "additions that fall", (input) => (input.additions = [high, low]), noGoodBytes("order"));
  stopsWith("list-updated-1-and-1", "removals that fall", (input) => (input.removals = [high, low]), noGoodBytes("order"));
  stopsWith("list-updated-1-and-1", "one removal twice", (input) => (input.removals = [low, low]), noGoodBytes("order"));
  // An addition may be above a removal, and one address may stand in both lists: each list rises by itself.
  goodOf122(changed("list-updated-1-and-1", "an addition above the removal", (c) => Object.assign(c.input, { additions: [high], removals: [low] })));
  goodOf122(changed("list-updated-1-and-1", "one address added and removed", (c) => Object.assign(c.input, { additions: [low], removals: [low] })));
  // A value inside 0x050e that its label refuses or stops at.
  const update = "list-updated-1-and-1";
  stopsWith(update, "another interface version", (input) => (input.interfaceVersion = "0x0101"), noGoodBytes("version"));
  stopsWith(update, "an interface version of one byte", (input) => (input.interfaceVersion = "0x01"), noGoodBytes("length"));
  stopsWith(update, "a list contract of 21 bytes", (input) => (input.listContract += "00"), noGoodBytes("length"));
  stopsWith(update, "a state hash before of 31 bytes", (input) => (input.stateHashBefore = input.stateHashBefore.slice(0, -2)), noGoodBytes("length"));
  stopsWith(update, "an update number of 0", (input) => (input.updateNumber = "0"), ruledOut("updateNumber"));
  stopsWith(update, "a file date one second into a day", (input) => (input.fileDate = oneMore(input.fileDate)), ruledOut("fileDate"));
  stopsWith(update, "a day made one second into a day", (input) => (input.dayMade = oneMore(input.dayMade)), ruledOut("dayMade"));
  stopsWith(update, "an update number of 2^64", (input) => (input.updateNumber = above8), "updateNumber in input does not fit 8 bytes");
  stopsWith(update, "a chain ID of 2^256", (input) => (input.chainId = String(2n ** 256n)), "chainId in input does not fit 32 bytes");
  stopsWith(update, "the counts given", (input) => (input.numberOfAdditions = "1"), "unknown field numberOfAdditions in input");
});

test("the state hash of ListCreated covers its label and every address and not the file date, and that of ListUpdated covers every value of the message", () => {
  const differing = (base: Case, c: Case): number[] => {
    const [bytes, other] = [base, c].map((each) => fromHex((workOut(each.label, each.input) as Fields).bytes));
    assert.ok(hex(other) === hex(eventData122(c.label, c.input)), `${c.id}: bytes`);
    assert.equal(bytes.length, other.length, c.id);
    return [...bytes.keys()].filter((at) => bytes[at] !== other[at]);
  };
  const created = plain("list-created-127");
  for (const i of [0, 1, 63, 126]) {
    const found = differing(created, changed(created.id, `another address ${i}`, (c) => (c.input.addresses[i].address = otherLastDigit(c.input.addresses[i].address))));
    assert.ok(found.some((at) => at >= 32 && at < 64) && found.includes(128 + 20 * i + 19) && found.every((at) => (at >= 32 && at < 64) || at === 128 + 20 * i + 19), `address ${i}: the state hash and the last byte of the address differ`);
  }
  const later = differing(created, changed(created.id, "file date one more", (c) => (c.input.fileDate = oneMore(c.input.fileDate))));
  assert.ok(later.length > 0 && later.every((at) => at >= 24 && at < 32), "the file date stands in bytes 24 to 31, outside the state hash");
  // Section 9: the offsets of the message, which starts at byte 96 of the event data.
  const updated = plain("list-updated-1-and-1");
  const day = (text: string): string => String(BigInt(text) + 86400n);
  const values: [name: string, from: number, to: number, change: (input: Fields) => void][] = [
    ["chainId", 4, 36, (input) => (input.chainId = oneMore(input.chainId))],
    ["listContract", 36, 56, (input) => (input.listContract = otherLastDigit(input.listContract))],
    ["updateNumber", 56, 64, (input) => (input.updateNumber = oneMore(input.updateNumber))],
    ["fileDate", 64, 72, (input) => (input.fileDate = day(input.fileDate))],
    ["dayMade", 72, 80, (input) => (input.dayMade = day(input.dayMade))],
    ["stateHashBefore", 80, 112, (input) => (input.stateHashBefore = otherLastDigit(input.stateHashBefore))],
    ["the addition", 116, 136, (input) => (input.additions[0].address = otherLastDigit(input.additions[0].address))],
    ["the removal", 136, 156, (input) => (input.removals[0].address = otherLastDigit(input.removals[0].address))],
  ];
  for (const [name, from, to, change] of values) {
    const found = differing(updated, changed(updated.id, `another ${name}`, (c) => change(c.input)));
    const inValue = (at: number): boolean => at >= 96 + from && at < 96 + to;
    assert.ok(found.some((at) => at < 32) && found.some(inValue) && found.every((at) => at < 32 || inValue(at)), `${name}: the state hash and bytes ${96 + from} to ${95 + to} differ`);
  }
  // An addition that becomes a removal moves the two counts and the state hash, and no address.
  const two = updatedOf(2, 0);
  const moved = differing(two, { id: "the second of two additions as a removal", label: two.label, input: { ...two.input, additions: rising(0x1000, 1), removals: rising(0x1001, 1) } });
  assert.ok(moved.some((at) => at < 32) && moved.includes(209) && moved.includes(211) && moved.every((at) => at < 32 || at === 209 || at === 211), "the counts at 208 and 210 and the state hash differ");
});

test("the events of ADR-122 that share a layout differ in their topic alone, and each value stands in its own word", (t) => {
  // A hash and a number: RootFinished, Sealed and ExitOpened. A hash and an address: PaymentFailed and KeyTakenOver.
  const hash = bytes32("5a");
  const numbered = [["RootFinished", { rootHash: hash, rootHeight: "7" }], ["Sealed", { seal: hash, time: "7" }], ["ExitOpened", { rootHash: hash, time: "7" }]] as [string, Fields][];
  const addressed = [["PaymentFailed", { lineId: hash, receiver: address20(9) }], ["KeyTakenOver", { marker: hash, sender: address20(9) }]] as [string, Fields][];
  const worked = workedOut(t, [...numbered, ...addressed].map(([label, input]) => ({ id: `${label} made here`, label, input })));
  for (const c of worked) assert.ok(c.bytes === hex(eventData122(c.label, c.input)) && c.topic === hex(keccak256(ascii(texts122[c.label]))), `${c.id}: bytes and topic`);
  assert.ok(worked[0].bytes === worked[1].bytes && worked[1].bytes === worked[2].bytes && worked[3].bytes === worked[4].bytes, "the same values give the same bytes");
  assert.equal(new Set(worked.map((c) => c.topic)).size, 5, "five topics");
  assert.ok(worked[0].bytes !== worked[3].bytes, "a number of 7 and an address of 9 differ");
  // A value that is changed moves the bytes of its own word, and of no other.
  for (const [id, order] of [["data-posted-1", ["uploader", "uploadNumber"]], ["vote-ended-carried-out", ["actionNumber", "voteResult"]], ["pay-address-set", ["slhDsaKey", "payAddress", "messageNumber"]]] as [string, string[]][]) {
    const base = plain(id);
    const bytes = fromHex((workOut(base.label, base.input) as Fields).bytes);
    for (const [i, name] of order.entries()) {
      const c = changed(id, `another ${name}`, (other) => (other.input[name] = name === "voteResult" ? "2" : base.input[name].startsWith("0x") ? otherLastDigit(base.input[name]) : oneMore(base.input[name])));
      const other = fromHex((workOut(c.label, c.input) as Fields).bytes);
      const differing = [...bytes.keys()].filter((at) => bytes[at] !== other[at]);
      assert.ok(differing.length > 0 && differing.every((at) => at >= 32 * i && at < 32 * i + 32), `${id}: ${name} stands in word ${i}`);
    }
  }
});
