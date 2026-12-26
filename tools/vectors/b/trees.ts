import { keccak256 } from "./hashes.ts";
import {
  concat,
  depositNumber,
  fieldsOf,
  hexOf,
  labelBytes,
  layouts,
  numberOf,
  objectOf,
  reader,
  Refused,
  Stop,
  toHex,
  toNumber,
  word,
  type Fields,
} from "./layouts.ts";

type Tree = { levels: bigint; place: "position" | "depositNumber" | "key"; leafLabel?: string };

// Typed from section 2 of the interface ADR, by the label of the node. The leaves are at level 0
// and the root at level `levels`. leafLabel is set where a leaf may be given by its fields.
export const trees: Record<string, Tree> = {
  "0x0104": { levels: 17n, place: "position" },
  "0x0202": { levels: 8n, place: "position" },
  "0x0402": { levels: 128n, place: "key" },
  "0x0404": { levels: 128n, place: "key" },
  "0x0406": { levels: 11n, place: "position" },
  "0x0408": { levels: 7n, place: "position", leafLabel: "0x0407" },
  "0x040a": { levels: 16n, place: "depositNumber", leafLabel: "0x0409" },
};

export const zero = new Uint8Array(32);
export const isZero = (bytes: Uint8Array): boolean => bytes.every((byte) => byte === 0);

type Node = { bytes?: Uint8Array; result: Uint8Array };

// The empty rule: four zero children give a zero node, and nothing is hashed for it.
function nodeOf(label: string, children: Uint8Array[]): Node {
  if (children.every(isZero)) return { result: zero };
  const bytes = concat([labelBytes(label), ...children]);
  return { bytes, result: keccak256(bytes) };
}

// Whether the node `index` of `level` stands above the node `below` of the level `lower`.
const above = (level: bigint, index: bigint, lower: bigint, below: bigint): boolean =>
  below >> (2n * (level - lower)) === index;

// Reads a path by key from its bytes, by points 4 to 6 of ADR-112, and walks it from the leaf up
// to the root. The key is the one that the path is shown for. Every fault is refused as path.
export function readPath(label: string, path: Uint8Array, key: bigint, leaf: Uint8Array, root: Uint8Array): void {
  const map = toNumber(path.subarray(0, 48));
  const sent = (sibling: number): boolean => ((map >> BigInt(sibling)) & 1n) === 1n;
  // Exactly 48 bytes and 32 for each set bit. A path shorter than its map never has this length.
  let length = 48;
  for (let sibling = 0; sibling < 384; sibling++) if (sent(sibling)) length += 32;
  if (path.length !== length) throw new Refused("path");

  let node = leaf;
  let next = 48;
  for (let level = 0; level < 128; level++) {
    const four: Uint8Array[] = [];
    for (let k = 0; k < 3; k++) {
      if (sent(3 * level + k)) {
        four.push(path.subarray(next, next + 32));
        next += 32;
        if (isZero(four[k])) throw new Refused("path");
      } else four.push(zero);
    }
    four.splice(Number((key >> BigInt(2 * level)) & 3n), 0, node);
    node = nodeOf(label, four).result;
  }
  if (toHex(node) !== toHex(root)) throw new Refused("path");
}

// The fields that show the path of a tree by key with one fault in its map or its siblings.
const faults = ["omittedSibling", "zeroSibling", "cutSibling", "extraSibling"] as const;
type Fault = { name: "omittedSibling" | "zeroSibling" | "cutSibling"; sibling: number } | { name: "extraSibling"; value: Uint8Array };

function listOf(fields: Fields, name: string): unknown[] {
  if (!Object.hasOwn(fields, name)) return [];
  const list = fields[name];
  if (!Array.isArray(list)) throw new Stop(`${name} is not a list`);
  return list;
}

// Reads a tree. Every stop that needs no sibling of the path happens here, before any refusal.
// The function that comes back refuses, or gives the root and, where one is asked, the path. It
// stops where a field names a sibling of the wrong kind, which only the worked-out tree can tell.
export function treeReader(label: string, input: unknown): () => { bytes?: string; result: string; path?: string } {
  const tree = trees[label];
  const fields = fieldsOf(input, "input", ["leaves"], ["nodes", "pathOf", "shownFor", "changedSibling", ...faults]);
  const shown = ["shownFor", "changedSibling", ...faults].filter((name) => Object.hasOwn(fields, name));
  if (tree.place !== "key") {
    const fault = faults.find((name) => Object.hasOwn(fields, name));
    if (fault !== undefined) throw new Stop(`${fault} stands in a tree by place`);
  } else if (shown.length > 1) {
    throw new Stop("more than one of shownFor, changedSibling, omittedSibling, zeroSibling, cutSibling and extraSibling in a tree by key");
  }
  // What can refuse, in the order of the input. They run when the case is worked out.
  const refusals: (() => void)[] = [];

  // A key is read as one big-endian number, so a tree by key is walked like a tree by position.
  const placeOf = (from: Fields, where: string): bigint => {
    if (tree.place === "key") {
      const key = hexOf(from.key, "key", where);
      refusals.push(() => word(key));
      return toNumber(key);
    }
    const place = numberOf(from[tree.place], tree.place, where);
    refusals.push(() => {
      if (tree.place === "depositNumber") {
        if (place < depositNumber.range!.min || place > depositNumber.range!.max) throw new Refused("deposit-number");
      } else if (place >= 4n ** tree.levels) throw new Refused("position");
    });
    return place;
  };

  type Leaf = { place: bigint; value: Uint8Array };
  const leaves: Leaf[] = [];
  const given = new Set<unknown>();
  for (const entry of listOf(fields, "leaves")) {
    const leaf = objectOf(entry, "leaves");
    const byFields = tree.leafLabel !== undefined && !Object.hasOwn(leaf, "leaf");
    if (!byFields) fieldsOf(leaf, "leaves", [tree.place, "leaf"]);
    else if (!Object.hasOwn(leaf, tree.place)) throw new Stop(`field ${tree.place} is missing in leaves`);
    const filled: Leaf = { place: placeOf(leaf, "leaves"), value: zero };
    if (byFields) {
      const { [tree.place]: _, ...others } = leaf;
      const placeIsField = layouts[tree.leafLabel!].some((field) => field.name === tree.place);
      const read = reader(tree.leafLabel!, placeIsField ? leaf : others, "leaves");
      refusals.push(() => (filled.value = keccak256(read())));
    } else {
      filled.value = hexOf(leaf.leaf, "leaf", "leaves");
      refusals.push(() => word(filled.value));
    }
    if (given.has(leaf[tree.place])) throw new Stop("a place is twice in leaves");
    given.add(leaf[tree.place]);
    leaves.push(filled);
  }

  const nodes: { level: bigint; index: bigint; value: Uint8Array }[] = [];
  for (const entry of listOf(fields, "nodes")) {
    const node = fieldsOf(entry, "nodes", ["level", "index", "node"]);
    const level = numberOf(node.level, "level", "nodes");
    const index = numberOf(node.index, "index", "nodes");
    const value = hexOf(node.node, "node", "nodes");
    if (level < 1n || level > tree.levels || index >= 4n ** (tree.levels - level)) {
      throw new Stop("a node in nodes is outside the tree");
    }
    refusals.push(() => word(value));
    nodes.push({ level, index, value });
  }
  // Whether anything listed stands under this node. A listed node is not under itself.
  const filledUnder = (level: bigint, index: bigint, self?: object): boolean =>
    leaves.some((leaf) => above(level, index, 0n, leaf.place)) ||
    nodes.some((node) => node !== self && node.level <= level && above(level, index, node.level, node.index));
  for (const node of nodes) {
    if (filledUnder(node.level, node.index, node)) throw new Stop("a node in nodes covers a leaf or another node");
  }

  let asked: { pathOf: bigint; shownFor: bigint; changed?: { sibling: number; value: Uint8Array }; fault?: Fault } | undefined;
  if (Object.hasOwn(fields, "pathOf")) {
    const pathOf = placeOf(fieldsOf(fields.pathOf, "pathOf", [tree.place]), "pathOf");
    if (nodes.some((node) => above(node.level, node.index, 0n, pathOf))) throw new Stop("pathOf is under a node in nodes");
    asked = { pathOf, shownFor: pathOf };
    if (Object.hasOwn(fields, "shownFor")) {
      asked.shownFor = placeOf(fieldsOf(fields.shownFor, "shownFor", [tree.place]), "shownFor");
    }
    if (Object.hasOwn(fields, "changedSibling")) {
      const change = fieldsOf(fields.changedSibling, "changedSibling", ["sibling", "value"]);
      const sibling = numberOf(change.sibling, "sibling", "changedSibling");
      const value = hexOf(change.value, "value", "changedSibling");
      if (sibling >= 3n * tree.levels) throw new Stop("sibling in changedSibling is outside the path");
      refusals.push(() => word(value));
      asked.changed = { sibling: Number(sibling), value };
    }
    for (const name of faults) {
      if (!Object.hasOwn(fields, name)) continue;
      if (name === "extraSibling") {
        const value = hexOf(fieldsOf(fields[name], name, ["value"]).value, "value", name);
        refusals.push(() => word(value));
        asked.fault = { name, value };
      } else {
        const sibling = numberOf(fieldsOf(fields[name], name, ["sibling"]).sibling, "sibling", name);
        if (sibling >= 3n * tree.levels) throw new Stop(`sibling in ${name} is outside the path`);
        asked.fault = { name, sibling: Number(sibling) };
      }
    }
  } else if (shown.length > 0) throw new Stop(`${shown[0]} has no pathOf`);

  return () => {
    for (const refusal of refusals) refusal();

    const at = (level: bigint, index: bigint): Node => {
      const listed = nodes.find((node) => node.level === level && node.index === index);
      if (listed !== undefined) return { result: listed.value };
      if (level === 0n) return { result: leaves.find((leaf) => leaf.place === index)?.value ?? zero };
      if (!filledUnder(level, index)) return { result: zero };
      return nodeOf(label, [0n, 1n, 2n, 3n].map((child) => at(level - 1n, 4n * index + child).result));
    };

    const root = at(tree.levels, 0n);
    const worked = { bytes: root.bytes && toHex(root.bytes), result: toHex(root.result) };
    if (asked === undefined) return worked;

    // The path: the other three children of each parent by rising index, from level 0 upwards.
    const siblings: Uint8Array[] = [];
    for (let level = 0n; level < tree.levels; level++) {
      const parent = asked.pathOf >> (2n * (level + 1n));
      const own = (asked.pathOf >> (2n * level)) & 3n;
      for (const child of [0n, 1n, 2n, 3n]) {
        if (child !== own) siblings.push(at(level, 4n * parent + child).result);
      }
    }
    if (tree.place === "key") {
      // The bytes of the path as it is shown, with the fault if a field asks for one. They are
      // then read like any path: no field is a reason for a refusal.
      const { changed, fault } = asked;
      const sent = siblings.map((sibling) => !isZero(sibling));
      if (changed !== undefined) {
        if (!sent[changed.sibling]) throw new Stop("changedSibling names a zero sibling");
        siblings[changed.sibling] = changed.value;
      }
      if (fault?.name === "omittedSibling") {
        if (!sent[fault.sibling]) throw new Stop("omittedSibling names a zero sibling");
        sent[fault.sibling] = false;
      }
      if (fault?.name === "zeroSibling") {
        if (sent[fault.sibling]) throw new Stop("zeroSibling names a sibling that is not zero");
        sent[fault.sibling] = true;
      }
      const parts = siblings.filter((_, sibling) => sent[sibling]);
      if (fault?.name === "cutSibling") {
        if (fault.sibling !== sent.lastIndexOf(true)) throw new Stop("cutSibling does not name the last sibling that is not zero");
        parts.pop();
      }
      if (fault?.name === "extraSibling") parts.push(fault.value);
      // The map is one big-endian number of 384 bits, and sibling n is its bit n.
      const map = sent.reduce((map, bit, sibling) => (bit ? map | (1n << BigInt(sibling)) : map), 0n);
      const path = concat([Uint8Array.from(Buffer.from(map.toString(16).padStart(96, "0"), "hex")), ...parts]);
      readPath(label, path, asked.shownFor, at(0n, asked.pathOf).result, root.result);
      return { ...worked, path: toHex(path) };
    }
    if (asked.changed !== undefined) siblings[asked.changed.sibling] = asked.changed.value;

    // The path as it is shown has to lead from what stands at pathOf to the root.
    let node = at(0n, asked.pathOf).result;
    for (let level = 0; level < Number(tree.levels); level++) {
      const four = siblings.slice(3 * level, 3 * level + 3);
      four.splice(Number((asked.shownFor >> BigInt(2 * level)) & 3n), 0, node);
      node = nodeOf(label, four).result;
    }
    if (toHex(node) !== worked.result) throw new Refused("path");
    return { ...worked, path: toHex(concat(siblings)) };
  };
}
