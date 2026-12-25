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

function listOf(fields: Fields, name: string): unknown[] {
  if (!Object.hasOwn(fields, name)) return [];
  const list = fields[name];
  if (!Array.isArray(list)) throw new Stop(`${name} is not a list`);
  return list;
}

// Reads a tree. Every stop happens here, before any refusal. The function that comes back
// refuses, or gives the root and, where one is asked, the path.
export function treeReader(label: string, input: unknown): () => { bytes?: string; result: string; path?: string } {
  const tree = trees[label];
  const fields = fieldsOf(input, "input", ["leaves"], ["nodes", "pathOf", "shownFor", "changedSibling"]);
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

  let asked: { pathOf: bigint; shownFor: bigint; changed?: { sibling: number; value: Uint8Array } } | undefined;
  if (Object.hasOwn(fields, "pathOf")) {
    if (tree.place === "key") throw new Stop("a path by key is not worked out in this round");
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
  } else {
    for (const name of ["shownFor", "changedSibling"]) {
      if (Object.hasOwn(fields, name)) throw new Stop(`${name} has no pathOf`);
    }
  }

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
