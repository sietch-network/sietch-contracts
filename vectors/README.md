# Test vectors

Shared test vectors for the interface version `0x0100`.

| File | Content |
| --- | --- |
| `labels.json` | Every label: number, name, hash function, length |
| `inputs.json` | The inputs of the cases, with no expected bytes and no result |
| `inputs-next.json` | Inputs of cases that wait until both programs know them. It need not be there |
| `sietch-vectors.json` | The published cases, with their bytes and results or the refusal reason |
| `own-signatures.json` | Our own signatures over 40 signed bytes: one of leanSPHINCS, one of SLH-DSA-SHA2-128s, and three that the SLH-DSA verifier must refuse |
| `backup-approval.json` | Our own SLH-DSA-SHA2-128s signatures of 14 seats, each with its own key, for the tests of the backup approval |
| `SOURCES.md` | The interface version and the outside sources |
| `CORRECTIONS.md` | The published cases that were wrong, with what took their place |

`python3 -B tools/vectors/check.py` checks `labels.json`, `inputs.json`, `inputs-next.json` if it is there, and `sietch-vectors.json`. The last must be there, its `counts` must be right, its cases must be those of `inputs.json` in the same order with the same `id`, `label` and `input`, and it must name the same refusal reasons. It is compared with `inputs.json` alone. `check.py` does not work out any bytes or result.

`python3 -B tools/vectors/compare.py` runs both programs, compares their outputs byte by byte and compares `sietch-vectors.json` with what follows from them. It changes no file. `python3 -B tools/vectors/compare.py --write` writes `sietch-vectors.json`, and only if `labels.json` and the files of inputs pass their check, both programs succeed with equal outputs, and the cases are those of `inputs.json` with its refusal reasons. The file is never written by hand. Both commands need the packages of program B: `npm ci --ignore-scripts --prefix tools/vectors/b`, with the Node version that `tools/vectors/b/package.json` names. Where two texts differ, it names the position of the first differing byte, counted from 0, with the case and field that hold it. No value is printed.

`python3 -B tools/vectors/published.py BASE` checks that no published case has changed. `BASE` is the commit `main` stood at before the change. For a change that is not on `main` yet, that is `main` itself, once the branch has all of it. It compares `sietch-vectors.json`, the file with the results, and `CORRECTIONS.md` with those in `BASE`.

## Forms

* Byte strings, label numbers and the interface version are lower-case hex with `0x`.
* Whole numbers are decimal text, without leading zeros. No file holds a JSON number or a boolean. The only `null` is a `length` in `labels.json`.
* No object holds a key twice.

## labels.json

A list with one object per label.

| Field | Form |
| --- | --- |
| `number` | Four hex digits after `0x` |
| `name` | Text |
| `hash` | `keccak256` or `shake256` |
| `length` | Bytes with the label, as decimal text. `null` where there is not exactly one number |

## inputs.json

An object with `interfaceVersion` and `cases`.

| Field of a case | Content |
| --- | --- |
| `id` | Text, used once |
| `label` | A `number` from `labels.json` |
| `input` | An object, see below |
| `refused` | Only in a case that must be refused: the expected reason |
| `madeFrom` | In every case with `refused` and in no other: the `id` of a good case with the same label |
| `forbidden` | Only in a case that tests a chain ID other than 31337 or a generation below 32768: an object with `chainId` or `generation` and that one value |

A program that works out the cases finds a refusal from `label` and `input`. It never reads `refused`, `madeFrom` or `id` to get there.

A refused input differs from the input of its `madeFrom` case in a single field, which is changed or new. The exception is a tree in which the place of `pathOf` gets another number both in `leaves` and in `pathOf`. `leaves` changes in no other way.

### Refusal reasons

`length`, `leftover`, `unknown-code`, `version`, `position`, `deposit-number`, `share-zero`, `amount`, `fee-above-share`, `digits`, `order`, `message-not-zero`, `signature`, `path`, `line-count`, `seats`

### Fields of an input

The fields have the names of the values in the interface. Their order in an object means nothing.

The two markers of `0x0107` are `firstMarker` and `secondMarker`, in no particular order.

A case of a node label holds either one node or a tree:

* One node has `child0`, `child1`, `child2` and `child3`.
* A tree has `leaves` and the fields of the next section.

A case with reason `length` is a copy of a good case of the same label in which one hex field is one byte shorter or longer.

### Trees

A place is named by `position`, by `depositNumber` or, in a tree by key, by `key`.

| Field | Content |
| --- | --- |
| `leaves` | The filled places, one object each: the place, and either `leaf` (32 bytes) or the fields of the leaf. Beside `depositNumber` these are `noteLeaf` and `position`, for request answers `requestNumber`, `queue` and `answer` |
| `nodes` | Other filled parts of the tree, above the leaves: `level`, `index` and `node` (32 bytes) |
| `pathOf` | An object with the place whose path is asked. The place need not be filled |
| `shownFor` | An object with a place: the path of `pathOf`, with what stands there, is shown for this place instead |
| `changedSibling` | `sibling` and `value`: the path of `pathOf` is shown with that sibling replaced by `value` |
| `omittedSibling` | `sibling`: this sibling, which is not zero, is left out of the path and its bit is clear |
| `zeroSibling` | `sibling`: this sibling is zero, but its bit is set and its 32 zero bytes are sent in its place |
| `cutSibling` | `sibling`: the last sibling that is not zero. Its bit is set and its 32 bytes are missing |
| `extraSibling` | `value`: these 32 bytes follow after the last sibling. The map is unchanged |

The last four are for the map of a path by key, so only for trees by key. Each stands beside `pathOf`, in a refused case with the reason `path`.

* For a number in `depositNumber` outside its range the reason is `deposit-number`, also where `position` or `path` might seem to fit.
* Every place that is not in `leaves` and not under one of `nodes` is empty.
* The leaves are at level 0. The node with `index` i at `level` l stands above the positions i times 4^l to (i + 1) times 4^l, the last one not included. A listed node covers no listed leaf and no other listed node.
* In a tree by key, the position of a place is its key, read as one big-endian number. `level` and `index` of a listed node follow from that.
* `sibling` counts from 0 through the siblings in the order in which the path lists them. In a tree by key it counts all 384 siblings, three per level, also the zero ones that the path does not list: leaves first and lowest child first.

## inputs-next.json

A case that a program does not know yet would stop `compare.py`, which runs both programs on `inputs.json`. It waits here instead, in the same form and with the same fields. `check.py` checks the cases of the two files together: an `id` is used once in both, `madeFrom` may name a case of the other file, and the cases of both cover the labels. `compare.py` runs no program on this file and `sietch-vectors.json` holds none of its cases. Once both programs know the cases, they move to `inputs.json` and this file goes.

## Output of a program

A program writes one object with `interfaceVersion` and `cases`, the cases in the order of `inputs.json`, as JSON with an indent of 2 spaces and a final newline. Each case has, in this order, `id`, `label`, `input` as given, and then:

| Case | Fields |
| --- | --- |
| Good | `bytes`: everything that was hashed, label included. `result`: the output of the hash function. `bytes` is left out where nothing was hashed, also for one node |
| Good tree | `bytes` and `result` of the root, then `path` if the case has `pathOf`: the bytes of that path. `bytes` is left out where nothing was hashed |
| Refused | `refused`: the reason that the program found |

A good case of `0x0903` also has `keyIndex`, the key index as decimal text, directly after `result`. The program works it out: `inputs.json` does not give it for this label.

## sietch-vectors.json

One object with, in this order, `interfaceVersion`, `counts` and `cases`, as JSON with an indent of 2 spaces and a final newline. `cases` is the common output of the two programs. `counts` is an object from label number to the number of its cases, good and refused together, as decimal text. It names only the labels that have a case, in ascending order.

`test/Vectors.t.sol` counts the cases in this file and compares them with `counts`. It is no test of any label.

## Adding a case

1. Add it to `inputs.json` with a new `id`, and with `madeFrom` if it is refused. The file with the results is published: cases are only added, never changed or removed. The one exception is a wrong case, which is replaced as `CORRECTIONS.md` says. The refused cases made from a good case that leaves must leave too, which `check.py` finds in `inputs.json` and `published.py` cannot, because the published file has no `madeFrom`.
2. Keys and seeds are obvious patterns such as `00 01 02 ... 1f`, the chain ID is 31337 and the generation 32768 or above.
3. A new field name also goes into `tools/vectors/check.py`.
4. The first case of a label from a later round also takes the label off the list in `check.py`.
5. Run `python3 -B tools/vectors/compare.py --write`, then `python3 -B tools/vectors/check.py` and `python3 -B tools/vectors/published.py BASE`.
6. Run `python3 tools/gas-snapshot.py` to write the numbers of `.gas-snapshot` again, with the Foundry version that the main `README.md` names under "Gas snapshots". The gas of every test that reads `sietch-vectors.json` grows with the file: search `test/` for its name to find them.

While `inputs-next.json` exists, a case that a program does not know yet goes there, by steps 1 to 4 alone: it is checked and not published. When both programs know the cases that wait, move them to the end of `inputs.json`, remove `inputs-next.json` and go on with steps 5 and 6, all in one commit.
