# Test vectors

Shared test vectors for the interface version `0x0100`.

| File | Content |
| --- | --- |
| `labels.json` | Every label: number, name, hash function, length |
| `inputs.json` | The inputs of the cases, with no expected bytes and no result |
| `inputs-next.json` | Inputs of cases that wait to be published. The tests of both programs work them out. It need not be there |
| `inputs-block-header.json` | Inputs of the cases of `0x0804`, which wait until both programs know them |
| `sietch-vectors.json` | The published cases, with their bytes and results or the refusal reason |
| `own-signatures.json` | Our own signatures over 40 signed bytes: one of leanSPHINCS, one of SLH-DSA-SHA2-128s, and three that the SLH-DSA verifier must refuse |
| `backup-approval.json` | Our own SLH-DSA-SHA2-128s signatures of 14 seats, each with its own key, for the tests of the backup approval |
| `validator-approvals.json` | Our own whole approvals by one sample validator set, signed with leanSPHINCS: a root with 14 seats, a Quick batch with 17, and eleven that must be refused |
| `root-landings.json` | Two whole roots that can land one after the other, each signed with leanSPHINCS by 14 seats of the sample set of `validator-approvals.json` |
| `reserve-entries.json` | Our own whole entries of two sample SIETCH reserves, signed with SLH-DSA-SHA2-128s: three payments and a list of new keys, and eleven that must be refused |
| `held-balance-histories.json` | Fixed histories of users' money, with Levels, Peaks and B after every step (ADR-120) |
| `SOURCES.md` | The interface version and the outside sources |
| `CORRECTIONS.md` | The published cases that were wrong, with what took their place |

`python3 -B tools/vectors/check.py` checks `labels.json`, `inputs.json`, the waiting files `inputs-next.json`, `inputs-round-2b.json`, `inputs-events-calls.json`, `inputs-strict-events.json`, `inputs-reserves.json`, `inputs-root-vote-events.json`, `inputs-blob-chain.json`, `inputs-payment-events.json`, `inputs-last-events.json`, `inputs-transactions.json`, `inputs-posted-data.json` and `inputs-block-header.json` if they are there, and `sietch-vectors.json`. The last must be there, its `counts` must be right, its cases must be those of `inputs.json` in the same order with the same `id`, `label` and `input`, and it must name the same refusal reasons and the same `failure`. It is compared with `inputs.json` alone. `check.py` does not work out any bytes or result.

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
| `label` | A `number` from `labels.json`, or one of the thirty-two names under "Events, the sanctions question and calls" |
| `input` | An object, see below |
| `refused` | Only in a case that must be refused: the expected reason |
| `failure` | In every refused case of `0x050f`, `0x0510` and `0x0511` and in no other case: `undecodable` or `invalid`, see "Messages of a SIETCH reserve" |
| `madeFrom` | In every case with `refused` and in no other: the `id` of a good case with the same label |
| `forbidden` | Only in a case that tests a chain ID other than 31337 or a generation below 32768: an object with `chainId` or `generation` and that one value |

A program that works out the cases finds a refusal from `label` and `input`. It never reads `refused`, `failure`, `madeFrom` or `id` to get there.

A refused input differs from the input of its `madeFrom` case in a single field, which is changed or new. The exception is a tree in which the place of `pathOf` gets another number both in `leaves` and in `pathOf`. `leaves` changes in no other way.

### Refusal reasons

`length`, `leftover`, `unknown-code`, `version`, `position`, `deposit-number`, `share-zero`, `amount`, `fee-above-share`, `digits`, `order`, `message-not-zero`, `signature`, `path`, `line-count`, `seats`, `padding`, `previous-hash`, `seat-keys`, `root-hash`, `set-hash`, `state-hash`, `lines-differ`, `asset`

### Fields of an input

The fields have the names of the values in the interface. Their order in an object means nothing.

The two markers of `0x0107` are `firstMarker` and `secondMarker`, in no particular order.

A case of a node label holds either one node or a tree:

* One node has `child0`, `child1`, `child2` and `child3`.
* A tree has `leaves` and the fields of the next section.

A case with reason `length` is a copy of a good case of the same label in which one hex field is one byte shorter or longer. That field may stand in one object of a list. Two kinds of case with this reason are made in another way: an action in an old form, which has `extraBytes`, and a network name of 0 or of 256 bytes. A case of a name is made in a third way: a field of its own names the fault, see "Events, the sanctions question and calls". A case of `0x0510` with `numberOfKeys` is made in a fourth way, see "Messages of a SIETCH reserve". A case of `0x0802` with `plonky3Length` or `longfellowLength` is made in a fifth way, see "Transactions and the proof part". A case of `0x0701` with `numberOfRows` is made in a sixth way, see "Posted data, order hash and node name". A case of `0x0804` with `numberOfDatabases` or `numberOfVaults` is made in a seventh way, see "Block hash".

### Lines, seats and values that are not given

* `lines` is a list of objects, each with the fields of a line `0x0302`. It stands in `0x0303` and `0x0502`, and in a withdrawal `0x0801`. A case of `0x0502` gives no number of lines and no hash of them: the programs work both out.
* `seats` in `0x0503` is a list of 20 objects, each with `leanSphincsKey` and `slhDsaKey`. An empty seat is all zeros. A set in which a seat has exactly one zero key is refused as a whole, with the reason `seat-keys` (ADR-114).
* A case of `0x0601` gives no note hash: the programs work it out from the other fields, as the contract does.

Sietch refuses a line with more than two significant digits or with a fee above the share (reasons `digits` and `fee-above-share`). A share of 0 (`share-zero`) is refused by the contracts too (ADR-101 section 5).

### Names of the bridge messages and records

The words are those of ADR-101, which alone says how each value is laid out.

| Name | Labels | Words of the ADR |
| --- | --- | --- |
| `interfaceVersion` | `0x0501`, `0x0502`, `0x0504` to `0x0507`, `0x0509` | Interface version |
| `rootContract` | `0x0501`, `0x0502`, `0x0504`, `0x0505`, `0x0507` | Root contract address |
| `rootHeight` | `0x0501` | Root height |
| `parentRootHash` | `0x0501` | Parent root hash |
| `ethereumBlockNumber` | `0x0501`, `0x0601` | Ethereum block number |
| `ethereumBlockHash` | `0x0501` | Ethereum block hash |
| `ethereumBlockTime` | `0x0501`, `0x0601` | Ethereum block time |
| `lastSietchBlockNumber` | `0x0501` | Last Sietch block number |
| `lastSietchBlockHash` | `0x0501` | Last Sietch block hash |
| `notesInTree` | `0x0501` | Notes in the tree |
| `noteTreeRoot` | `0x0501` | Note tree root |
| `spendLabelTreeRoot` | `0x0501` | Spend label tree root |
| `disputedTreeRoot` | `0x0501` | Disputed tree root |
| `withdrawalLinesRoot` | `0x0501` | Withdrawal lines root |
| `numberOfLines` | `0x0501` | Number of lines |
| `requestAnswersRoot` | `0x0501` | Request answers root |
| `lastNormalRequestAnswered` | `0x0501` | Last normal request answered |
| `lastReopenedPlaceAnswered` | `0x0501` | Last place in the reopened queue answered |
| `highestDepositCovered` | `0x0501` | Highest deposit number covered |
| `depositTreeRoot` | `0x0501` | Deposit tree root |
| `dataHash` | `0x0501` | Data hash |
| `blobChain` | `0x0501` | Blob chain |
| `dataLength` | `0x0501` | Data length in bytes |
| `signingSetHash` | `0x0501`, `0x0502` | Hash of the signing validator set |
| `nextSetHash` | `0x0501` | Hash of the next set, or zero |
| `taggingBlockNumber` | `0x0502` | Tagging Sietch block number |
| `taggingBlockHash` | `0x0502` | Tagging Sietch block hash |
| `deadline` | `0x0502` | Deadline |
| `landingPart` | `0x0502` | Landing part, in steps of 0.01% |
| `withdrawalTag` | `0x0302` | Withdrawal tag |
| `share` | `0x0301`, `0x0302` | Share: what this note pays out, quick fee and tip included |
| `receiver` | `0x0301`, `0x0302`, `0x0602` | Receiver |
| `quickFee` | `0x0301`, `0x0302` | Quick fee, 0 = never Quick |
| `payoutTip` | `0x0301`, `0x0302` | Payout tip |
| `changeNoteHash` | `0x0301`, `0x0302` | Change note hash, or zero |
| `owner` | `0x0304`, `0x0602` | Owner address, owner |
| `salt` | `0x0304` | Salt |
| `leanSphincsKey` | `0x0503` | leanSPHINCS key |
| `slhDsaKey` | `0x0503` | SLH-DSA key |
| `newSetHash` | `0x0504` | New set hash |
| `actionNumber` | `0x0504`, `0x0505`, `0x0509` | Action number |
| `newGeneration` | `0x0505` | New generation |
| `newRootContract` | `0x0505` | New root contract |
| `sietchBlockNumber` | `0x0506` | Block number, of the Sietch block |
| `sietchBlockHash` | `0x0506` | Block hash `0x0804` |
| `rootHash` | `0x0507`, `0x0602` | Root hash, hash of the root it was shown in |
| `contract` | `0x0509` | Contract |
| `amountReceived` | `0x0601` | Amount received, measured |
| `amountCredited` | `0x0601` | Amount credited |
| `highestFeeAccepted` | `0x0601` | Highest fee accepted, in 0.01% steps |
| `feeCharged` | `0x0601` | Fee charged, in 0.01% steps |
| `recordNumber` | `0x0602` | Number, one count per kind |
| `alreadyTaken` | `0x0602` | Already taken by a genuine Quick line |
| `sealTime` | `0x0602` | Time of the seal |
| `revealBlock` | `0x0602` | Block of the reveal |
| `revealTime` | `0x0602` | Time of the reveal |
| `gasDeposit` | `0x0602` | Gas deposit in wei |

A line in `lines` uses the names of `0x0302`. Names that are older than this table keep their meaning: `number` is still the number of a note, `amount` in `0x0602` is the note amount, `feeCredits` in `0x0601` the credits and `version` the note version.

### Actions and the other signed messages

An action `0x0508` is one layout for each action code. `check.py` holds the 27 codes of ADR-101 section 9 and ADR-113 point 4, and asks of each code what it asks of a label with a fixed length: a good case, a refused case that is one byte short and one that is long. A good case in which all numbers differ and all hex values differ is asked of each code too, and not of all codes together. A good case has a code of that list. A refused case with another code belongs to no code, so a case that is short or long in `actionCode` counts for none.

* `actionCode` is hex, like `interfaceVersion`. So is `cancelledActionCode`.
* The own values of an action are fields at the top of the input. `extraBytes` holds bytes that follow the last value. Only the two refused cases with the old forms of `0x0008` and `0x000f` have it.
* `addresses`, `additions` and `removals` are lists of objects, each with `address`. A list may be empty.
* `0x0303`, `0x050d`, `0x050e` and `0xff03` have no fixed length and still have a refused case that is one byte short and one that is long. In a list the changed field stands in one entry. In `0xff03` it is a key and never `networkName`, because a name of another length is a good message.
* A case of `0x050b` gives no node name, a case of `0x050e` no number of additions or removals, and a case of `0xff03` no length of the network name: the programs work them out. `nameAndKeysHash` in `0xff02` is given, as a pattern.

The words are those of ADR-101 section 9, and of ADR-113 point 4 for `0x001c`. `0xff01` is laid out in SIE-311 rule 16 and not in an ADR. A name that the table above has stands here again, with its words in these labels.

| Name | Labels | Words of the ADR |
| --- | --- | --- |
| `interfaceVersion` | `0x0508`, `0x050b`, `0x050c`, `0x050e`, `0xff01`, `0xff02` | Interface version |
| `chainId` | `0x0508`, `0x050b`, `0x050c`, `0x050e`, `0xff01` | Chain ID |
| `generation` | `0x0508`, `0x050b`, `0x050c` | Generation |
| `contract` | `0x0508` | Contract the action is for |
| `actionCode` | `0x0508` | Action code |
| `actionNumber` | `0x0508` | Action number |
| `endDate` | `0x0508` | End date |
| `rootContract` | `0x050b` | Root contract |
| `newSetHash` | `0x050b` | Hash of the new validator set |
| `seat` | `0x050b`, `0xff01` | Seat |
| `votingKeyMlDsa` | `0x050b`, `0xff03` | Voting key, ML-DSA-87 part |
| `votingKeySlhDsa` | `0x050b`, `0xff03` | Voting key, SLH-DSA-SHA2-256s part |
| `linkKey` | `0x050b`, `0xff03` | Link key, ML-DSA-87 |
| `feePot` | `0x050c` | Address of the fee pot |
| `slhDsaKey` | `0x050c` | SLH-DSA-SHA2-128s key of the seat |
| `payAddress` | `0x050c` | Pay address |
| `messageNumber` | `0x050c` | Number: 1 for the first message of this key, then always one more |
| `addresses` | `0x050d` | The addresses, rising |
| `listContract` | `0x050e` | List contract |
| `updateNumber` | `0x050e` | Update number, the first is 1 |
| `fileDate` | `0x050e` | File date |
| `dayMade` | `0x050e` | Day made |
| `stateHashBefore` | `0x050e` | State hash before this update |
| `additions` | `0x050e` | Additions, rising |
| `removals` | `0x050e` | Removals, rising |
| `keyType` | `0xff01` | Key type: main 1, backup 2 |
| `publicKey` | `0xff01` | Public key |
| `date` | `0xff01` | Date |
| `kind` | `0xff02` | Kind of key, 1 to 5 |
| `randomNumber` | `0xff02` | Random number that we sent to this operator |
| `nameAndKeysHash` | `0xff02` | Hash of name and keys (`0xff03`) |
| `networkName` | `0xff03` | Network name, as the bytes of its ASCII text |
| `bridgeKey` | `0xff03` | Bridge key, leanSPHINCS |
| `backupBridgeKey` | `0xff03` | Backup bridge key, SLH-DSA-SHA2-128s |
| `ethereumAccount` | `0xff03` | Address of the Ethereum account |

The own values of an action, by its code:

| Name | Action code | Words of the ADR |
| --- | --- | --- |
| `lengthInSeconds` | `0x0001` | Length in seconds |
| `holdActionNumber` | `0x0003` | Action number of that hold |
| `rootHash` | `0x0008` | Root hash |
| `currentRestartNumber` | `0x0009` | Current restart number |
| `currentQuickNumber` | `0x0009` | Current Quick number |
| `newGeneration` | `0x000a` | New generation |
| `newRootContract` | `0x000a` | New root contract |
| `seat` | `0x000b` | Seat |
| `oldKey` | `0x000b` | Old key |
| `backupKey` | `0x000b` | Backup key |
| `firstSeat`, `firstNewKey` | `0x000c` | Seat and new key, the first of the two |
| `secondSeat`, `secondNewKey` | `0x000c` | Seat and new key, the second of the two. If only one changes, seat 65535 and a zero key |
| `cancelledActionCode` | `0x000e` | Its code, of the action that is cancelled |
| `cancelledActionNumber` | `0x000e` | Its action number |
| `newSetHash` | `0x000f` | New set hash, as in `0x0504` |
| `newFee` | `0x0012` | New fee in steps of 0.01% |
| `weiPerCredit` | `0x0013` | Wei per credit |
| `validatorWeiADay` | `0x0014` | Wei a day for one paid validator seat |
| `watcherWeiADay` | `0x0014` | Wei a day for one watcher |
| `archiveWeiADay` | `0x0014` | Wei a day for one archive |
| `lineEWeiADay` | `0x0014` | Wei a day for line e |
| `paidSeatsMap` | `0x0014` | Map of paid seats, as its bytes |
| `address` | `0x0015`, `0x0017`, `0x001a` | Address |
| `token` | `0x0016` | Token |
| `tokenAmount` | `0x0016` | Amount |
| `place` | `0x0019` | Place |
| `newAddress` | `0x0019` | New address, zero empties the place |
| `updateNumber` | `0x001a` | Number of the update that listed it, 0 for the first list |
| `newOracleContract` | `0x001b` | Address of the new oracle contract |
| `codeHash` | `0x001b` | Its code hash |
| `newCap` | `0x001c` | New cap, in the smallest unit of the vault's asset |

`0x0002`, `0x0004` to `0x0007`, `0x000d`, `0x0010` and `0x0011` have no own value.

### Messages of a SIETCH reserve

`0x050f`, `0x0510` and `0x0511` are the three messages of a SIETCH reserve: a payment, new keys and the SIETCH fee rate. The words are those of ADR-113 point 3, which alone says how each value is laid out. A name that a table above has keeps its form.

| Name | Labels | Words of the ADR |
| --- | --- | --- |
| `interfaceVersion` | `0x050f`, `0x0510`, `0x0511` | Interface version |
| `networkHash` | `0x050f`, `0x0510`, `0x0511` | Network hash `0x0807` |
| `generation` | `0x050f`, `0x0510`, `0x0511` | Generation |
| `reserve` | `0x050f`, `0x0510`, `0x0511` | Reserve number, below 2^15. 0 is the treasury |
| `sequenceNumber` | `0x050f`, `0x0510`, `0x0511` | Sequence number: 1 for the first message of this reserve, then always one more. 2^32 is refused |
| `previousMessageHash` | `0x050f`, `0x0510`, `0x0511` | Hash of the message before it |
| `endTime` | `0x050f`, `0x0510`, `0x0511` | End time, in seconds |
| `amount` | `0x050f` | Amount, at least 1 |
| `keyRoot` | `0x050f` | Key root of the receiver |
| `spendSecretHash` | `0x050f` | Hash of spend secret |
| `randomness` | `0x050f` | Randomness |
| `keyIndex` | `0x050f` | Key index |
| `newKeys` | `0x0510` | The N new keys, in the order of the new list |
| `numberOfKeys` | `0x0510`, in a refused case only | Number of keys. It must equal the N of this reserve |
| `unitsPerCredit` | `0x0511` | SIETCH units that do the work of one credit |

* `newKeys` is a list of objects, each with `key`: one of the new keys. `key` also names the place of a leaf in a tree by key, see "Trees". No label has both.
* A case names the message before it in exactly one of two fields. `previousMessageHash` gives the hash itself, as zero bytes or as a pattern. `messageBefore` gives the message: an object with `messageLabel`, which is one of the three labels, and the fields of a good case of that label. It may hold a `messageBefore` again. The programs work out its hash. A hash that follows from another message is a worked-out value and cannot stand in a file of inputs.
* A `messageBefore` holds what a good case of its label holds: every field that the table gives the label except `numberOfKeys`, one of the two fields for the message before it, and no other field, so none that names a fault. A generation in it is checked like any other.
* A case of `0x0510` gives no number of keys: the programs count `newKeys`. Only a refused case has `numberOfKeys`, at the top of its input. That number then stands in the message in place of the count.
* A case is one message alone. The map and the signatures that follow a message in a block are no part of it, and nothing in it is compared with the state of a reserve.

Every refused case of the three labels says in `failure`, beside `refused`, which of the two kinds of ADR-113 it is. No other case has that key.

| `failure` | Meaning |
| --- | --- |
| `undecodable` | The message cannot be decoded |
| `invalid` | The message is decoded and is invalid |

A message that is one byte short or long, and one whose number of keys does not fit the keys that follow, has the reason `length` and is `undecodable`. A message that names a hash which cannot be right for its number has the reason `previous-hash` and is `invalid`: number 1 with a hash that is not zero, or number 2 with a hash of zero bytes.

`check.py` asks of each of the three labels a good case, a refused case that is one byte short and one that is long. `0x0510` has no fixed length and is asked for them too, the changed field being one `key` of `newKeys`. A case with `numberOfKeys` counts for neither. A good case in which all numbers differ and all hex values differ is asked of each label over every field that the table gives a good case of it: such a case has `previousMessageHash` and not `messageBefore`, and in `0x0510` each `key` counts among its hex values. `previous-hash` is a reason of these three labels only, and `seat-keys` of `0x0503` only.

### Blob chain

`0x0702` is one step of the blob chain. The words are those of ADR-101 section 8, which alone says how each value is laid out.

| Name | Labels | Words of the ADR |
| --- | --- | --- |
| `previousValue` | `0x0702` | Previous value |
| `versionedHash` | `0x0702` | The blob's versioned hash |
| `blobs` | `0x0702` | For each blob |

A case has exactly one of two forms, with no other field in its input:

* One step has `previousValue` and `versionedHash`.
* A chain has `blobs`, a list of at least one object, each with `versionedHash` alone. It gives no starting value, because the ADR fixes it, and no value in between, which would be a worked-out value.

These three fields stand in no case of another label, with one exception: `DataPosted` has `blobs`, a list of objects with `versionedHash` alone, which may be empty there. `check.py` asks of `0x0702` a good case, a refused case that is one byte short, one that is long, and a good chain of two blobs or more.

Two chains hold the same three blobs in two orders. With one chain alone, a program that sorts the blobs, forwards or backwards, could go unseen: it is right wherever the given order is already the sorted one. No sorting is right for both chains.

### Transactions and the proof part

`0x0801` is the transaction hash and `0x0802` the proof hash. The words are those of ADR-101 section 11, which alone says how each value is laid out. ADR-113 point 1 adds the SIETCH fee to the statement of a transfer and of a merge.

| Name | In | Words of the ADR |
| --- | --- | --- |
| `interfaceVersion` | `0x0801`, every type | Interface version |
| `typeCode` | `0x0801`, every type | Type code |
| `generation` | `0x0801`, every type | Generation |
| `noteTreeRoot` | `0x0801`, every type | Note tree root |
| `marker` | Transfer | Marker |
| `noteHash0` | Transfer | Note hash of output 0 |
| `noteHash1` | Transfer | Note hash of output 1 |
| `message0` | Transfer | Message for output 0 |
| `message1` | Transfer | Message for output 1 |
| `lowerMarker` | Merge | Lower marker |
| `higherMarker` | Merge | Higher marker |
| `noteHash` | Merge | Note hash of the new note |
| `message` | Merge, both withdrawals | Message for the new note. In a withdrawal the message for the change note |
| `lines` | Both withdrawals | The line without its label. With 2 notes the first line, then the second |
| `unitsPerCredit` | Transfer, merge | The rate that the state keeps beside the note tree root, from which the validator works the SIETCH fee out |
| `plonky3Proof` | `0x0802` | Plonky3 proof |
| `longfellowProof` | `0x0802` | Longfellow proof |
| `plonky3Length` | `0x0802`, in a refused case only | Length of the Plonky3 proof |
| `longfellowLength` | `0x0802`, in a refused case only | Length of the Longfellow proof |

* A transaction is one layout for each type code: `0x0001` is a transfer, `0x0002` a merge, `0x0003` a withdrawal of 1 note and `0x0004` a withdrawal of 2 notes. `typeCode` is hex, like `interfaceVersion`. A case has the four fields of every type and the fields of its own type, and no other field.
* `lines` is a list of one object in `0x0003` and of two in `0x0004`. Each has exactly the eight fields of a line `0x0302`: `withdrawalTag`, `marker`, `share`, `asset`, `receiver`, `quickFee`, `payoutTip` and `changeNoteHash`.
* `unitsPerCredit` is the SIETCH fee rate. It is in the statement only, through the fee, and never in the body, so two cases that differ in it alone have the same bytes and the same transaction hash. A withdrawal has none: its statement has no fee.
* Without a change note, `changeNoteHash` is zero in each line and `message` is 128 zero bytes.
* A case of `0x0802` gives the two proofs, each as hex of any length, and no length: the programs work both out. Only a refused case has `plonky3Length` or `longfellowLength`, at the top of its input. That number then stands in the proof part in place of the length that follows from the proof. `extraBytes` holds bytes that follow the Longfellow proof.
* A case gives no transaction hash and no statement, which are worked-out values.

The reasons of a refused case:

| Reason | In | The fault |
| --- | --- | --- |
| `length` | `0x0801` | One hex field is one byte short or long, so the body has not the length of its type |
| `unknown-code` | `0x0801` | The type code is none of the four |
| `version` | `0x0801` | Another interface version |
| `order` | Merge, withdrawal of 2 notes | The higher marker, or the marker of the second line, is lower than the other marker or equal to it |
| `lines-differ` | Withdrawal of 2 notes | The second line has another asset or another change note hash than the first |
| `message-not-zero` | Both withdrawals | No line has a change note, and a byte of the message is not zero |
| `share-zero`, `fee-above-share`, `digits` | Withdrawal of 2 notes | The fault of a line `0x0302`, in the second line |
| `length` | `0x0802` | A length is not that of the bytes which follow it |
| `leftover` | `0x0802` | A byte follows the Longfellow proof |

In a withdrawal of 2 notes a fault inside a line stands in the second line, so a reader that checks only the first line is found. `lines-differ` is a reason of `0x0801` only.

`check.py` holds the four type codes. `labels.json` gives `0x0801` no length, and still `check.py` asks of each type what it asks of a label with a fixed length: a good case, a refused case that is one byte short and one that is long. A good case has a type code of that list. A refused case with another code belongs to no type: its fields are those of the case that it is made from, and a case that is short or long in `typeCode` counts for none. A good case in which all numbers differ and all hex values differ is asked of each type, over the fields at the top of its input and over the values in `lines`. `asset` and `changeNoteHash` count once where both lines hold the same value, because the ADR makes them equal there, and each must still differ from every other value of its kind.

`madeFrom` takes `lines` for one field, so `check.py` alone does not see a second change inside a line. `tools/vectors/test_check.py` compares each case of `0x0801` and `0x0802` with the table of its issue, value by value, and fails for a case of these two labels that the table does not have.

### The number of a note

`depositNumber` in `0x0108` is the number of ADR-113 point 6, and `asset` must fit it:

| Number | What it numbers | Asset |
| --- | --- | --- |
| 1 to 2^32 - 1 | A deposit | That of the vault, never 0 |
| 2^32 + 1 to 2^33 - 1 | A released SIETCH entry | 0 |
| 2^48 + 1 to 2^48 + 2^47 - 1 | A payment from a reserve | 0 |

The numbers 2^48 + 2^32 x r with r from 1 on are in no range, because they would be sequence number 0 of reserve r, and have the reason `deposit-number`.

0 and 2^32 are in no range of the ADR and have the reason `deposit-number`, whatever the asset is. An asset that does not fit its number has the reason `asset`, which is a reason of `0x0108` only: asset 0 with a deposit number, or another asset with a number from 2^32 + 1 on.

ADR-113 keeps the numbers 2^40 to 2^40 + 2^39 - 1 free, and a published case cannot change. So `check.py` refuses a case of `0x0108` with such a number, good or refused.

### Posted data, order hash and node name

`0x0701` is the data posted for each root, `0x0803` the order hash and `0x0806` the node name. The words are those of ADR-101: section 8 for the posted data, section 13 for the order hash and section 9 for the node name. They alone say how each value is laid out. ADR-113 points 6 and 7 change the numbers in a row `0x0006` and the order of the rows in a block.

| Name | In | Words of the ADR |
| --- | --- | --- |
| `interfaceVersion` | Header of `0x0701` | Interface version |
| `generation` | Header of `0x0701` | Generation |
| `restartNumber` | Header of `0x0701`, row `0x0008` | Restart number. In the row: restart |
| `rootHeight` | Header of `0x0701` | Root height |
| `parentRootHash` | Header of `0x0701` | Parent root hash |
| `firstSietchBlockNumber` | Header of `0x0701` | First Sietch block |
| `lastSietchBlockNumber` | Header of `0x0701` | Last Sietch block |
| `rows` | `0x0701` | Rows |
| `numberOfRows` | `0x0701`, in a refused case only | Number of rows |
| `rowType` | Every row | Row type |
| `sietchBlockNumber` | Row `0x0001` | Number |
| `sietchBlockHash` | Row `0x0001` | Hash |
| `ethereumBlockNumber` | Row `0x0001` | Ethereum block it names |
| `marker` | Rows `0x0002`, `0x0004`, `0x0005` and `0x0007` | Marker |
| `noteHash0` | Row `0x0002` | Output 0 |
| `noteHash1` | Row `0x0002` | Output 1 |
| `lowerMarker` | Row `0x0003` | Lower marker |
| `higherMarker` | Row `0x0003` | Higher marker |
| `noteHash` | Rows `0x0003` and `0x0006` | New note. In `0x0006`: note hash |
| `linePart` | Rows `0x0004` and `0x0005` | Part |
| `batchNumber` | Rows `0x0005` and `0x0008` | Batch number. In `0x0008`: batch |
| `depositNumber` | Row `0x0006` | Deposit number |
| `queue` | Row `0x0007` | Queue |
| `requestNumber` | Row `0x0007` | Request number |
| `lineIndex` | Row `0x0008` | Line index |
| `lineId` | Row `0x0008` | Line ID |
| `parentBlockHash` | `0x0803` | Hash of the parent block |
| `transactionHash` | `0x0803` | Transaction hash |
| `linkKey` | `0x0806` | Link key |

* `rows` is a list of objects in the order of the posted data. It may be empty. Each row has `rowType` and the fields of its type, and no other field. Rows `0x0004` and `0x0005` also have the eight fields of a line `0x0302`, in the same object.
* `rowType` and `linePart` are hex of two bytes. `queue` is decimal text, as in `0x0407`: 1 is the normal queue and 2 the reopened one.
* A case gives no number of rows: the programs count them. Only a refused case has `numberOfRows`, at the top of its input. That number then stands in the header in place of the real one. `extraBytes` holds bytes that follow the last row.
* `depositNumber` is the number of ADR-113 point 6, see "The number of a note". A row holds no asset.
* `rows`, `rowType` and `linePart` stand in no case of another label than `0x0701`, `transactionHash` in none of another label than `0x0803`, and `parentBlockHash` in none of another label than `0x0803` and `0x0804`.

The case `posted-data-first-root` is a sample of bytes and no real history: request 3 cannot be reopened before a root has answered it. Two things in it are equal on purpose. The marker of the transfer in block 2 is also that of normal request 1 in block 5, and two lines of one withdrawal have the same asset and the same change note hash. Its two payments stand in the order of their messages and not by number, as ADR-113 point 7 says.

**How the order of transactions is read.** The six good cases of `0x0803` are the same three transaction hashes under two parent blocks. In a Sietch block the transactions stand by their order hash, lowest first (ADR-101 section 13). So they stand by the `result` of their cases, and no case has a field for the order. The three stand in another order under each parent, and neither is the order of the transaction hashes themselves, forwards or backwards. So a program that sorts by the wrong value is found.

The reasons of a refused case:

| Reason | In | The fault |
| --- | --- | --- |
| `length` | All three | One hex field is one byte short or long |
| `length` | `0x0701` | `numberOfRows` is above the real number, so bytes are missing |
| `leftover` | `0x0701` | `numberOfRows` is below the real number, or a byte follows the last row |
| `version` | `0x0701` | Another interface version |
| `unknown-code` | `0x0701` | A row type, a part or a queue that the ADR does not have |
| `deposit-number` | `0x0701` | A number of a row `0x0006` that is in no range of ADR-113 point 6 |

No case has rows in a wrong order, the markers of a merge in a wrong order, or a line with share 0 or a wrong fee. ADR-101 does not say who refuses these in posted data, and a published case cannot change.

`labels.json` gives `0x0701` no length, and still `check.py` asks for a refused case that is one byte short and one that is long. It also asks that:

* each row type stands in a good case
* a good case has only the row types, parts and queues of the ADR. A refused case may have another. A row of an unknown type has the fields of the row that it is made from
* one good case has a row of every type, and in it all numbers and all hex values differ, over the header and all rows together. `rowType` and `linePart` are exempt
* no row has a `depositNumber` that ADR-113 keeps free, in a good case or in a refused one

`madeFrom` takes `rows` for one field, so `check.py` alone does not see a second change inside the rows. `tools/vectors/test_check.py` compares each case of the three labels with the tables of its issue, value by value, and fails for a case of these labels that the tables do not have.

### Block hash

`0x0804` is the block hash. It is worked out from the header of a Sietch block alone, so a case holds the header and no content: `contentLength` and `contentHash` are values like any other. The words are those of ADR-101 section 13, which alone says how each value is laid out. ADR-113 point 8 changes the content of a block. The header keeps its layout.

| Name | In | Words of the ADR |
| --- | --- | --- |
| `interfaceVersion` | Header | Interface version |
| `generation` | Header | Generation |
| `restartNumber` | Header | Restart number |
| `sietchBlockNumber` | Header | Block number (height) |
| `timeInMilliseconds` | Header | Time in milliseconds |
| `epoch` | Header | Epoch |
| `view` | Header | View |
| `leaderName` | Header | Name of the leader |
| `parentView` | Header | View of the parent block |
| `parentBlockHash` | Header | Hash of the parent block |
| `ethereumBlockNumber` | Header | Named Ethereum block: number |
| `ethereumBlockHash` | Header | Named Ethereum block: hash |
| `ethereumBlockTime` | Header | Named Ethereum block: time in seconds |
| `oldTipNumber` | Header | Old tip: number |
| `oldTipHash` | Header | Old tip: hash |
| `lastOldBlockNumber` | Header | Last old block that is carried over up to here |
| `lastOldBlockRestartNumber` | Header | Restart number of the last old block |
| `placeInNextOldBlock` | Header | Place in the next old block |
| `noteTreeRoot` | Header | Note tree root |
| `spendLabelTreeRoot` | Header | Spend label tree root |
| `disputedTreeRoot` | Header | Disputed tree root |
| `depositTreeRoot` | Header | Deposit tree root |
| `notesInTree` | Header | Notes in the tree |
| `highestDepositWithNote` | Header | Highest deposit with a note |
| `lastNormalRequestRead` | Header | Last normal request read |
| `lastReopenedPlaceRead` | Header | Last place read in the reopened queue |
| `highestBatchNumber` | Header | Highest batch number |
| `openProofBytes` | Header | Open proof bytes, U |
| `gasPrice` | Header | Ethereum gas price for the quote, in wei |
| `numberOfDatabases` | Header, in a refused case only | Number of databases, d |
| `numberOfVaults` | Header, in a refused case only | Number of vaults, v |
| `contentLength` | Header | Length of the content |
| `contentHash` | Header | Content hash `0x0805` |
| `databases` | Header | Databases |
| `root` | Database | Root over its operations |
| `secondRoot` | Database | Second root or zero |
| `firstOperationKept` | Database | First operation kept |
| `numberOfOperations` | Database | Number of operations |
| `quotes` | Header | Quote, by asset number, lowest first |
| `asset` | Quote | Asset |
| `quickUse` | Quote | Quick use after this block |
| `quickRoom` | Quote | Quick room |
| `price` | Quote | Price: smallest units of the asset for 10^18 wei |

* `databases` and `quotes` are lists of objects in the order of the header. Each database has its four fields and each quote its four, and no other.
* A case gives no number of databases and no number of vaults: the programs count the lists. Only a refused case has `numberOfDatabases` or `numberOfVaults`, at the top of its input. That number then stands in the header in place of the real one. `extraBytes` holds bytes that follow the last quote.
* For a wrong count, the length which both counts give is compared with the bytes before any entry is read (ADR-101 section 0 rule 6): `length` if bytes are missing, `leftover` if some are left. Otherwise a wrong `numberOfDatabases` would move the quotes, and two programs could give two reasons.
* `timeInMilliseconds`, `epoch`, `view`, `leaderName`, `parentView`, `oldTipNumber`, `oldTipHash`, `lastOldBlockNumber`, `lastOldBlockRestartNumber`, `placeInNextOldBlock`, `highestDepositWithNote`, `lastNormalRequestRead`, `lastReopenedPlaceRead`, `highestBatchNumber`, `openProofBytes`, `gasPrice`, `contentLength`, `contentHash`, `databases`, `root`, `secondRoot`, `firstOperationKept`, `numberOfOperations`, `quotes`, `quickUse`, `quickRoom`, `price`, `numberOfDatabases` and `numberOfVaults` stand in no case of another label than `0x0804`.

Each good case has two databases: the chain keeps QMDB in two databases (SIE-249), and ADR-101 says that a block with another number is invalid. So its sample with one database is in no shared case. A program's own test may use it.

`block-header-all-different` is a carry block with every field filled, two databases and three vaults. Its values differ from each other, and so do the two counts, so a program that swaps two of them gets another hash. `block-header-ordinary` is no carry block, and its second roots are zero. The three cases `block-header-other-view`, `block-header-other-leader` and `block-header-other-restart-number` differ from it in that one value, and ADR-101 asks for other block hashes there. The hex values are patterns, and no case holds a worked-out value: `contentHash` is not the hash of a real content.

The reasons of a refused case:

| Reason | The fault |
| --- | --- |
| `length` | One hex field is one byte short or long, or a count is so high that bytes are missing |
| `leftover` | A count is so low that bytes are left, or a byte follows the last quote |
| `version` | Another interface version |
| `position` | The first operation kept is not lower than the number of operations. It is a place in a list of operations, so it has no reason of its own |
| `order` | Two quotes are swapped |

Some faults are in no case:

* more operations than Commonware allows, because the ADR gives no number for that limit
* a price of 0, carry fields filled outside a carry block and a wrong number of vaults for the generation, because they need the state, the parent block or the network file, which the header alone does not show
* the same asset twice in the quotes, because the ADR says "lowest first" and does not name this case, and a published case cannot change

`labels.json` gives `0x0804` no length, and still `check.py` asks for a refused case that is one byte short and one that is long. It also asks that:

* a good case has each `firstOperationKept` below its `numberOfOperations`, and its quotes by asset number
* one good case has all numbers and all hex values different, over the header and both lists together, and other numbers of databases and vaults

`madeFrom` takes `databases` and `quotes` for one field each, so `check.py` alone does not see a second change inside one of them. `tools/vectors/test_check.py` compares each case of `0x0804` with the tables of SIE-746, value by value, and fails for a case of this label that the tables do not have.

### Events, the sanctions question and calls

Thirty-two things of ADR-101 section 10 have cases and no label number: the events `Deposited`, `RootRejected`, `RootVoided`, `RootDelayed`, `PayoutRefused`, `ExitEntry`, `RootLanded`, `RootConfirmed`, `VotePassed`, `BackupSwitched`, `QuickLanded`, `Paid`, `ForcedRevealed`, `ExitRevealed`, `RequestReopened`, `ValidatorChangeScheduled`, `ClosingStarted`, `DataPosted`, `RootFinished`, `QuickRejected`, `PaymentFailed`, `Sealed`, `KeyTakenOver`, `VoteEnded`, `ExitOpened`, `PayAddressSet`, `ListCreated` and `ListUpdated`, the question `isSanctioned`, and the inputs of the calls `refundDeposit`, `payExit` and `collectDepositFee`. A case holds the name in `label` in place of a number, spelled as here. `check.py` holds the thirty-two names. `labels.json` holds none of them, because it equals the label table of the ADR.

* The fields of a deposit record, of a record `0x0602` and of a line stand at the top of the input, with the names that they have in `0x0601`, `0x0602` and `0x0302`. A case gives no note hash of a deposit record, as in `0x0601`.
* `Deposited` has the fields of the deposit record and `caller`. `collectDepositFee` has the fields of the deposit record alone. `refundDeposit` has them with `oneTimeKey`, `salt`, `keyPath` and `receiver`. Its key path is a pattern and leads to no root: the case shows the order of the input and no call that a vault accepts.
* `payExit` has `marker`, `entryKind` and the fields of what follows the marker: a line for the kinds 2 and 3, a record `0x0602` for the kinds 4 and 5, a deposit record for kind 6. `entryKind` is no part of the bytes. It says which row of the ADR's table is meant, because the contract takes the kind from the entry that it has stored. For kind 5 the `kind` of the record says which record follows: 2 is a claim record and 1 a request record.
* `marker` in `payExit` is given once. With a line or a record `0x0602` it is the marker in front and also the one in the line or the record.
* `kind` keeps its meaning: the kind of a record `0x0602`. The kind of an exit entry is `entryKind`, in `ExitEntry` and in `payExit`.
* A case of `ExitEntry` gives every value of the event, also one that the ADR makes zero or equal to another. The programs fill in none. `oldSpend1` is hex in every case, also for kind 4, where it holds the request number: the input gives the whole value with its zero bytes. `payHash` is given, as a pattern.
* For the three calls, the bytes are the inputs in the ADR's order without padding, and not Ethereum's call data (SIE-232 rule 10). Every wrong length of the thirty-two names has the reason `length`, never `leftover`.
* `RootLanded`, `RootConfirmed`, `VotePassed` and `BackupSwitched` have the layouts of ADR-118. `RootLanded` has the fields of `0x0501` at the top and `time`. It gives no root hash: the programs work it out.
* `VotePassed` has the fields of the action `0x0508` at the top, its own values included, and the six other values of the event. A good case has a code of the list of 27. A good case in which all numbers differ and all hex values differ is asked of it over the fields that every action has and these six, not over an action's own values, which are asked for each code under `0x0508`.
* `QuickLanded`, `Paid`, `ForcedRevealed`, `ExitRevealed`, `RequestReopened`, `ValidatorChangeScheduled` and `ClosingStarted` have the layouts of ADR-119. `ForcedRevealed` and `ExitRevealed` have the fields of a record `0x0602` at the top. `QuickLanded` has all lines of the batch in `lines`, as in `0x0303`, those that are left out too. `ValidatorChangeScheduled` has `seats`, as in `0x0503`. It gives no set hash: the programs work it out. `Paid` gives `lineId` as a pattern.
* `DataPosted`, `RootFinished`, `QuickRejected`, `PaymentFailed`, `Sealed`, `KeyTakenOver`, `VoteEnded`, `ExitOpened`, `PayAddressSet`, `ListCreated` and `ListUpdated` have the layouts of ADR-122. `ListCreated` has `addresses`, as in `0x050d`, and `ListUpdated` has the fields of `0x050e` at the top. Neither gives a state hash: the programs work it out. `VoteEnded` has `voteResult` and not `result`, which is a key of the published file.

The words are those of ADR-101 section 10, and of ADR-119 for the values of its events. ADR-101 alone says how each value is laid out, except in the four events of ADR-118, the seven of ADR-119 and the eleven of ADR-122, whose layouts those ADRs give. The words for the values of the eleven are those of ADR-122. A name that a table above has keeps its meaning and its form.

| Name | In | Words of the ADR |
| --- | --- | --- |
| `caller` | `Deposited` | Caller: the address that called `deposit` |
| `rootHash` | `RootRejected`, `RootVoided`, `RootDelayed`, `RootConfirmed` | Root hash |
| `restartNumber` | `RootRejected`, `RootVoided`, `BackupSwitched`, `QuickLanded` | New restart number. In `QuickLanded` the restart number |
| `ownerSeats` | `RootDelayed`, `VotePassed` | Owner seats: the map, as its byte |
| `watcherSeats` | `RootDelayed`, `RootConfirmed`, `VotePassed` | Watcher seats: the map, as its byte |
| `validatorSeats` | `VotePassed` | Validator seats: the map, as 4 bytes. The lowest bit is seat 0 |
| `takesEffectAt` | `VotePassed` | Takes effect at |
| `lapsesAt` | `VotePassed` | Lapses at |
| `endsAt` | `VotePassed` | Ends at |
| `time` | `RootLanded` | Time: of the block in which the root landed |
| `route` | `PayoutRefused`, `Paid` | Route: the code |
| `marker` | `PayoutRefused`, `ExitEntry`, `payExit`, `Paid` | Marker, marker of the entry |
| `lineId` | `PayoutRefused`, `Paid` | Line ID. In `PayoutRefused` zero for routes 5 and 6 |
| `receiver` | `PayoutRefused`, `ExitEntry`, `refundDeposit` | Receiver, receiver in the entry |
| `entryKind` | `ExitEntry`, `payExit` | Kind: 2 to 6, or in `ExitEntry` 0 after the claim was cancelled |
| `payHash` | `ExitEntry` | Hash of what `payExit` is given |
| `amount` | `ExitEntry` | Amount owed. For a refund the amount credited |
| `age` | `ExitEntry` | Age |
| `filedAt` | `ExitEntry` | Time of filing |
| `owner` | `ExitEntry` | Owner in the entry |
| `withdrawalAge` | `ExitEntry` | Older age only: age of W, the root in which the withdrawal stands. 0 means that no older age stands |
| `oldMarker1` | `ExitEntry` | Older age only: marker of the first old note |
| `oldSpend1` | `ExitEntry` | Older age only: its line ID. For kind 4 the request number |
| `oldMarker2` | `ExitEntry` | Marker of the second old note, or zero |
| `oldSpend2` | `ExitEntry` | Its line ID, or zero |
| `vault` | `ExitEntry` | Vault: the vault's number. 0 after the claim was cancelled |
| `address` | `isSanctioned` | The address |
| `oneTimeKey` | `refundDeposit` | One-time key |
| `salt` | `refundDeposit` | Salt |
| `keyPath` | `refundDeposit` | Key path |
| `batchNumber` | `QuickLanded` | Batch number |
| `lines` | `QuickLanded` | All lines of the call in their order |
| `landingTime` | `QuickLanded` | Landing time |
| `lander` | `QuickLanded` | Lander |
| `quickNumber` | `QuickLanded` | Quick number |
| `leftOut` | `QuickLanded` | Lines left out: the map, as 4 bytes. The lowest bit is the first line |
| `amountSent` | `Paid` | Amount sent |
| `quickFee` | `Paid` | Quick fee |
| `tip` | `Paid` | Tip |
| `sender` | `Paid` | Sender |
| `landerPart` | `Paid` | Part recorded for the lander |
| `amountOwed` | `Paid` | Amount still owed |
| `requestNumber` | `RequestReopened` | Request number |
| `place` | `RequestReopened` | Place in the reopened queue |
| `seats` | `ValidatorChangeScheduled` | The 20 pairs of keys, seat 0 first |
| `startTime` | `ValidatorChangeScheduled`, `ClosingStarted` | Start time |
| `uploader` | `DataPosted` | Uploader |
| `uploadNumber` | `DataPosted` | Upload number |
| `blobs` | `DataPosted` | The versioned hashes |
| `rootHash` | `RootFinished`, `ExitOpened` | Root hash. In `ExitOpened` the hash of F |
| `rootHeight` | `RootFinished` | Height |
| `quickNumber` | `QuickRejected` | New Quick number |
| `lineId` | `PaymentFailed` | Line ID |
| `receiver` | `PaymentFailed` | Receiver |
| `seal` | `Sealed` | Seal |
| `time` | `Sealed`, `ExitOpened` | Time |
| `marker` | `KeyTakenOver` | Marker |
| `sender` | `KeyTakenOver` | Sender |
| `actionNumber` | `VoteEnded` | Action number |
| `voteResult` | `VoteEnded` | Result: the code. 1 carried out, 2 cancelled, 3 vetoed |
| `slhDsaKey` | `PayAddressSet` | SLH-DSA key of the seat |
| `payAddress` | `PayAddressSet` | Pay address |
| `messageNumber` | `PayAddressSet` | Number |
| `fileDate` | `ListCreated` | File date |
| `addresses` | `ListCreated` | The addresses |

A refused case of a name has the fields of its `madeFrom` case and exactly one more, which names the fault. The programs build the faulty bytes from it. There are two exceptions, which have none of the four fields below because the list itself is the change. One is a case of `QuickLanded` with the reason `line-count` whose `lines` has no entry or more than 32. The other is a case of `ListCreated` or `ListUpdated` with the reason `length` whose list (in `ListUpdated` both lists together) has no address, or exactly one address with a length that is no multiple of 20 bytes beside others of 20 bytes. The programs build the rest of the event data to fit that list.

| Field | Content | Reason |
| --- | --- | --- |
| `extraBytes` | These bytes follow at the end. At least one byte | `length` |
| `missingBytes` | So many bytes are missing at the end, as decimal text. At least 1 | `length` |
| `recordLength` | `Deposited` only: the number in the length field of the record, as decimal text. The event data keeps its length | `length` |
| `changedByte` | An object with `offset` and `value` and nothing else: this byte of the event data or of the question has another value. `offset` is decimal text and counts from 0. `value` is one byte as hex | `padding`, `length`, `seats`, `unknown-code`, `version`, `root-hash`, `line-count`, `set-hash` or `state-hash`, see below |

* A good case has none of the four. Apart from the exceptions above, a refused case of a name has the reason that the table gives for its field. A good `QuickLanded` has 1 to 32 lines.
* `changedByte` goes with `padding` in the twenty-eight events and `isSanctioned`, with `length` in `RootLanded`, `VotePassed`, `QuickLanded`, `ForcedRevealed`, `ExitRevealed`, `ValidatorChangeScheduled`, `DataPosted`, `ListCreated` and `ListUpdated`, with `seats` in `VotePassed`, with `unknown-code` in `Deposited`, `PayoutRefused`, `ExitEntry`, `isSanctioned`, `VotePassed`, `Paid`, `ForcedRevealed`, `ExitRevealed` and `VoteEnded`, with `version` in `Deposited` and `VotePassed`, with `root-hash` in `RootLanded`, with `line-count` in `QuickLanded`, with `set-hash` in `ValidatorChangeScheduled`, and with `state-hash` in `ListCreated` and `ListUpdated`. It stands in no case of the three calls: their input has no fixed byte of its own.
* With the reason `padding` the `value` is never `0x00`, which a padding byte has already. With the others it may be, as in route 0 or note version 0.
* `root-hash` is only for `RootLanded`: the root hash in the event data is not that of the message.
* `set-hash` is only for `ValidatorChangeScheduled`: the set hash in the event data is not that of the keys in it.
* `state-hash` is only for `ListCreated` and `ListUpdated`: the state hash in the event data is not that of the addresses, or of the message, in it.
* In the events of ADR-122 a changed byte refused as `length` is in the number of hashes of `DataPosted` or in the length field of `addresses` or `message`. As `unknown-code` it is the result of `VoteEnded`.
* In the events of ADR-119 a changed byte refused as `line-count` is in the map of lines left out and sets a bit for a line that the batch does not have. As `length` it is in the length field of a `bytes` value. As `unknown-code` it is the route of `Paid` or a kind of record that does not fit the name of the event.
* `missingBytes`, `recordLength`, `changedByte` and the reason `padding` stand in no case of a label number. `extraBytes` stands there as before.
* `changedByte` is the only place in a file of inputs where an offset stands, because there the offset is the fault itself.

`check.py` asks of each name what it asks of a label with a fixed length: a good case, a refused case with `missingBytes` of 1 and one with exactly one byte in `extraBytes`. `payExit` is one layout for each kind of exit entry. `check.py` holds the kinds 2 to 6 of "What `payExit` takes", asks the three cases of each kind, and takes a good case of `payExit` only with a kind of that list. Kind 5 needs a good case with a claim record and one with a request record. `PayoutRefused` and `Paid` each need a good case of each of the routes 1 to 6, and `VoteEnded` one of each of the results 1 to 3, with no other result in a good case. A good `ListCreated` has at least 1 address, a good `ListUpdated` at least 1 in both lists together, each of 20 bytes. A good case in which all numbers differ and all hex values differ is asked of each name, and of each kind of `payExit`.

ADR-117 says which bytes of the six events and the question are fixed, and that a reader refuses another value in one of them. ADR-118 says it for `RootLanded`, `RootConfirmed`, `VotePassed` and `BackupSwitched`. ADR-119 says it for its seven events. ADR-122 says it for its eleven events. In `RootRejected`, `RootVoided`, `RootDelayed` and `ExitEntry`, for each padded value one published case changes the padding byte directly in front of it, and one case of each event changes the first byte of a padded word. The cases for the padding of `Deposited`, `PayoutRefused` and the question, for the label and the note version of the record in `Deposited`, for an unknown route or kind, for the first 4 bytes of the question and for the zero bytes in front of a request number in `oldSpend1` are published too. No case with `changedByte` changes byte 95 of `Deposited`, the length of the record, which the cases with `recordLength` change, or the deposit number in the record, which has published cases of `0x0601`. The bits of the two maps of `RootDelayed` that name no seat are not fixed, so no case refuses them.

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

## Waiting cases

A case that a program does not know yet would stop `compare.py`, which runs both programs on `inputs.json`. Until both know it, it waits in a waiting file, in the same form and with the same fields. `check.py` checks the cases of all the files together: an `id` is used once in all of them, `madeFrom` may name a case of another file, and the cases of all of them cover the labels and the names. `compare.py` runs no program on a waiting file and `sietch-vectors.json` holds none of its cases. Once both programs know the cases, they move to `inputs.json` and the waiting file goes.

The tests of both programs work out every case of `inputs-next.json` as soon as it is there, so only cases that both programs can already work out may wait there. Cases with a label that a program does not know yet need a waiting file of their own, which no test of a program reads yet and whose name `check.py` knows.

## Output of a program

A program writes one object with `interfaceVersion` and `cases`, the cases in the order of `inputs.json`, as JSON with an indent of 2 spaces and a final newline. Each case has, in this order, `id`, `label`, `input` as given, and then:

| Case | Fields |
| --- | --- |
| Good | `bytes`: everything that was hashed, label included. `result`: the output of the hash function. `bytes` is left out where nothing was hashed, also for one node |
| Good tree | `bytes` and `result` of the root, then `path` if the case has `pathOf`: the bytes of that path. `bytes` is left out where nothing was hashed |
| Good chain of `0x0702` | `bytes` and `result` of its last step |
| Refused | `refused`: the reason that the program found |
| Refused, of `0x050f`, `0x0510` or `0x0511` | `refused`, then `failure`: the kind that the program found, `undecodable` or `invalid` |
| Good, of a name | `bytes`: the event data, the question or the input of the call. For an event then `topic`: its first topic. There is no `result` |
| Refused, of a name | `bytes`: the faulty data, then `refused`. So core and the contracts can read the faulty bytes from the file |

A good case of `0x0903` also has `keyIndex`, the key index as decimal text, directly after `result`. The program works it out: `inputs.json` does not give it for this label.

A good case of `0x0501`, `0x0502`, `0x0504` to `0x0509`, `0x050b`, `0x050c`, `0x050e`, `0x050f`, `0x0510`, `0x0511`, `0xff01` and `0xff02` also has `signed`, directly after `result`: the 40 signed bytes of ADR-101 section 9. No file of inputs holds it. `0x050d` and `0xff03` have none, because nobody signs them.

A good case of `0x0801` also has `statement`, directly after `result`: the bytes that both proof checks get, by ADR-101 section 11 and ADR-113 point 1. No file of inputs holds it.

## sietch-vectors.json

One object with, in this order, `interfaceVersion`, `counts` and `cases`, as JSON with an indent of 2 spaces and a final newline. `cases` is the common output of the two programs. `counts` is an object from label number or name to the number of its cases, good and refused together, as decimal text. It holds only those that have a case, in the ascending order of their text: the numbers, then the names that start with a capital letter, then the other names.

`test/Vectors.t.sol` counts the cases in this file and compares them with `counts`. It is no test of any label.

## validator-approvals.json

One object with `seats`, `signatures` and `approvals`, in this order, as JSON with an indent of 2 spaces and a final newline. Its values have the forms above. `SOURCES.md` says what the file holds and how it is made.

| Part | An entry |
| --- | --- |
| `seats` | 20 objects, seat 0 first, each with `leanSphincsKey` (40 bytes) and `slhDsaKey` (32 bytes), the names of `0x0503`. An empty seat is all zeros |
| `signatures` | `id`, `seat` as decimal text, `label`, `messageHash`, `message` (the 40 signed bytes) and `signature` (6,772 bytes) |
| `approvals` | `id`, `label`, `messageCase`, `messageHash`, `seats` and `signatures`. A refused one also has `refused`, one of the refusal reasons above, and `madeFrom`, the `id` of the good approval that it is made from |

* `messageCase` is the `id` of the case in `sietch-vectors.json` whose `result` is the message hash.
* `seats` of an approval is the 4-byte seat map as hex. The lowest bit is seat 0, so `0x00000001` is seat 0 and `0x00080000` is seat 19.
* `signatures` of an approval lists the `id`s of its signatures in the order of the block. The block is their `signature` bytes, one after the other.
* A key stands in the file once, in `seats`, and a signature once, in `signatures`.

`test/ValidatorApprovalVectors.t.sol` checks the file. `check.py` and `compare.py` do not read it.

## root-landings.json

One object with `sampleSet`, `world`, `roots` and `signatures`, in this order, as JSON with an indent of 2 spaces and a final newline. Its values have the forms above. `SOURCES.md` says what the file holds and how it is made.

| Part | Holds |
| --- | --- |
| `sampleSet` | The name of the file with the sample validator set: its `seats` are the keys of the signing set |
| `world` | `chainId`, `rootContract`, `generation`, `deploymentBlockNumber`, `deploymentTime` and `deposits`, a list of objects with `number`, `blockNumber` and `time` |
| `roots` | Root 1, then root 2, each with `id`, `input`, `bytes` (the 564 bytes of the message), `rootHash`, `seats` and `signatures` |
| `signatures` | 28 objects with `id`, `seat` as decimal text, `label`, `messageHash`, `message` (the 40 signed bytes) and `signature` (6,772 bytes) |

* `input` names the fields as the input of a case of `0x0501` in `sietch-vectors.json` does.
* `seats` of a root is the 4-byte seat map as hex. The lowest bit is seat 0.
* `signatures` of a root lists the `id`s of its 14 signatures, lowest seat first. The block is their `signature` bytes, one after the other.

`test/RootLandingVectors.t.sol` checks the file, and `test/utils/RootLandings.sol` reads it. `check.py` and `compare.py` do not read it.

## reserve-entries.json

One object with `reserves`, `keys`, `messages`, `signatures` and `entries`, in this order, as JSON with an indent of 2 spaces and a final newline. Its values have the forms above. `SOURCES.md` says what the file holds and how it is made. An entry is what stands in a Sietch block for one message of a SIETCH reserve: the message, a map of 1 byte and the signatures behind it (ADR-113 point 3).

| Part | An entry |
| --- | --- |
| `reserves` | `reserve`, the reserve number as under "Messages of a SIETCH reserve". `m` and `n`, the M and the N of ADR-113 as decimal text: how many keys must sign, and how many keys the reserve has. `keys`, the `id`s of its N keys, place 0 first |
| `keys` | `id` and `slhDsaKey` (32 bytes) |
| `messages` | The messages of this file's own, each as a program writes a good case of `0x0510`: `id`, `label`, `input`, `bytes`, `result` and `signed` |
| `signatures` | `id`, `key` (the `id` of the key that signed), `label`, `messageHash`, `message` (the 40 signed bytes) and `signature` (7,856 bytes) |
| `entries` | `id`, `reserve`, `label`, one of `messageCase` and `message`, `messageHash`, `map` and `signatures`. A refused one also has `refused`, `failure` and `madeFrom`, the `id` of the good entry that it is made from |

* An entry names its message in exactly one of two fields. `messageCase` is the `id` of a case in `sietch-vectors.json`, and `message` the `id` of one of the `messages` of this file. `label` and `messageHash` of the entry are the label and the `result` of that message. No `id` of this file is the `id` of a published case.
* `map` is the map of 1 byte as hex. The lowest bit is place 0 of the reserve's keys, so `0x01` is place 0 and `0x10` is place 4.
* `signatures` of an entry lists the `id`s of its signatures in the order of the block. The whole entry is the `bytes` of its message, the map and their `signature` bytes, one after the other. An `id` can stand twice in one list.
* A key stands in `keys` once, and a signature in `signatures` once. A new key also stands in the `input` and the `bytes` of each message that names it.
* `failure` says which of the two kinds of ADR-113 a refused entry is, for the entry alone. It is `undecodable` when the entry does not end at its last byte, by "Where an entry ends" of the ADR: the bytes run out, or bytes are left. It is `invalid` when the entry ends there and a rule refuses it.

| `refused` | `failure` | Meaning |
| --- | --- | --- |
| `seats` | `invalid` | The map does not have exactly M bits, or it has a bit from N on |
| `signature` | `invalid` | A signature is not valid over the 40 signed bytes of the message for the key of its place or, behind those of the places, for the new key of its turn |
| `key-count` | `invalid` | A list of new keys names another number of keys than the N of its reserve |
| `length` | `undecodable` | The signatures are not one for each bit of the map and, for a list of new keys, one more for each key that it names |

`key-count` is a reason of this file alone. It is not among the refusal reasons above and `check.py` does not know it: a case of `inputs.json` is one message alone, and the N of a reserve is no part of it.

`tools/vectors/test_reserve_entries.py` and `test/ReserveEntryVectors.t.sol` check the file. `check.py` and `compare.py` do not read it.

## held-balance-histories.json

One object with `histories`, as JSON with an indent of 2 spaces and a final newline. Its values have the forms above. The contracts and core keep the lists Levels and Peaks of a vault and work B out from them (ADR-120 points 1 and 2), and both have to give the same lists, entry for entry. The file follows the ADR and not the code of either.

Each history has a `name` and its `steps`, and starts from an empty vault.

| Field of a step | Content |
| --- | --- |
| `time` | Time of the Ethereum block, in seconds. Never lower than in the step before. Steps of one block have the same time and stand in their order on Ethereum |
| `kind` | `deposit`, `payment` or `question`. A question changes nothing and asks for B at its time |
| `amount` | Of a deposit, the amount credited. Of a payment, all that leaves users' money: amount sent, quick fee and tip. `0` in a question |
| `usersMoney` | Users' money after the step |
| `levels` | Levels after the step: every entry below its length, place 0 first, each with `time` and `level`. Since `time` users' money was never below `level` |
| `peaks` | Peaks after the step, in the same form. `level` was held for 24 hours until `time`, the end of the entry |
| `b` | B at the time of the step: the highest balance held for 24 hours in the last 30 days |

* The length of a list is the number of its entries. What lies above a length in a contract or in a state is not in the file, and neither is what core writes into its state (ADR-120 point 7).
* A deposit or payment of 0 changes nothing.
* The histories of the ADR are its example table, once whole and once without the rows after the payment of 950,000, the payment and deposit of 10,000 in one block in both orders, cases A and B, rows 3, 4 and 13 to 15, and the edges: amount 0, a fall to 0 with a deposit after it, and the amount 2^96 - 1.
* The histories `generated 1` to `generated 4` have 150 steps each. Their steps come from SHA-256 over their number and a counter.

`python3 -B tools/vectors/held_balance.py` checks the file, and with `--write` writes it. It works B out twice, from the lists and from the definition of the ADR, and writes nothing if the two differ at any step. The file is never written by hand. `tools/vectors/test_held_balance.py` and `test/HeldBalanceHistories.t.sol` check the file. `check.py` and `compare.py` do not read it.

## Labels without a contract test

`test/untested-labels.json` lists every label of `labels.json` that no contract test covers (SIE-232 rule 22), each under one of two headings. A new label goes on the list in the change that adds it. The thirty-two names of "Events, the sanctions question and calls" are treated like labels, and what follows says "label" for them too. Each name is an event, the question or a call of a contract, so no name may stand under `never`.

| Heading | An entry | Meaning |
| --- | --- | --- |
| `not yet` | The label number or name and the issue that builds its test, such as `SIE-260` | A contract builds or reads these bytes, or may do so |
| `never` | The label number and a reason of one sentence | No deployed contract reads or writes these bytes |

In doubt a label stands under `not yet`. That only holds up mainnet, while a wrong `never` hides a hash that no test compares with the contract.

A test of a label reads its cases with `vectorCases("0x0108")` from `test/utils/VectorCases.sol`, with the label number or name as a literal string. The helper gives the text of `sietch-vectors.json` and the cases of that label, each with `id`, `at`, `hashed`, `result`, `path` and `refused`. `hashed` is the `bytes` of the case, and `at` is its place in the file: `string.concat(at, ".input.keyRoot")` is the path of one field of its input. A value that the case does not have is empty, and a label without a case reverts. The test works the bytes out with code from `src/`, or reads their fields with it, and compares the result with the case. A search cannot see that, so the reviewer judges it.

`python3 -B tools/vectors/label_tests.py` checks the list. It reads text only and starts no program. It fails if:

* a label of `labels.json` or a name has neither such a call in a Solidity file under `test/` nor a place on the list, or has both
* the list names a label that is neither in `labels.json` nor one of the thirty-two names, or names a label twice
* a name stands under `never`
* a label under `never` stands in the code of a Solidity file under `src/` as a number, such as `0x050f`, `0x050F` or `0x05_0f`, or as a `hex` string of its two bytes, such as `hex"050f"`, `hex'050F'` or `hex"05_0f"`. A longer number or `hex` string that holds the label is not found
* an entry under `not yet` has no issue of the form `SIE-<number>`, or an entry under `never` has no reason
* `vectorCases` stands in a Solidity file under `test/` in any other way than in a call with one label as a literal string, or in its own declaration

A call or a number in a comment or in a string does not count, except that a `hex` string counts in `src/` as said above. The check does not find a label put together from two parts, written as a decimal number or with `\x` escapes: the reviewer of a contract looks for those. `test/VectorCases.t.sol`, with the helper's own tests, is the one file that the check leaves out: no contract code works anything out there.

`python3 -B tools/vectors/label_tests.py --mainnet` also fails for every label under `not yet`, and names it. It is the command for mainnet. Neither the gate nor `tools/ci.sh` runs it, because devnet and testnet do not wait for these tests.

## Adding a case

1. Add it to `inputs.json` with a new `id`, and with `madeFrom` if it is refused. The file with the results is published: cases are only added, never changed or removed. The one exception is a wrong case, which is replaced as `CORRECTIONS.md` says. The refused cases made from a good case that leaves must leave too, which `check.py` finds in `inputs.json` and `published.py` cannot, because the published file has no `madeFrom`.
2. Keys and seeds are obvious patterns such as `00 01 02 ... 1f`, the chain ID is 31337 and the generation 32768 or above.
3. A new field name also goes into `tools/vectors/check.py`.
4. The first case of a label from a later round also takes the label off the list in `check.py`.
5. Run `python3 -B tools/vectors/compare.py --write`, then `python3 -B tools/vectors/check.py` and `python3 -B tools/vectors/published.py BASE`.
6. A longer `sietch-vectors.json` alone changes no number of `.gas-snapshot`: the tests that read it are left out of the comparison. If the same change adds or changes a test or a contract, run `python3 tools/gas-snapshot.py` to write the numbers again, with the Foundry version that the main `README.md` names under "Gas snapshots".

A case that a program does not know yet goes into a waiting file, by steps 1 to 4 alone: it is checked and not published. When both programs know the cases that wait, move them to the end of `inputs.json`, remove the waiting file and go on with steps 5 and 6, all in one commit.
