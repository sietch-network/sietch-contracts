# Sources

Interface version: `0x0100`.

Outside sources of the test vectors and their programs:

| Source | Commit | Date of the commit | Used by |
| --- | --- | --- | --- |
| [leanSPHINCS, list of known answers](https://raw.githubusercontent.com/ethereum/lean-sphincs/f563f22fd4c0b08921627a74915a1b9e7422285d/formal/Tests/Vectors.lean) | `f563f22fd4c0b08921627a74915a1b9e7422285d` | 2026-12-23 | `tools/vectors/a/main.py`, `tools/vectors/b/known-answers.ts` |

## nist-slh-dsa-sha2-128s.json

NIST's signature verification cases for SLH-DSA-SHA2-128s (FIPS 205), taken from the sample files of its ACVP server.

| What | Value |
| :--- | :---- |
| Address | https://github.com/usnistgov/ACVP-Server |
| File | `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` |
| Commit | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` |
| Commit date | 2026-12-01 |
| Downloaded | 2026-12-25 |
| Size of the source file | 30,797,642 bytes |
| SHA-256 of the source file | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` |
| License | The notice below, from the section "License" of the repository's `README.md`. The repository has no license file |

The source file is not kept here. Download it from

```
https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
```

compare its SHA-256 with the one above, and make our file with

```
python3 tools/vectors/nist-slh-dsa.py <the downloaded file> vectors/nist-slh-dsa-sha2-128s.json
```

The same source gives the same bytes: the SHA-256 of our file is `52940c8d111ae959d36caeb777a02fcea5aad1cd0d9503aa68a6181f6542b70b`.

### What was taken

Three of the 36 groups of the source, each with 14 cases. The script finds a group by its fields `parameterSet` (`SLH-DSA-SHA2-128s`), `signatureInterface` and `preHash`, and fails if its number is another one.

| Group (`tgId`) | `signatureInterface` | `preHash` | Cases (`tcId`) | Cases NIST accepts |
| :--- | :--- | :--- | :--- | :--- |
| 19 | `external` | `pure` | 253 to 266 | 258 and 263 |
| 20 | `external` | `preHash` | 267 to 280 | 271 and 273 |
| 31 | `internal` | `none` | 421 to 434 | 427 and 428 |

### What was changed

Our file is a changed extract of NIST's file, made on 2026-12-25 by `tools/vectors/nist-slh-dsa.py`:

- Of a group only `tgId` and its cases are kept. Of a case only `tcId`, `testPassed`, `reason`, `pk`, `message`, `signature` and, where the source has it, `context` are kept, under NIST's names.
- The fields `sk` and `additionalRandomness` of a case, its private key and its signing randomness, are left out, as are `deferred` and `hashAlg`.
- Every value is text. A byte string is lower-case hex after `0x`, where NIST writes upper-case hex without it. A whole number is written in decimal, and `testPassed` as `"true"` or `"false"`.

### Notice of the source

The National Institute of Standards and Technology is the source of these cases. Its notice:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.

## own-signatures.json

Signatures we made ourselves, on 2026-12-25, for the tests of the two signature verifiers. Every entry signs the same 40 bytes:

| What | Value |
| :--- | :---- |
| Prefix | ASCII `SIETCH`, 6 bytes |
| Label | `0x0501` |
| Message hash | The 32 bytes `a0 a1 a2 ... bf` |

The seeds are obvious patterns and are never used on a network. The file holds no seed and no private key.

| `id` | Signature | Seed |
| :--- | :--- | :--- |
| `lean-sphincs` | leanSPHINCS, profile `STANDARD` | The 32 bytes `00 01 02 ... 1f` |
| `slh-dsa-context-sietch` | SLH-DSA-SHA2-128s, pure mode, context `SIETCH` | The 48 bytes `00 01 02 ... 2f`: SK.seed, SK.prf and PK.seed of FIPS 205, 16 bytes each |
| `slh-dsa-context-other` | The same with the context `sietch` | The same |
| `slh-dsa-context-empty` | The same with an empty context | The same |
| `slh-dsa-pre-hash-sha-256` | The same key and message in pre-hash mode with SHA-256, context `SIETCH` | The same |

### Who signed

| Tool | Version |
| :--- | :--- |
| `vendor/lean-sphincs/sphincs.py` | Unchanged, SHA-256 `d6fab46e5a78d1fffe5c4c21644849a7136e82b73b13c361567d2594a171f27e` |
| Python | 3.15.3 |
| OpenSSL | 4.1.1 of 1 Dec 2026, from Homebrew, on macOS arm64 |
| Node.js | 26.15.0 |
| `@noble/post-quantum` | 0.8.1, `sha512-Z0xcFaLfURnLVOv5cr2a++ISaHxYd8a61lJAYjwMYfEWZvhC6tdaacSK5mIuLTnDEjVNq63CHJv9Y4Xm4rDdvg==` |
| `@noble/hashes` | 2.5.1, `sha512-mhnBGOEFngMqupzVZ3fN0kiDrb5SMM9mXnG3FE4FlUSR+wRlaUr1P5GGvTc7aaiZfW5ZtDwPMILuy7IyNpIE4g==` |

- Each SLH-DSA signature is made twice without random bytes, by OpenSSL and by `@noble/post-quantum`. FIPS 205 then takes PK.seed in their place, so a signature has only one value. The script below stops unless both give the same public key and, for each of the four signatures, the same 7,856 bytes.
- OpenSSL has no pre-hash mode. The script builds the message of that mode as FIPS 205, algorithm 23, says and has OpenSSL sign it as it is. `@noble/post-quantum` has the mode itself.
- The leanSPHINCS signature has one signer only, the copied Python file. No second one is known.
- The 40 signed bytes are put together by the script, not by the contracts, so a test can compare the two.

### How to make the file again

In a new folder outside the repository, install the second library:

```
npm install --save-exact --ignore-scripts @noble/post-quantum@0.8.1 @noble/hashes@2.5.1
```

Save the two files below in that folder and run, with `python3` and `node` on the `PATH`:

```
python3 -I -B own-signatures.py <repository>/vendor/lean-sphincs /opt/homebrew/opt/openssl@4/bin/openssl noble.mjs > <repository>/vectors/own-signatures.json
```

Without `-B`, Python leaves a folder in `vendor/lean-sphincs`, and `tools/check-vendor.py` fails. The leanSPHINCS signature takes some minutes. OpenSSL reads the SLH-DSA key from a file, which the script writes to a temporary folder and removes with it.

The same tools give the same bytes: the SHA-256 of the file is `09d1af53c323844da79139f3ee2302bfdb5671f0b0014af1f583d9d4f026ce3b`.

`own-signatures.py`:

```python
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

lean_sphincs, openssl, noble = sys.argv[1:]
sys.path.insert(0, lean_sphincs)
import sphincs

LABEL = bytes.fromhex("0501")
MESSAGE_HASH = bytes(range(0xA0, 0xC0))
MESSAGE = b"SIETCH" + LABEL + MESSAGE_HASH
LEAN_SPHINCS_SEED = bytes(range(32))
SLH_DSA_SEED = bytes(range(48))
SLH_DSA = "SLH-DSA-SHA2-128s"
SHA_256_OID = bytes.fromhex("0609608648016503040201")


def run(*command):
    return subprocess.run(command, check=True, capture_output=True).stdout


def entry(name, scheme, public_key, context, signature):
    fields = {"id": name, "scheme": scheme, "publicKey": public_key}
    if context is not None:
        fields["context"] = context
    fields |= {"label": LABEL, "messageHash": MESSAGE_HASH, "message": MESSAGE, "signature": signature}
    return {key: value if key in ("id", "scheme") else "0x" + value.hex() for key, value in fields.items()}


public_key, secret_key = sphincs.keygen(LEAN_SPHINCS_SEED, sphincs.STANDARD)
signature = sphincs.sign(secret_key, MESSAGE)
if signature is None or not sphincs.verify(public_key, MESSAGE, signature):
    raise SystemExit("leanSPHINCS gave no signature")
entries = [entry("lean-sphincs", "leanSPHINCS", public_key, None, signature)]

with tempfile.TemporaryDirectory() as folder:
    key = folder + "/key.pem"
    run(openssl, "genpkey", "-algorithm", SLH_DSA, "-pkeyopt", "hexseed:" + SLH_DSA_SEED.hex(), "-out", key)
    public_key = run(openssl, "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]

    def sign(signed, option):
        pathlib.Path(folder, "signed").write_bytes(signed)
        return run(
            openssl, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", folder + "/signed",
            "-pkeyopt", "deterministic:1", "-pkeyopt", option,
        )

    def pure(context):
        return sign(MESSAGE, "hexcontext-string:" + context.hex())

    # The message of the pre-hash mode: 1, the length of the context, the context, the
    # OID of SHA-256, the SHA-256 of the message.
    pre_hash = bytes([1, 6]) + b"SIETCH" + SHA_256_OID + hashlib.sha256(MESSAGE).digest()
    cases = [
        ("slh-dsa-context-sietch", SLH_DSA, b"SIETCH", pure(b"SIETCH")),
        ("slh-dsa-context-other", SLH_DSA, b"sietch", pure(b"sietch")),
        ("slh-dsa-context-empty", SLH_DSA, b"", pure(b"")),
        ("slh-dsa-pre-hash-sha-256", "Hash" + SLH_DSA + " with SHA-256", b"SIETCH", sign(pre_hash, "message-encoding:0")),
    ]

second = [bytes.fromhex(line) for line in run("node", noble, SLH_DSA_SEED.hex(), MESSAGE.hex()).decode().split()]
if second != [public_key] + [case[3] for case in cases] or any(len(case[3]) != 7856 for case in cases):
    raise SystemExit("OpenSSL and @noble/post-quantum differ")
entries += [entry(name, scheme, public_key, context, signature) for name, scheme, context, signature in cases]

json.dump({"signatures": entries}, sys.stdout, indent=2)
print()
```

`noble.mjs`:

```js
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";

const [seed, message] = process.argv.slice(2).map((hex) => Buffer.from(hex, "hex"));
const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(seed);
const print = (bytes) => console.log(Buffer.from(bytes).toString("hex"));
const sign = (signer, context) =>
  print(signer.sign(message, secretKey, { context: Buffer.from(context), extraEntropy: false }));

print(publicKey);
sign(slh_dsa_sha2_128s, "SIETCH");
sign(slh_dsa_sha2_128s, "sietch");
sign(slh_dsa_sha2_128s, "");
sign(slh_dsa_sha2_128s.prehash(sha256), "SIETCH");
```

## backup-approval.json

Signatures we made ourselves, on 2026-12-25, for the tests of the backup approval. Each one is SLH-DSA-SHA2-128s in pure mode with the context `SIETCH`, over 40 signed bytes: ASCII `SIETCH`, a label and a message hash.

| `id` | Seats | Label | Message hash |
| :--- | :--- | :--- | :--- |
| `first-hash-seat-0` to `first-hash-seat-13` | 0 to 13 | `0x0501` | The 32 bytes `c0 c1 c2 ... df` |
| `second-hash-seat-7` to `second-hash-seat-13` | 7 to 13 | `0x0501` | The 32 bytes `e0 e1 e2 ... ff` |
| `first-hash-quick-batch-label-seat-7` | 7 | `0x0502` | The 32 bytes `c0 c1 c2 ... df` |

The entries stand in the file in this order, 22 in all.

Every seat has a key of its own. Its seed is the seat number as one byte, then the 47 bytes `d1 d2 d3 ... ff`: SK.seed, SK.prf and PK.seed of FIPS 205, 16 bytes each. The seeds are obvious patterns and are never used on a network. The file holds no seed and no private key. The first half of a public key is its PK.seed, which FIPS 205 makes public.

### Who signed

OpenSSL, Node.js, `@noble/post-quantum`, `@noble/hashes` and Python, in the versions of `own-signatures.json` above.

- Each signature is made twice without random bytes, by OpenSSL and by `@noble/post-quantum`. The script below stops unless both give the same public key and the same 7,856 bytes.
- The 40 signed bytes are put together by the script, not by the contracts, so a test can compare the two.

### How to make the file again

In a new folder outside the repository, install the second library with the command of `own-signatures.json` above. Save the two files below in that folder and run, with `python3` and `node` on the `PATH`:

```
python3 -I -B backup-approval.py /opt/homebrew/opt/openssl@4/bin/openssl backup-approval.mjs > <repository>/vectors/backup-approval.json
```

OpenSSL reads a key and the signed bytes from files, which the script writes to a temporary folder and removes with it.

The same tools give the same bytes: the SHA-256 of the file is `a5bb3a1e64508e1c507de41c0b36fbd4a7e59df0a392b0f60454d667cf3a42d3`.

`backup-approval.py`:

```python
import json
import pathlib
import subprocess
import sys
import tempfile

openssl, noble = sys.argv[1:]

SLH_DSA = "SLH-DSA-SHA2-128s"
CONTEXT = b"SIETCH"
ROOT = bytes.fromhex("0501")
QUICK_BATCH = bytes.fromhex("0502")
FIRST_HASH = bytes(range(0xC0, 0xE0))
SECOND_HASH = bytes(range(0xE0, 0x100))
GROUPS = [
    ("first-hash", ROOT, FIRST_HASH, range(14)),
    ("second-hash", ROOT, SECOND_HASH, range(7, 14)),
    ("first-hash-quick-batch-label", QUICK_BATCH, FIRST_HASH, [7]),
]


def seed(seat):
    return bytes([seat]) + bytes(range(0xD1, 0x100))


def run(*command):
    return subprocess.run(command, check=True, capture_output=True).stdout


entries = []
with tempfile.TemporaryDirectory() as folder:
    key = folder + "/key.pem"
    for name, label, message_hash, seats in GROUPS:
        message = b"SIETCH" + label + message_hash
        pathlib.Path(folder, "signed").write_bytes(message)
        for seat in seats:
            run(openssl, "genpkey", "-algorithm", SLH_DSA, "-pkeyopt", "hexseed:" + seed(seat).hex(), "-out", key)
            public_key = run(openssl, "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
            signature = run(
                openssl, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", folder + "/signed",
                "-pkeyopt", "deterministic:1", "-pkeyopt", "hexcontext-string:" + CONTEXT.hex(),
            )
            second = run("node", noble, seed(seat).hex(), message.hex()).decode().split()
            if [bytes.fromhex(line) for line in second] != [public_key, signature] or len(signature) != 7856:
                raise SystemExit("OpenSSL and @noble/post-quantum differ")
            fields = {
                "publicKey": public_key, "context": CONTEXT, "label": label,
                "messageHash": message_hash, "message": message, "signature": signature,
            }
            entries.append(
                {"id": f"{name}-seat-{seat}", "scheme": SLH_DSA, "seat": str(seat)}
                | {field: "0x" + value.hex() for field, value in fields.items()}
            )

json.dump({"signatures": entries}, sys.stdout, indent=2)
print()
```

`backup-approval.mjs`:

```js
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

const [seed, message] = process.argv.slice(2).map((hex) => Buffer.from(hex, "hex"));
const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(seed);
const print = (bytes) => console.log(Buffer.from(bytes).toString("hex"));

print(publicKey);
print(slh_dsa_sha2_128s.sign(message, secretKey, { context: Buffer.from("SIETCH"), extraEntropy: false }));
```

## validator-approvals.json

Whole approvals we made ourselves, on 2026-12-26, for the tests of the validators' approval of a root and of a Quick batch: one sample validator set, its leanSPHINCS signatures over the 40 signed bytes of two published messages, and seat maps with their signature blocks, two good ones and eleven that must be refused.

### The sample validator set

Seats 0 to 17 are filled. Seats 18 and 19 are empty: both keys are zeros.

| Key | Seed of a seat |
| :--- | :--- |
| leanSPHINCS, profile `STANDARD` | 32 bytes: the seat number as one byte, then the 31 bytes `b1 b2 b3 ... cf` |
| SLH-DSA-SHA2-128s | 48 bytes: the seat number as one byte, then the 47 bytes `d1 d2 d3 ... ff`, as in `backup-approval.json`. Seats 0 to 13 have the keys of that file |

The seeds are obvious patterns and are never used on a network. The file holds no seed and no private key. It holds no SLH-DSA signature: of that scheme only the keys are made.

### The signatures

Each one signs 40 bytes: ASCII `SIETCH`, a label and a message hash. The hash is the `result` of a published case of `sietch-vectors.json`, which the script reads there by the `id` of the case.

| `id` | Seats | Label | Message hash |
| :--- | :--- | :--- | :--- |
| `root-seat-0` to `root-seat-17` | 0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 15, 16 and 17 | `0x0501` | `result` of the case `root-normal` |
| `quick-batch-seat-0` to `quick-batch-seat-17` | 0 to 17 | `0x0502` | `result` of the case `quick-batch-2` |

The entries stand in the file in this order, 15 and 18 of them, 33 in all. Each signature stands there once, and an approval names it by its `id`.

### The approvals

| `id` | Seats of the map | Signature block | `refused` |
| :--- | :--- | :--- | :--- |
| `root`, label `0x0501` | 0, 1, 2, 4, 5, 7, 8, 9, 10, 12, 13, 15, 16 and 17 | Of these seats, lowest seat first | |
| `quick-batch`, label `0x0502` | 0 to 17 without 3 | Of these seats, lowest seat first | |
| `root-13-seats`, `quick-batch-16-seats` | Seat 9 is left out | Without the signature of seat 9 | `seats` |
| `root-15-seats`, `quick-batch-18-seats` | Seat 3 is added | With the signature of seat 3 at its place | `seats` |
| `root-swapped`, `quick-batch-swapped` | Unchanged | The signatures of seats 4 and 5 have changed places | `signature` |
| `root-bit-20`, `quick-batch-bit-20` | Bit 20 in place of bit 17 | Unchanged | `seats` |
| `root-empty-seat`, `quick-batch-empty-seat` | Bit 18, an empty seat, in place of bit 17 | Unchanged | `seats` |
| `root-label-0504` | Unchanged | Unchanged. Only the label is another one, `0x0504` | `signature` |

They stand in the file in this order: `root`, `quick-batch`, `root-13-seats`, `root-15-seats`, `quick-batch-16-seats`, `quick-batch-18-seats`, `root-swapped`, `quick-batch-swapped`, `root-bit-20`, `quick-batch-bit-20`, `root-empty-seat`, `quick-batch-empty-seat`, `root-label-0504`.

- A refused approval has one fault. Its `madeFrom` names the good one that it is made from, `root` or `quick-batch`, and it has the message hash of that one.
- Seat 17 signs in both good approvals, so that bit 20 or bit 18 can stand in place of the highest bit of the map. Every other signature then keeps its place in the block, and the map is the only fault. The last signature of such a block belongs to no key: bit 20 names no seat, and seat 18 is empty.
- `0x0504` is the label of a validator change, which needs 14 seats as a root does. So the label is the only fault of `root-label-0504`. Its message hash is still the one of the root.

### Limits

- leanSPHINCS has one signer, the copied `sphincs.py`, and no second one is known. The second look is the pinned verifier contract, which is other code: `test/ValidatorApprovalVectors.t.sol` checks each of the 33 signatures with it.
- The published root and the published Quick batch name a pattern as the hash of their signing set, `60 61 62 ... 7f`, and not the hash of this sample set. That is right for checking signatures, and no approval of this file can be used for a whole `landRoot`.

### Who signed

`vendor/lean-sphincs/sphincs.py`, Python, OpenSSL, Node.js, `@noble/post-quantum` and `@noble/hashes`, in the versions of `own-signatures.json` above.

- Each SLH-DSA key is made twice, by OpenSSL and by `@noble/post-quantum`. The script below stops unless both give the same 18 public keys.
- The 40 signed bytes are put together by the script. It takes them neither from the contracts nor from `signed` of the published cases, so a test can compare them.
- Before the script puts a leanSPHINCS signature into the file, `sphincs.py` checks it with the key of its seat.

### How to make the file again

In a new folder outside the repository, install the second library with the command of `own-signatures.json` above. Save the two files below in that folder, make an empty folder for the work of the script, also outside the repository, and run, with `python3` and `node` on the `PATH`:

```
python3 -I -B validator-approvals.py <repository> /opt/homebrew/opt/openssl@4/bin/openssl validator-approvals.mjs <work folder> > <repository>/vectors/validator-approvals.json
```

Without `-B`, Python leaves a folder in `vendor/lean-sphincs`, and `tools/check-vendor.py` fails. OpenSSL hands a private SLH-DSA key from one of its calls to the next through a pipe, and no file holds it.

The script starts one process for each seat, as far as the machine has processors. On 2026-12-26, on 18 processors that other work kept busy, the 18 keys and the 33 signatures took 1,310 seconds, and 1,181 seconds the second time. The work folder gets each public key and each signature as soon as it is made, and nothing of a private key. A run that was cut off goes on from there when it is started again with the same folder: a seat whose key and signatures are all there is not made again. For any other seat the key is made again, because nothing of the private key was kept, and then only the signatures that are missing. With an empty folder everything is made from nothing.

The same tools give the same bytes: the SHA-256 of the file is `6b0574bd90d880e4c6f6d74874e8dc389351e2c101c8f9f29d47c5691ad28430`. On 2026-12-26 the file was made twice from nothing, with all 18 keys and all 33 signatures, and a third time, with Apple's Python 3.9.6, from a work folder in which one key and one signature were missing. All three times it had these bytes.

`validator-approvals.py`:

```python
import json
import multiprocessing
import pathlib
import subprocess
import sys

repository, openssl, noble, work = sys.argv[1:]
sys.path.insert(0, repository + "/vendor/lean-sphincs")
import sphincs

SLH_DSA = "SLH-DSA-SHA2-128s"
ROOT = bytes.fromhex("0501")
QUICK_BATCH = bytes.fromhex("0502")
VALIDATOR_CHANGE = bytes.fromhex("0504")
FILLED = list(range(18))
EMPTY = [18, 19]
# The seats of the good approval of a root, and of a Quick batch.
R = [0, 1, 2, 4, 5, 7, 8, 9, 10, 12, 13, 15, 16, 17]
Q = [seat for seat in FILLED if seat != 3]


def without_seat_9(seats):
    return [seat for seat in seats if seat != 9]


def with_seat_3(seats):
    return sorted(seats + [3])


def seats_4_and_5_swapped(seats):
    return [{4: 5, 5: 4}.get(seat, seat) for seat in seats]


def in_place_of_bit_17(bit, seats):
    return [seat for seat in seats if seat != 17] + [bit]


# The id, the signed message, the label, the seats of the map, the seats whose signatures
# form the block in this order, and the reason of a refused one.
APPROVALS = [
    ("root", "root", ROOT, R, R, None),
    ("quick-batch", "quick-batch", QUICK_BATCH, Q, Q, None),
    ("root-13-seats", "root", ROOT, without_seat_9(R), without_seat_9(R), "seats"),
    ("root-15-seats", "root", ROOT, with_seat_3(R), with_seat_3(R), "seats"),
    ("quick-batch-16-seats", "quick-batch", QUICK_BATCH, without_seat_9(Q), without_seat_9(Q), "seats"),
    ("quick-batch-18-seats", "quick-batch", QUICK_BATCH, with_seat_3(Q), with_seat_3(Q), "seats"),
    ("root-swapped", "root", ROOT, R, seats_4_and_5_swapped(R), "signature"),
    ("quick-batch-swapped", "quick-batch", QUICK_BATCH, Q, seats_4_and_5_swapped(Q), "signature"),
    ("root-bit-20", "root", ROOT, in_place_of_bit_17(20, R), R, "seats"),
    ("quick-batch-bit-20", "quick-batch", QUICK_BATCH, in_place_of_bit_17(20, Q), Q, "seats"),
    ("root-empty-seat", "root", ROOT, in_place_of_bit_17(18, R), R, "seats"),
    ("quick-batch-empty-seat", "quick-batch", QUICK_BATCH, in_place_of_bit_17(18, Q), Q, "seats"),
    ("root-label-0504", "root", VALIDATOR_CHANGE, R, R, "signature"),
]

published = json.loads(pathlib.Path(repository, "vectors/sietch-vectors.json").read_text())["cases"]


def message(label, case, signers):
    """A published message with the 40 bytes that are signed, and the seats that sign them."""
    (found,) = [entry for entry in published if entry["id"] == case]
    if found["label"] != text(label):
        raise SystemExit(case + " has another label")
    message_hash = bytes.fromhex(found["result"][2:])
    if len(message_hash) != 32:
        raise SystemExit(case + " has no hash of 32 bytes")
    signed = b"SIETCH" + label + message_hash
    return {"label": label, "case": case, "hash": message_hash, "signed": signed, "signers": signers}


def text(value):
    return "0x" + value.hex()


def run(*command, given=None):
    return subprocess.run(command, input=given, check=True, capture_output=True).stdout


def slh_dsa_keys():
    seeds = [(bytes([seat]) + bytes(range(0xD1, 0x100))).hex() for seat in FILLED]
    keys = []
    for seed in seeds:
        # The private key goes from one OpenSSL to the next through a pipe and stands in no file.
        private = run(openssl, "genpkey", "-algorithm", SLH_DSA, "-pkeyopt", "hexseed:" + seed, "-outform", "DER")
        keys.append(run(openssl, "pkey", "-inform", "DER", "-pubout", "-outform", "DER", given=private)[-32:])
    second = [bytes.fromhex(line) for line in run("node", noble, *seeds).decode().split()]
    if second != keys or any(len(key) != 32 for key in keys):
        raise SystemExit("OpenSSL and @noble/post-quantum differ")
    return keys


def kept(name):
    return pathlib.Path(work, name)


def keep(name, value):
    """A file gets its name once it is whole, so a run that was cut off leaves no half of one."""
    part = kept(name + ".part")
    part.write_bytes(value)
    part.replace(kept(name))


def lean_sphincs(seat):
    """Makes the leanSPHINCS key of a seat and its signatures, unless `work` holds them all."""
    names = [name for name in MESSAGES if seat in MESSAGES[name]["signers"]]
    files = [f"{name}-seat-{seat}.signature" for name in names]
    if all(kept(file).exists() for file in [f"seat-{seat}.key"] + files):
        return
    seed = bytes([seat]) + bytes(range(0xB1, 0xD0))
    public_key, secret_key = sphincs.keygen(seed, sphincs.STANDARD)
    keep(f"seat-{seat}.key", public_key)
    for name, file in zip(names, files):
        if not kept(file).exists():
            signature = sphincs.sign(secret_key, MESSAGES[name]["signed"])
            if signature is None:
                raise RuntimeError("leanSPHINCS gave no signature")
            keep(file, signature)


MESSAGES = {
    "root": message(ROOT, "root-normal", with_seat_3(R)),
    "quick-batch": message(QUICK_BATCH, "quick-batch-2", FILLED),
}
slh_dsa = slh_dsa_keys()

# One process for each seat, as far as the machine has processors.
with multiprocessing.get_context("fork").Pool() as pool:
    pool.map(lean_sphincs, FILLED, chunksize=1)

keys = [kept(f"seat-{seat}.key").read_bytes() for seat in FILLED]
seats = [{"leanSphincsKey": text(keys[seat]), "slhDsaKey": text(slh_dsa[seat])} for seat in FILLED]
seats += [{"leanSphincsKey": text(bytes(40)), "slhDsaKey": text(bytes(32))} for seat in EMPTY]

signatures = []
for name, signed in MESSAGES.items():
    for seat in signed["signers"]:
        signature = kept(f"{name}-seat-{seat}.signature").read_bytes()
        # Also for what an earlier run left in `work`.
        if len(signature) != 6772 or not sphincs.verify(keys[seat], signed["signed"], signature):
            raise SystemExit(f"the signature {name}-seat-{seat} is not valid")
        signatures.append({
            "id": f"{name}-seat-{seat}", "seat": str(seat), "label": text(signed["label"]),
            "messageHash": text(signed["hash"]), "message": text(signed["signed"]), "signature": text(signature),
        })

approvals = []
for name, signed, label, in_map, in_block, refused in APPROVALS:
    approvals.append({
        "id": name, "label": text(label), "messageCase": MESSAGES[signed]["case"],
        "messageHash": text(MESSAGES[signed]["hash"]),
        "seats": text(sum(1 << seat for seat in in_map).to_bytes(4, "big")),
        "signatures": [f"{signed}-seat-{seat}" for seat in in_block],
    } | ({"refused": refused, "madeFrom": signed} if refused else {}))

json.dump({"seats": seats, "signatures": signatures, "approvals": approvals}, sys.stdout, indent=2)
print()
```

`validator-approvals.mjs`:

```js
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

for (const seed of process.argv.slice(2)) {
  const { publicKey } = slh_dsa_sha2_128s.keygen(Buffer.from(seed, "hex"));
  console.log(Buffer.from(publicKey).toString("hex"));
}
```

## root-landings.json

Two whole roots that can land one after the other, which we made ourselves on 2027-01-01 for the tests of landing a root: the world they are made for, both messages, and for each the leanSPHINCS signatures of 14 seats of the sample set of `validator-approvals.json`.

### The values

The world and the fields of the two messages are those of SIE-717. The layout of a message is ADR-101 section 3, the 40 signed bytes are ADR-101 section 9. The hash of the signing set is Keccak-256 of `0x0503` and the 20 pairs in `seats` of `validator-approvals.json`, and the blob chain of each root is the `result` of a published case: `blob-chain-three-blobs` for root 1, `blob-chain-three-blobs-reordered` for root 2.

The fields that the issue leaves open are patterns of 32 bytes that count up by one, from these first bytes:

| Field | Root 1 | Root 2 |
| :--- | :--- | :--- |
| `lastSietchBlockHash` | `11` | `21` |
| `noteTreeRoot` | `12` | `22` |
| `spendLabelTreeRoot` | `13` | `23` |
| `disputedTreeRoot` | `14` | `24` |
| `withdrawalLinesRoot` | `15` | `25` |
| `requestAnswersRoot` | `16` | `26` |
| `depositTreeRoot` | `17` | `27` |
| `dataHash` | `18` | `28` |

The interface version is `0x0100`, as in `sietch-vectors.json`.

### The keys and the signatures

The seeds of the leanSPHINCS keys are those of the sample set under `validator-approvals.json` above. The script stops unless each key it makes is the one of its seat in that file. It makes no SLH-DSA key: it reads them from that file for the hash of the set. The file holds no seed, no private key and no key at all.

Each root is signed by 14 seats, 28 signatures in all. The `id` of a signature is `root-1-seat-<seat>` or `root-2-seat-<seat>`.

### Limits

- leanSPHINCS has one signer, the copied `sphincs.py`, and no second one is known. The second look is the pinned verifier contract, which is other code: `test/RootLandingVectors.t.sol` checks each of the 28 signatures with it.
- The trees, the data hash and the last Sietch block hash are patterns, and so are the withdrawal lines root and the request answers root. The contract doesn't check them, so no test of a path under one of them can use these roots.

### Who signed

`vendor/lean-sphincs/sphincs.py` with Python, in the version of `own-signatures.json` above. It also works out each Keccak-256.

- The script puts each message and its 40 signed bytes together itself, from the offsets of the ADR. It takes none of them from the contracts, so a test can compare them.
- Before the script puts a signature into the file, `sphincs.py` checks it with the key of its seat.

### How to make the file again

Save the script below in a new folder outside the repository, make an empty folder for the work of the script, also outside the repository, and run:

```
python3 -I -B root-landings.py <repository> <work folder> > <repository>/vectors/root-landings.json
```

Without `-B`, Python leaves a folder in `vendor/lean-sphincs`, and `tools/check-vendor.py` fails.

The script starts one process for each seat, as far as the machine has processors. The work folder gets each public key and each signature as soon as it is made, and nothing of a private key. A run that was cut off goes on from there when it is started again with the same folder: a seat whose key and signatures are all there is not made again. On 2027-01-01 and 2027-01-02, on 18 processors that other work kept busy, the 18 keys and the 28 signatures took 326 seconds, and 222 seconds the second time.

The same tools give the same bytes: the SHA-256 of the file is `36da03b062f522d26b18ab9409170ce1425c985bd39f1221e830ca4f0ad0f183`. The file was made twice, each time from an empty work folder, so with all 18 keys and all 28 signatures made again. Both times it had these bytes.

`root-landings.py`:

```python
import json
import multiprocessing
import pathlib
import sys

repository, work = sys.argv[1:]
sys.path.insert(0, repository + "/vendor/lean-sphincs")
import sphincs

LABEL = bytes.fromhex("0501")
CHAIN_ID = 31337
ROOT_CONTRACT = bytes(range(0xC0, 0xD4))
GENERATION = 0x8001
# Number, Ethereum block, time.
DEPOSITS = [(1, 21_000_100, 1_900_001_200), (2, 21_000_100, 1_900_001_200), (3, 21_014_000, 1_900_168_000)]

# ADR-101 section 3: each field after the label, with its offset and its length. A field of
# bytes stands in the file as hex, a number as decimal text.
LAYOUT = [
    ("interfaceVersion", 2, 2), ("chainId", 4, 32), ("rootContract", 36, 20), ("generation", 56, 2),
    ("kind", 58, 2), ("rootHeight", 60, 8), ("parentRootHash", 68, 32), ("restartNumber", 100, 8),
    ("ethereumBlockNumber", 108, 8), ("ethereumBlockHash", 116, 32), ("ethereumBlockTime", 148, 8),
    ("lastSietchBlockNumber", 156, 8), ("lastSietchBlockHash", 164, 32), ("notesInTree", 196, 8),
    ("noteTreeRoot", 204, 32), ("spendLabelTreeRoot", 236, 32), ("disputedTreeRoot", 268, 32),
    ("withdrawalLinesRoot", 300, 32), ("numberOfLines", 332, 8), ("requestAnswersRoot", 340, 32),
    ("lastNormalRequestAnswered", 372, 8), ("lastReopenedPlaceAnswered", 380, 8),
    ("highestDepositCovered", 388, 8), ("depositTreeRoot", 396, 32), ("dataHash", 428, 32),
    ("blobChain", 460, 32), ("dataLength", 492, 8), ("signingSetHash", 500, 32), ("nextSetHash", 532, 32),
]
# The fields that the issue leaves open, in the order of the message.
FREE = [
    "lastSietchBlockHash", "noteTreeRoot", "spendLabelTreeRoot", "disputedTreeRoot",
    "withdrawalLinesRoot", "requestAnswersRoot", "depositTreeRoot", "dataHash",
]


def text(value):
    return "0x" + value.hex()


def counting(first, length=32):
    return bytes((first + place) % 256 for place in range(length))


def read(name):
    return json.loads(pathlib.Path(repository, "vectors", name).read_text())


sample = read("validator-approvals.json")["seats"]
published = read("sietch-vectors.json")["cases"]
set_hash = sphincs.keccak256(bytes.fromhex("0503") + b"".join(
    bytes.fromhex(seat["leanSphincsKey"][2:]) + bytes.fromhex(seat["slhDsaKey"][2:]) for seat in sample
))


def blob_chain(case):
    (found,) = [entry for entry in published if entry["id"] == case]
    if found["label"] != "0x0702":
        raise SystemExit(case + " is no blob chain")
    return bytes.fromhex(found["result"][2:])


def root(name, signers, free, **own):
    values = {
        "interfaceVersion": bytes.fromhex("0100"), "chainId": CHAIN_ID, "rootContract": ROOT_CONTRACT,
        "generation": GENERATION, "kind": 1, "restartNumber": 1, "lastNormalRequestAnswered": 0,
        "lastReopenedPlaceAnswered": 0, "signingSetHash": set_hash, "nextSetHash": bytes(32),
    } | {field: counting(free + place) for place, field in enumerate(FREE)} | own
    message = bytearray(564)
    message[0:2] = LABEL
    end = 2
    fields = {}
    for field, offset, length in LAYOUT:
        value = values.pop(field)
        written = value.to_bytes(length, "big") if isinstance(value, int) else value
        if offset != end or len(written) != length:
            raise SystemExit(f"{field} does not fit its place")
        end = offset + length
        message[offset:end] = written
        # The generation is decimal text, as in the published cases.
        fields[field] = str(value) if isinstance(value, int) else text(value)
    if values or end != 564 or len(message) != 564:
        raise SystemExit("the fields are not those of the layout")
    root_hash = sphincs.keccak256(bytes(message))
    return {
        "id": name, "signers": signers, "input": fields, "bytes": bytes(message), "hash": root_hash,
        "signed": b"SIETCH" + LABEL + root_hash,
    }


root_1 = root(
    "root-1", [0, 1, 2, 4, 5, 7, 8, 9, 10, 12, 13, 15, 16, 17], 0x11,
    rootHeight=1, parentRootHash=bytes(32), ethereumBlockNumber=21_014_400,
    ethereumBlockHash=counting(0x70), ethereumBlockTime=1_900_172_800, lastSietchBlockNumber=1000,
    notesInTree=10, numberOfLines=2, highestDepositCovered=2,
    blobChain=blob_chain("blob-chain-three-blobs"), dataLength=300_000,
)
root_2 = root(
    "root-2", [0, 1, 3, 4, 6, 7, 8, 9, 11, 12, 13, 14, 16, 17], 0x21,
    rootHeight=2, parentRootHash=root_1["hash"], ethereumBlockNumber=21_021_600,
    ethereumBlockHash=counting(0x90), ethereumBlockTime=1_900_259_200, lastSietchBlockNumber=2000,
    notesInTree=20, numberOfLines=3, highestDepositCovered=3,
    blobChain=blob_chain("blob-chain-three-blobs-reordered"), dataLength=300_001,
)
ROOTS = [root_1, root_2]
SEATS = sorted({seat for held in ROOTS for seat in held["signers"]})


def kept(name):
    return pathlib.Path(work, name)


def keep(name, value):
    """A file gets its name once it is whole, so a run that was cut off leaves no half of one."""
    part = kept(name + ".part")
    part.write_bytes(value)
    part.replace(kept(name))


def key_of(seat):
    return bytes.fromhex(sample[seat]["leanSphincsKey"][2:])


def lean_sphincs(seat):
    """Makes the leanSPHINCS key of a seat and its signatures, unless `work` holds them all."""
    signed = [held for held in ROOTS if seat in held["signers"]]
    files = [f"{held['id']}-seat-{seat}.signature" for held in signed]
    if all(kept(file).exists() for file in [f"seat-{seat}.key"] + files):
        return
    seed = bytes([seat]) + bytes(range(0xB1, 0xD0))
    public_key, secret_key = sphincs.keygen(seed, sphincs.STANDARD)
    if public_key != key_of(seat):
        raise RuntimeError(f"seat {seat} has another key than in validator-approvals.json")
    keep(f"seat-{seat}.key", public_key)
    for held, file in zip(signed, files):
        if not kept(file).exists():
            signature = sphincs.sign(secret_key, held["signed"])
            if signature is None:
                raise RuntimeError("leanSPHINCS gave no signature")
            keep(file, signature)


# One process for each seat, as far as the machine has processors.
with multiprocessing.get_context("fork").Pool() as pool:
    pool.map(lean_sphincs, SEATS, chunksize=1)

roots = []
signatures = []
for held in ROOTS:
    ids = []
    for seat in held["signers"]:
        name = f"{held['id']}-seat-{seat}"
        signature = kept(name + ".signature").read_bytes()
        # Also for what an earlier run left in `work`.
        if kept(f"seat-{seat}.key").read_bytes() != key_of(seat):
            raise SystemExit(f"seat {seat} has another key than in validator-approvals.json")
        if len(signature) != 6772 or not sphincs.verify(key_of(seat), held["signed"], signature):
            raise SystemExit(f"the signature {name} is not valid")
        ids.append(name)
        signatures.append({
            "id": name, "seat": str(seat), "label": text(LABEL), "messageHash": text(held["hash"]),
            "message": text(held["signed"]), "signature": text(signature),
        })
    roots.append({
        "id": held["id"], "input": held["input"], "bytes": text(held["bytes"]),
        "rootHash": text(held["hash"]),
        "seats": text(sum(1 << seat for seat in held["signers"]).to_bytes(4, "big")), "signatures": ids,
    })

world = {
    "chainId": str(CHAIN_ID), "rootContract": text(ROOT_CONTRACT), "generation": str(GENERATION),
    "deploymentBlockNumber": str(21_000_000), "deploymentTime": str(1_900_000_000),
    "deposits": [
        {"number": str(number), "blockNumber": str(block), "time": str(time)}
        for number, block, time in DEPOSITS
    ],
}
document = {"sampleSet": "validator-approvals.json", "world": world, "roots": roots, "signatures": signatures}
json.dump(document, sys.stdout, indent=2)
print()
```

## reserve-entries.json

Whole entries of the SIETCH reserves we made ourselves, on 2027-01-01, for the tests of what reads a Sietch block: two sample reserves with their keys, SLH-DSA-SHA2-128s signatures over the 40 signed bytes of two published payments and of three lists of new keys, and entries, four good ones and eleven that must be refused. An entry is what stands in a block for one message of a reserve: the message, a map of 1 byte and the signatures behind it (ADR-113 point 3).

### The reserves and the keys

| Keys | `id` | M of N | Seed of a key, 48 bytes |
| :--- | :--- | :--- | :--- |
| Reserve 0, places 0 to 4 | `reserve-0-place-0` to `reserve-0-place-4` | 3 of 5 | The place as one byte, then the 47 bytes `31 32 33 ... 5f` |
| Reserve 258, places 0 to 2 | `reserve-258-place-0` to `reserve-258-place-2` | 2 of 3 | The place as one byte, then the 47 bytes `61 62 63 ... 8f` |
| The six new keys | `new-key-0` to `new-key-5` | | Its number as one byte, then the 47 bytes `91 92 93 ... bf` |

A seed is SK.seed, SK.prf and PK.seed of FIPS 205, 16 bytes each. The seeds are obvious patterns and are never used on a network. The file holds no seed and no private key. The first half of a public key is its PK.seed, which FIPS 205 makes public.

### The messages

| Message | Label | Bytes |
| :--- | :--- | :--- |
| `reserve-chain-1-payment` | `0x050f` | Those of the published case with this `id`: payment number 1 of reserve 0 |
| `reserve-payment` | `0x050f` | Those of the published case with this `id`: a payment of reserve 258 |
| `new-keys-4`, `new-keys-5`, `new-keys-6` | `0x0510` | The first 88 bytes of the published case `reserve-chain-3-new-keys`, then the number of keys, then the first 4, 5 or 6 of the new keys |

- The script reads the two payments in `sietch-vectors.json` by their `id`. It stops unless the Keccak-256 that OpenSSL gives their `bytes` is their `result`.
- The three lists of new keys are messages of this file's own, and no published case. Why: the keys in the published lists are patterns such as `50 51 52 ...`, and nobody has a private key for them, so no new key could sign.
- Every other value of the three is that of `reserve-chain-3-new-keys`. So each is number 3 of reserve 0 and names the published `reserve-chain-2-fee-rate` as the message before it, which names `reserve-chain-1-payment`.
- Their hash is the Keccak-256 that OpenSSL gives their bytes. Their `input` is that of `reserve-chain-3-new-keys` in `inputs.json` with the new keys as `newKeys`. `tools/vectors/test_reserve_entries.py` has both vector programs work out the bytes, the hash and the signed bytes from that input.

### The signatures

Each one signs 40 bytes: ASCII `SIETCH`, a label and a message hash.

| `id` | Key | Label | Message |
| :--- | :--- | :--- | :--- |
| `reserve-chain-1-payment-place-0` to `reserve-chain-1-payment-place-4` | Places 0 to 4 of reserve 0 | `0x050f` | `reserve-chain-1-payment` |
| `reserve-chain-1-payment-place-0-label-0511` | Place 0 of reserve 0 | `0x0511` | The same hash |
| `reserve-payment-place-0`, `reserve-payment-place-2` | Places 0 and 2 of reserve 258 | `0x050f` | `reserve-payment` |
| `new-keys-4-place-0`, `new-keys-4-place-2`, `new-keys-4-place-4`, then `new-keys-4-new-key-0` to `new-keys-4-new-key-3` | Places 0, 2 and 4 of reserve 0, then the 4 new keys of the message | `0x0510` | `new-keys-4` |
| The same with `new-keys-5`, to `new-keys-5-new-key-4` | The same places, then the 5 new keys | `0x0510` | `new-keys-5` |
| The same with `new-keys-6`, to `new-keys-6-new-key-5` | The same places, then the 6 new keys | `0x0510` | `new-keys-6` |

They stand in the file in this order, 5, 1, 2, 7, 8 and 9 of them, 32 in all. Each signature stands there once, and an entry names it by its `id`. Place 1 of reserve 258 signs nothing.

### The entries

The map is given as its places and as its byte. The lowest bit is place 0.

| `id` | Message | Places of the map | Signature block | Bytes | `refused`, `failure` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `payment-3-of-5` | `reserve-chain-1-payment` | 0, 2, 4: `0x15` | Of these places, lowest place first | 23,767 | |
| `payment-3-of-5-other-signers` | The same | 1, 2, 3: `0x0e` | Of these places, lowest place first | 23,767 | |
| `payment-2-of-3` | `reserve-payment` | 0, 2: `0x05` | Of these places, lowest place first | 15,911 | |
| `new-keys-3-of-5` | `new-keys-5` | 0, 2, 4: `0x15` | Of these places, then of the 5 new keys in the order of the message | 63,098 | |
| `payment-3-of-5-one-fewer` | `reserve-chain-1-payment` | 0, 4: `0x11`. Place 2 is left out | Without the signature of place 2 | 15,911 | `seats`, `invalid` |
| `payment-3-of-5-one-more` | The same | 0, 1, 2, 4: `0x17`. Place 1 is added | With the signature of place 1 at its place | 31,623 | `seats`, `invalid` |
| `payment-3-of-5-bit-5` | The same | 0, 2, 5: `0x25`. Bit 5 in place of bit 4 | Unchanged | 23,767 | `seats`, `invalid` |
| `payment-3-of-5-swapped` | The same | Unchanged | The signatures of places 0 and 2 have changed places | 23,767 | `signature`, `invalid` |
| `payment-3-of-5-other-label` | The same | Unchanged | In place of the signature of place 0 stands `reserve-chain-1-payment-place-0-label-0511` | 23,767 | `signature`, `invalid` |
| `new-keys-4-keys` | `new-keys-4` | Unchanged | Of places 0, 2 and 4, then of the 4 new keys, all over this message | 55,210 | `key-count`, `invalid` |
| `new-keys-6-keys` | `new-keys-6` | Unchanged | Of places 0, 2 and 4, then of the 6 new keys, all over this message | 70,986 | `key-count`, `invalid` |
| `payment-3-of-5-signature-missing` | `reserve-chain-1-payment` | Unchanged | Without its last signature, that of place 4 | 15,911 | `length`, `undecodable` |
| `payment-3-of-5-signature-extra` | The same | Unchanged | The signature of place 4 stands a second time at its end | 31,623 | `length`, `undecodable` |
| `new-keys-signature-missing` | `new-keys-5` | Unchanged | Without its last signature, that of the fifth new key | 55,242 | `length`, `undecodable` |
| `new-keys-3-of-5-new-keys-swapped` | The same | Unchanged | The signatures of the first and the second new key have changed places | 63,098 | `signature`, `invalid` |

They stand in the file in this order.

- A refused entry has one fault. Its `madeFrom` names the good one that it is made from, `payment-3-of-5` or `new-keys-3-of-5`, and "unchanged" means as in that one.
- Place 4 signs in `payment-3-of-5`, so that bit 5 can stand in place of the highest bit of its map. Every other signature then keeps its place in the block, and the map is the only fault. The last signature of that block belongs to no key: reserve 0 has no place 5.
- The signature under `0x0511` is a good one: the same key signed the same hash under the label of a fee rate. It is shown for a payment, whose label is `0x050f`.
- `new-keys-4` and `new-keys-6` are good messages, and every signature behind them is good. Each is refused only because reserve 0 has 5 keys, and the number of keys in a list must be the N of its reserve. That reason, `key-count`, is described in `README.md` under this file.
- The three entries that cannot be decoded have a map of 3 bits with 2 or 4 signatures behind it, or 3 and 4 signatures where the list names 5 keys. An entry stands alone here, so bytes that are left are as wrong as bytes that run out.

### Limits

- `sietch-vectors.json` does not hold the three lists of new keys, and `compare.py` does not work them out. The test named above does that with both programs each time it runs.
- `check.py` knows neither this file nor the reason `key-count`.
- No code that reads a block has read these entries. No contract reads a message of a reserve, so the faults are found by `test/ReserveEntryVectors.t.sol` from the rules of ADR-113 point 3, and where an entry ends by a decoder in the test named above. The SLH-DSA verifier of the contracts checks every signature.
- An entry is judged alone, by its map, its signatures and the number of its keys. The file names no state of a reserve: neither its last number nor the hash of its last message. `payment-3-of-5` is number 1 of reserve 0 and `new-keys-3-of-5` is number 3, so they fit different states of that reserve.
- The file has none of the cases inside a block that ADR-113 gives to SIE-411, such as a reserve that does not exist, bit 7 of a map, and 0 or 255 keys.

### Who signed

OpenSSL, `@noble/post-quantum`, `@noble/hashes` and Python, in the versions of `own-signatures.json` above, and Node.js 26.15.1.

- Each key and each signature is made twice, the signature without random bytes, by OpenSSL and by `@noble/post-quantum`. The script below stops unless both give the same 14 public keys and, for each of the 32 signatures, the same 7,856 bytes.
- The 40 signed bytes are put together by the script. It takes them neither from the contracts nor from `signed` of the published cases, so a test can compare them.

### How to make the file again

In a new folder outside the repository, install the second library with the command of `own-signatures.json` above. Save the two files below in that folder and run, with `python3` and `node` on the `PATH`:

```
python3 -I -B reserve-entries.py <repository> /opt/homebrew/opt/openssl@4/bin/openssl reserve-entries.mjs > <repository>/vectors/reserve-entries.json
```

OpenSSL reads a key, the bytes to hash and the signed bytes from files, which the script writes to a temporary folder and removes with it. The seeds are arguments of its commands. On 2027-01-01 a run took 12 to 13 seconds.

The same tools give the same bytes: the SHA-256 of the file is `3f588eb4af774f1aa0c1a1451d625737882f283a97f0682047ce367b662e5da5`. On 2027-01-01 the file was made twice from nothing, each time in a new folder with the packages installed anew, and had these bytes both times.

`reserve-entries.py`:

```python
import json
import pathlib
import subprocess
import sys
import tempfile

repository, openssl, noble = sys.argv[1:]

SLH_DSA = "SLH-DSA-SHA2-128s"
CONTEXT = b"SIETCH"
PAYMENT = bytes.fromhex("050f")
NEW_KEYS = bytes.fromhex("0510")
FEE_RATE = bytes.fromhex("0511")
# The bytes of the common head of a reserve message. A list of new keys has the number of
# its keys behind the head, and then the keys.
HEAD = 88

# A reserve: its number, M, N, and the 47 bytes behind the place in the seed of a key.
RESERVES = [("0", 3, 5, range(0x31, 0x60)), ("258", 2, 3, range(0x61, 0x90))]
NEW_KEY_SEED = range(0x91, 0xC0)
NEW_KEY_COUNT = 6

P = "reserve-chain-1-payment"
Q = "reserve-payment"
N4, N5, N6 = "new-keys-4", "new-keys-5", "new-keys-6"
PUBLISHED_NEW_KEYS = "reserve-chain-3-new-keys"
# A message, its label, its reserve, the places that sign it and the number of new keys
# that do. The payments are published cases, and the lists of new keys are made below.
SIGNED = [
    (P, PAYMENT, "0", range(5), 0),
    (Q, PAYMENT, "258", [0, 2], 0),
    (N4, NEW_KEYS, "0", [0, 2, 4], 4),
    (N5, NEW_KEYS, "0", [0, 2, 4], 5),
    (N6, NEW_KEYS, "0", [0, 2, 4], 6),
]
# Place 0 of reserve 0 also signs the hash of the first payment under the label of a fee rate.
OTHER_LABEL = P + "-place-0-label-0511"


def block(message, signers, count=0):
    """The ids of the signatures of these places and of the first `count` new keys."""
    of_places = [f"{message}-place-{place}" for place in signers]
    return of_places + [f"{message}-new-key-{number}" for number in range(count)]


FIRST = "payment-3-of-5"
KEYS = "new-keys-3-of-5"
SEATS = ("seats", "invalid")
SIGNATURE = ("signature", "invalid")
KEY_COUNT = ("key-count", "invalid")
LENGTH = ("length", "undecodable")
# The id, the message, the places of the map, the signatures of the block in their order
# and, for a refused entry, its reason with its kind and the good entry it is made from.
ENTRIES = [
    (FIRST, P, [0, 2, 4], block(P, [0, 2, 4])),
    ("payment-3-of-5-other-signers", P, [1, 2, 3], block(P, [1, 2, 3])),
    ("payment-2-of-3", Q, [0, 2], block(Q, [0, 2])),
    (KEYS, N5, [0, 2, 4], block(N5, [0, 2, 4], 5)),
    ("payment-3-of-5-one-fewer", P, [0, 4], block(P, [0, 4]), SEATS, FIRST),
    ("payment-3-of-5-one-more", P, [0, 1, 2, 4], block(P, [0, 1, 2, 4]), SEATS, FIRST),
    ("payment-3-of-5-bit-5", P, [0, 2, 5], block(P, [0, 2, 4]), SEATS, FIRST),
    ("payment-3-of-5-swapped", P, [0, 2, 4], block(P, [2, 0, 4]), SIGNATURE, FIRST),
    ("payment-3-of-5-other-label", P, [0, 2, 4], [OTHER_LABEL] + block(P, [2, 4]), SIGNATURE, FIRST),
    ("new-keys-4-keys", N4, [0, 2, 4], block(N4, [0, 2, 4], 4), KEY_COUNT, KEYS),
    ("new-keys-6-keys", N6, [0, 2, 4], block(N6, [0, 2, 4], 6), KEY_COUNT, KEYS),
    ("payment-3-of-5-signature-missing", P, [0, 2, 4], block(P, [0, 2]), LENGTH, FIRST),
    ("payment-3-of-5-signature-extra", P, [0, 2, 4], block(P, [0, 2, 4, 4]), LENGTH, FIRST),
    ("new-keys-signature-missing", N5, [0, 2, 4], block(N5, [0, 2, 4], 4), LENGTH, KEYS),
    ("new-keys-3-of-5-new-keys-swapped", N5, [0, 2, 4],
     block(N5, [0, 2, 4]) + [f"{N5}-new-key-{number}" for number in (1, 0, 2, 3, 4)], SIGNATURE, KEYS),
]


def text(value):
    return "0x" + value.hex()


def run(*command):
    return subprocess.run(command, check=True, capture_output=True).stdout


def cases(name):
    return json.loads(pathlib.Path(repository, "vectors", name).read_text())["cases"]


seeds = {}
for number, _, count, rest in RESERVES:
    for place in range(count):
        seeds[f"reserve-{number}-place-{place}"] = bytes([place]) + bytes(rest)
for place in range(NEW_KEY_COUNT):
    seeds[f"new-key-{place}"] = bytes([place]) + bytes(NEW_KEY_SEED)

published = {case["id"]: case for case in cases("sietch-vectors.json")}
(given,) = [case["input"] for case in cases("inputs.json") if case["id"] == PUBLISHED_NEW_KEYS]

with tempfile.TemporaryDirectory() as folder:
    public = {}
    for name, seed in seeds.items():
        key = f"{folder}/{name}.pem"
        run(openssl, "genpkey", "-algorithm", SLH_DSA, "-pkeyopt", "hexseed:" + seed.hex(), "-out", key)
        public[name] = run(openssl, "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
    new = [public[f"new-key-{number}"] for number in range(NEW_KEY_COUNT)]

    # The bytes and the hash of each message. A list of new keys is the published one with
    # the first 4, 5 or 6 of the new keys in place of its pattern keys.
    messages = {}
    for name, label, reserve, _, count in SIGNED:
        if label == PAYMENT:
            whole = bytes.fromhex(published[name]["bytes"][2:])
        else:
            head = bytes.fromhex(published[PUBLISHED_NEW_KEYS]["bytes"][2:])[:HEAD]
            whole = head + bytes([count]) + b"".join(new[:count])
        if whole[:2] != label:
            raise SystemExit(name + " has another label")
        pathlib.Path(folder, "hashed").write_bytes(whole)
        message_hash = run(openssl, "dgst", "-keccak-256", "-binary", folder + "/hashed")
        if label == PAYMENT and text(message_hash) != published[name]["result"]:
            raise SystemExit(name + " has another hash than OpenSSL gives its bytes")
        messages[name] = {
            "label": label, "reserve": reserve, "bytes": whole, "hash": message_hash, "keys": count,
        }

    # The id of each signature, its key, its label and its message.
    wanted = []
    for name, label, reserve, signers, count in SIGNED:
        wanted += [
            (f"{name}-place-{place}", f"reserve-{reserve}-place-{place}", label, name)
            for place in signers
        ]
        wanted += [
            (f"{name}-new-key-{number}", f"new-key-{number}", label, name) for number in range(count)
        ]
        if name == P:
            wanted.append((OTHER_LABEL, "reserve-0-place-0", FEE_RATE, name))

    signatures = []
    for name, key, label, message in wanted:
        message_hash = messages[message]["hash"]
        # The 40 signed bytes are put together here, not taken from `signed` of a published case.
        signed = b"SIETCH" + label + message_hash
        pathlib.Path(folder, "signed").write_bytes(signed)
        signature = run(
            openssl, "pkeyutl", "-sign", "-inkey", f"{folder}/{key}.pem", "-rawin", "-in", folder + "/signed",
            "-pkeyopt", "deterministic:1", "-pkeyopt", "hexcontext-string:" + CONTEXT.hex(),
        )
        signatures.append({
            "id": name, "key": key, "label": label, "messageHash": message_hash,
            "message": signed, "signature": signature,
        })

# The second signer makes every key and every signature again.
asked = [seed.hex() for seed in seeds.values()]
asked += [seeds[held["key"]].hex() + ":" + held["message"].hex() for held in signatures]
second = [bytes.fromhex(line) for line in run("node", noble, *asked).decode().split()]
first = list(public.values()) + [held["signature"] for held in signatures]
if second != first or any(len(held["signature"]) != 7856 for held in signatures):
    raise SystemExit("OpenSSL and @noble/post-quantum differ")

reserves = [
    {
        "reserve": number, "m": str(needed), "n": str(count),
        "keys": [f"reserve-{number}-place-{place}" for place in range(count)],
    }
    for number, needed, count, _ in RESERVES
]
keys = [{"id": name, "slhDsaKey": text(key)} for name, key in public.items()]

# A message of its own stands in the file as a vector program writes a good case.
own = [
    {
        "id": name, "label": text(NEW_KEYS),
        "input": given | {"newKeys": [{"key": text(key)} for key in new[:held["keys"]]]},
        "bytes": text(held["bytes"]), "result": text(held["hash"]),
        "signed": text(b"SIETCH" + NEW_KEYS + held["hash"]),
    }
    for name, held in messages.items() if held["label"] == NEW_KEYS
]

entries = []
for name, message, in_map, in_block, *fault in ENTRIES:
    held = messages[message]
    entry = {"id": name, "reserve": held["reserve"], "label": text(held["label"])}
    entry["message" if held["label"] == NEW_KEYS else "messageCase"] = message
    entry |= {
        "messageHash": text(held["hash"]),
        "map": text(bytes([sum(1 << place for place in in_map)])),
        "signatures": in_block,
    }
    if fault:
        (refused, failure), made_from = fault
        entry |= {"refused": refused, "failure": failure, "madeFrom": made_from}
    entries.append(entry)

signatures = [
    {field: value if field in ("id", "key") else text(value) for field, value in held.items()}
    for held in signatures
]
document = {
    "reserves": reserves, "keys": keys, "messages": own, "signatures": signatures, "entries": entries,
}
json.dump(document, sys.stdout, indent=2)
print()
```

`reserve-entries.mjs`:

```js
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

// An argument is a seed, which gives its public key, or a seed, a colon and the bytes to
// sign, which gives the signature.
const options = { context: Buffer.from("SIETCH"), extraEntropy: false };
for (const argument of process.argv.slice(2)) {
  const [seed, message] = argument.split(":").map((hex) => Buffer.from(hex, "hex"));
  const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(seed);
  const made = message ? slh_dsa_sha2_128s.sign(message, secretKey, options) : publicKey;
  console.log(Buffer.from(made).toString("hex"));
}
```
