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
