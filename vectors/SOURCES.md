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
