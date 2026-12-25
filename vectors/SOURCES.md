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
