# Corrections

A published case never changes, because contracts that cannot be changed are tested against it. The one exception is a case that contradicts the interface, version `0x0100`. Before a case is corrected, the contradiction is confirmed by somebody who had no hand in either of the two programs that work out the cases, or in the code that the old case caught.

The wrong case then leaves `sietch-vectors.json`, a new case with a new ID and the same label takes its place, and an entry here records both. Refused cases that were made from a wrong good case leave with it, each with an entry of its own.

An entry goes at the end of this file. `tools/vectors/published.py` refuses a change to an entry, a deleted entry and an old ID that comes back.

The form of an entry, indented here so that it is not read as one:

    ## <old ID>

    - Replacement: <ID of the new case>
    - Place: <section of the interface and the table or sentence, without its words>
    - Confirmed by: <who confirmed the contradiction>

    ```json
    <the whole old case, as it stood in sietch-vectors.json>
    ```
