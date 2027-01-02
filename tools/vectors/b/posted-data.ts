import { code, concat, hex, hexOf, labelBytes, layouts, listOf, number, numberOf, numberOfNote, objectOf, partsOf, Refused, Stop, type Field, type Fields } from "./layouts.ts";

const linePart: Field = { ...hex("linePart", 2), only: { values: ["0x0101", "0x0102", "0x0202"], reason: "unknown-code" } };
const noteNumber: Field = {
  name: "depositNumber",
  bytes: 8,
  made: {
    of: ["depositNumber"],
    read: (fields, where) => {
      const given = numberOf(fields.depositNumber, "depositNumber", where);
      return () => numberOfNote(given);
    },
  },
};

// Typed from section 8 of the interface ADR: the fields behind the 2 bytes of each row type. A
// line stands in its row without its label. Section 0 point 6 has a decoder refuse a wrong length,
// an unknown code and leftover bytes. The ADR does not say who refuses rows in a wrong order, the
// markers of a merge in a wrong order, or a line with share 0 or a wrong fee in posted data, so
// these are packed as they are given.
const rowTypes: Record<string, Field[]> = {
  "0x0001": [number("sietchBlockNumber", 8), hex("sietchBlockHash"), number("ethereumBlockNumber", 8)],
  "0x0002": [hex("marker"), hex("noteHash0"), hex("noteHash1")],
  "0x0003": [hex("lowerMarker"), hex("higherMarker"), hex("noteHash")],
  "0x0004": [linePart, ...layouts["0x0302"]],
  "0x0005": [linePart, number("batchNumber", 8), ...layouts["0x0302"]],
  "0x0006": [noteNumber, hex("noteHash")],
  "0x0007": [code("queue", 2, 1n, 2n), number("requestNumber", 8), hex("marker")],
  "0x0008": [number("restartNumber", 8), number("batchNumber", 8), number("lineIndex", 2), hex("lineId")],
};
const rowType: Field = { ...hex("rowType", 2), only: { values: Object.keys(rowTypes), reason: "unknown-code" } };

// The README: a row of an unknown type has the fields of the row that it is made from. So its
// names must be those of one of the eight rows, and its type refuses it.
function layoutOfUnknown(row: Fields): Field[] {
  const names = Object.keys(row).filter((name) => name !== "rowType");
  const own = Object.values(rowTypes).find((layout) => layout.length === names.length && layout.every((field) => names.includes(field.name)));
  if (own === undefined) throw new Stop("a row of an unknown type in rows has the fields of none of the eight rows");
  return own;
}

function rowReader(input: unknown): () => Uint8Array[] {
  const row = objectOf(input, "rows");
  const own = typeof row.rowType === "string" && Object.hasOwn(rowTypes, row.rowType) ? rowTypes[row.rowType] : layoutOfUnknown(row);
  return partsOf([rowType, ...own], row, "rows").read;
}

const rows: Field = {
  name: "rows",
  bytes: 0,
  made: {
    of: ["rows"],
    read: (fields) => {
      const readers = listOf(fields.rows, "rows").map(rowReader);
      return () => concat(readers.flatMap((read) => read()));
    },
  },
};

// The README: a refused case names one fault. Bytes behind the last row are one, and another
// number of rows is another.
const leftover: Field = {
  name: "extraBytes",
  bytes: 0,
  made: {
    of: [],
    optional: ["extraBytes"],
    read: (fields, where) => {
      if (!Object.hasOwn(fields, "extraBytes")) return () => new Uint8Array(0);
      if (Object.hasOwn(fields, "numberOfRows")) throw new Stop(`both numberOfRows and extraBytes in ${where}`);
      if (hexOf(fields.extraBytes, "extraBytes", where).length === 0) throw new Stop(`extraBytes in ${where} is empty`);
      return () => {
        throw new Refused("leftover");
      };
    },
  },
};

// Section 8: the header, then all rows in the order given. Every stop happens here, before any
// refusal. The function that comes back refuses, or gives the bytes that are hashed.
export function postedDataReader(input: unknown, where: string): () => Uint8Array {
  const { read } = partsOf([...layouts["0x0701"], rows, leftover], input, where);
  return () => concat([labelBytes("0x0701"), ...read()]);
}
