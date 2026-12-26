export type Label = { number: string; hash: "keccak256" | "shake256"; length: number | null };

const keccak = (number: string, length: number | null): Label => ({ number, hash: "keccak256", length });
const shake = (number: string, length: number): Label => ({ number, hash: "shake256", length });

// Typed from section 1 of the interface ADR and point 2 of ADR-113, never taken from labels.json. The length is the
// bytes with the label, and null where the ADR does not give exactly one number.
export const labels: Label[] = [
  keccak("0x0101", 129),
  keccak("0x0102", 34),
  keccak("0x0103", 66),
  keccak("0x0104", 130),
  keccak("0x0105", 66),
  keccak("0x0106", 36),
  keccak("0x0107", 66),
  keccak("0x0108", 20),
  keccak("0x0201", 36),
  keccak("0x0202", 130),
  keccak("0x0203", 23159),
  keccak("0x0204", 103),
  keccak("0x0301", 162),
  keccak("0x0302", 162),
  keccak("0x0303", null),
  keccak("0x0304", 118),
  keccak("0x0401", 76),
  keccak("0x0402", 130),
  keccak("0x0403", 52),
  keccak("0x0404", 130),
  keccak("0x0405", 34),
  keccak("0x0406", 130),
  keccak("0x0407", 14),
  keccak("0x0408", 130),
  keccak("0x0409", 50),
  keccak("0x040a", 130),
  keccak("0x0501", 564),
  keccak("0x0502", 190),
  keccak("0x0503", 1442),
  keccak("0x0504", 98),
  keccak("0x0505", 88),
  keccak("0x0506", 86),
  keccak("0x0507", 90),
  keccak("0x0508", null),
  keccak("0x0509", 66),
  keccak("0x050b", 5372),
  keccak("0x050c", 118),
  keccak("0x050d", null),
  keccak("0x050e", null),
  keccak("0x050f", 198),
  keccak("0x0510", null),
  keccak("0x0511", 100),
  keccak("0x0601", 203),
  keccak("0x0602", 225),
  keccak("0x0701", null),
  keccak("0x0702", 66),
  keccak("0x0801", null),
  keccak("0x0802", null),
  keccak("0x0803", 66),
  keccak("0x0804", null),
  keccak("0x0805", null),
  keccak("0x0806", 2594),
  keccak("0x0807", null),
  shake("0x0901", 46),
  shake("0x0902", 44),
  shake("0x0903", 34),
  shake("0x0904", 44),
  shake("0x0905", 3170),
  shake("0x0906", 34),
  shake("0x0907", 34),
  shake("0x0908", 23299),
  shake("0x0909", 42),
  shake("0x090a", 74),
  shake("0x090b", 44),
  shake("0x090c", 36),
  shake("0x090d", 36),
  shake("0x090e", 66),
  shake("0x090f", 44),
  shake("0x0910", 34),
  shake("0x0911", 44),
  shake("0x0912", 135),
  shake("0x0913", 68),
  keccak("0xff01", 79),
  keccak("0xff02", 69),
  keccak("0xff03", null),
];

// The first difference between the table and the content of labels.json, or undefined.
export function differenceFrom(file: unknown): string | undefined {
  if (!Array.isArray(file)) return "labels.json: not a list of labels";
  const seen = new Set<string>();
  for (const entry of file) {
    const own = labels.find((label) => label.number === entry?.number);
    if (own === undefined) return `label ${String(entry?.number)}: not in the program's table`;
    if (seen.has(own.number)) return `label ${own.number}: twice in labels.json`;
    seen.add(own.number);
    if (entry.hash !== own.hash) return `label ${own.number}: the hash function differs from labels.json`;
    if (entry.length !== (own.length === null ? null : String(own.length))) {
      return `label ${own.number}: the length differs from labels.json`;
    }
  }
  const missing = labels.find((label) => !seen.has(label.number));
  return missing && `label ${missing.number}: not in labels.json`;
}
