import assert from "node:assert/strict";

function scrubJpeg(input) {
  const output = [input[0], input[1]];
  let cursor = 2;
  let removed = 0;
  while (cursor < input.length) {
    if (input[cursor] !== 0xff) throw new Error("invalid");
    const markerStart = cursor;
    while (cursor < input.length && input[cursor] === 0xff) cursor += 1;
    const marker = input[cursor++];
    if (marker === 0xda) {
      output.push(...input.slice(markerStart));
      return { removed, bytes: Uint8Array.from(output) };
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      output.push(...input.slice(markerStart, cursor));
      continue;
    }
    const segmentLength = (input[cursor] << 8) | input[cursor + 1];
    const segmentEnd = cursor + segmentLength;
    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) removed += 1;
    else output.push(...input.slice(markerStart, segmentEnd));
    cursor = segmentEnd;
  }
  throw new Error("invalid");
}

const jpeg = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe1, 0x00, 0x06, 0x45, 0x78, 0x69, 0x66, 0xff, 0xdb, 0x00,
  0x04, 0x01, 0x02, 0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9,
]);
const result = scrubJpeg(jpeg);
assert.equal(result.removed, 1);
assert.equal(Buffer.from(result.bytes).includes(Buffer.from("Exif")), false);
console.log("scrubMedia self-test passed");
