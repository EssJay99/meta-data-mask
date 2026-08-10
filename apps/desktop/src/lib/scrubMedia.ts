export type MediaFormat = "jpeg" | "png";

export type ScrubResult = {
  format: MediaFormat;
  removedSegments: number;
  bytes: Uint8Array;
};

export type MediaInspection = {
  format: MediaFormat;
  metadataSegments: number;
  hasIdentityMetadata: boolean;
};

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

export function inspectMediaBytes(input: Uint8Array): MediaInspection {
  const scrubbed = scrubMediaBytes(input);
  return {
    format: scrubbed.format,
    metadataSegments: scrubbed.removedSegments,
    hasIdentityMetadata: scrubbed.removedSegments > 0,
  };
}

export function scrubMediaBytes(input: Uint8Array): ScrubResult {
  if (input.length >= 2 && input[0] === 0xff && input[1] === 0xd8) {
    return scrubJpeg(input);
  }
  if (startsWith(input, PNG_SIGNATURE)) {
    return scrubPng(input);
  }
  throw new Error("the media format is not supported");
}

function scrubJpeg(input: Uint8Array): ScrubResult {
  const output: number[] = [input[0], input[1]];
  let cursor = 2;
  let removed = 0;

  while (cursor < input.length) {
    if (input[cursor] !== 0xff) {
      throw new Error("the file is truncated or structurally invalid");
    }
    const markerStart = cursor;
    while (cursor < input.length && input[cursor] === 0xff) {
      cursor += 1;
    }
    if (cursor >= input.length) {
      throw new Error("the file is truncated or structurally invalid");
    }
    const marker = input[cursor];
    cursor += 1;

    if (marker === 0xda) {
      output.push(...input.slice(markerStart));
      return {
        format: "jpeg",
        removedSegments: removed,
        bytes: Uint8Array.from(output),
      };
    }
    if (marker === 0xd9) {
      output.push(...input.slice(markerStart, cursor));
      return {
        format: "jpeg",
        removedSegments: removed,
        bytes: Uint8Array.from(output),
      };
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      output.push(...input.slice(markerStart, cursor));
      continue;
    }

    if (cursor + 2 > input.length) {
      throw new Error("the file is truncated or structurally invalid");
    }
    const segmentLength = (input[cursor] << 8) | input[cursor + 1];
    if (segmentLength < 2 || cursor + segmentLength > input.length) {
      throw new Error("the file is truncated or structurally invalid");
    }
    const segmentEnd = cursor + segmentLength;
    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) {
      removed += 1;
    } else {
      output.push(...input.slice(markerStart, segmentEnd));
    }
    cursor = segmentEnd;
  }

  throw new Error("the file is truncated or structurally invalid");
}

function scrubPng(input: Uint8Array): ScrubResult {
  const output = [...PNG_SIGNATURE];
  let cursor = PNG_SIGNATURE.length;
  let removed = 0;
  let reachedEnd = false;

  while (cursor < input.length) {
    if (cursor + 8 > input.length) {
      throw new Error("the file is truncated or structurally invalid");
    }
    const dataLength =
      (input[cursor] << 24) |
      (input[cursor + 1] << 16) |
      (input[cursor + 2] << 8) |
      input[cursor + 3];
    const type = String.fromCharCode(
      input[cursor + 4],
      input[cursor + 5],
      input[cursor + 6],
      input[cursor + 7],
    );
    const chunkEnd = cursor + 12 + dataLength;
    if (chunkEnd > input.length) {
      throw new Error("the file is truncated or structurally invalid");
    }
    if (["eXIf", "iTXt", "tEXt", "zTXt", "tIME"].includes(type)) {
      removed += 1;
    } else {
      output.push(...input.slice(cursor, chunkEnd));
    }
    cursor = chunkEnd;
    if (type === "IEND") {
      reachedEnd = true;
      break;
    }
  }

  if (!reachedEnd || cursor !== input.length) {
    throw new Error("the file is truncated or structurally invalid");
  }

  return {
    format: "png",
    removedSegments: removed,
    bytes: Uint8Array.from(output),
  };
}

function startsWith(input: Uint8Array, prefix: number[]): boolean {
  return prefix.every((value, index) => input[index] === value);
}
