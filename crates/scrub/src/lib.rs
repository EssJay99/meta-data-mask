use serde::{Deserialize, Serialize};
use thiserror::Error;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaFormat {
    Jpeg,
    Png,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ScrubError {
    #[error("the media format is not supported")]
    UnsupportedFormat,
    #[error("the file is truncated or structurally invalid")]
    InvalidStructure,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MediaInspection {
    pub format: MediaFormat,
    pub metadata_segments: u32,
    pub has_identity_metadata: bool,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct ScrubbedMedia {
    pub bytes: Vec<u8>,
    pub format: MediaFormat,
    pub removed_segments: u32,
}

pub fn inspect_bytes(input: &[u8]) -> Result<MediaInspection, ScrubError> {
    if input.starts_with(&[0xff, 0xd8]) {
        let scrubbed = scrub_jpeg(input)?;
        return Ok(MediaInspection {
            format: MediaFormat::Jpeg,
            metadata_segments: scrubbed.removed_segments,
            has_identity_metadata: scrubbed.removed_segments > 0,
        });
    }
    if input.starts_with(PNG_SIGNATURE) {
        let scrubbed = scrub_png(input)?;
        return Ok(MediaInspection {
            format: MediaFormat::Png,
            metadata_segments: scrubbed.removed_segments,
            has_identity_metadata: scrubbed.removed_segments > 0,
        });
    }

    Err(ScrubError::UnsupportedFormat)
}

pub fn scrub_bytes(input: &[u8]) -> Result<ScrubbedMedia, ScrubError> {
    if input.starts_with(&[0xff, 0xd8]) {
        return scrub_jpeg(input);
    }
    if input.starts_with(PNG_SIGNATURE) {
        return scrub_png(input);
    }

    Err(ScrubError::UnsupportedFormat)
}

fn scrub_jpeg(input: &[u8]) -> Result<ScrubbedMedia, ScrubError> {
    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(&input[..2]);
    let mut cursor = 2;
    let mut removed = 0_u32;

    while cursor < input.len() {
        if input[cursor] != 0xff {
            return Err(ScrubError::InvalidStructure);
        }

        let marker_start = cursor;
        while cursor < input.len() && input[cursor] == 0xff {
            cursor += 1;
        }
        let marker = *input.get(cursor).ok_or(ScrubError::InvalidStructure)?;
        cursor += 1;

        if marker == 0xda {
            output.extend_from_slice(&input[marker_start..]);
            return Ok(ScrubbedMedia {
                bytes: output,
                format: MediaFormat::Jpeg,
                removed_segments: removed,
            });
        }

        if marker == 0xd9 {
            output.extend_from_slice(&input[marker_start..cursor]);
            return Ok(ScrubbedMedia {
                bytes: output,
                format: MediaFormat::Jpeg,
                removed_segments: removed,
            });
        }

        if is_standalone_jpeg_marker(marker) {
            output.extend_from_slice(&input[marker_start..cursor]);
            continue;
        }

        let length_bytes = input
            .get(cursor..cursor + 2)
            .ok_or(ScrubError::InvalidStructure)?;
        let segment_length = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
        if segment_length < 2 {
            return Err(ScrubError::InvalidStructure);
        }
        let segment_end = cursor
            .checked_add(segment_length)
            .filter(|end| *end <= input.len())
            .ok_or(ScrubError::InvalidStructure)?;

        if is_jpeg_metadata_marker(marker) {
            removed = removed.saturating_add(1);
        } else {
            output.extend_from_slice(&input[marker_start..segment_end]);
        }
        cursor = segment_end;
    }

    Err(ScrubError::InvalidStructure)
}

fn is_standalone_jpeg_marker(marker: u8) -> bool {
    marker == 0x01 || (0xd0..=0xd8).contains(&marker)
}

fn is_jpeg_metadata_marker(marker: u8) -> bool {
    (0xe1..=0xef).contains(&marker) || marker == 0xfe
}

fn scrub_png(input: &[u8]) -> Result<ScrubbedMedia, ScrubError> {
    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(PNG_SIGNATURE);
    let mut cursor = PNG_SIGNATURE.len();
    let mut removed = 0_u32;
    let mut reached_end = false;

    while cursor < input.len() {
        let header = input
            .get(cursor..cursor + 8)
            .ok_or(ScrubError::InvalidStructure)?;
        let data_length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let chunk_type = [header[4], header[5], header[6], header[7]];
        let chunk_end = cursor
            .checked_add(12)
            .and_then(|value| value.checked_add(data_length))
            .filter(|end| *end <= input.len())
            .ok_or(ScrubError::InvalidStructure)?;

        if is_png_metadata_chunk(chunk_type) {
            removed = removed.saturating_add(1);
        } else {
            output.extend_from_slice(&input[cursor..chunk_end]);
        }

        cursor = chunk_end;
        if &chunk_type == b"IEND" {
            reached_end = true;
            break;
        }
    }

    if !reached_end || cursor != input.len() {
        return Err(ScrubError::InvalidStructure);
    }

    Ok(ScrubbedMedia {
        bytes: output,
        format: MediaFormat::Png,
        removed_segments: removed,
    })
}

fn is_png_metadata_chunk(chunk_type: [u8; 4]) -> bool {
    matches!(&chunk_type, b"eXIf" | b"iTXt" | b"tEXt" | b"zTXt" | b"tIME")
}

#[cfg(test)]
mod tests {
    use super::{scrub_bytes, MediaFormat, ScrubError};

    #[test]
    fn strips_jpeg_app_metadata_without_reencoding() {
        let jpeg = [
            0xff, 0xd8, 0xff, 0xe1, 0x00, 0x06, b'E', b'x', b'i', b'f', 0xff, 0xdb, 0x00, 0x04,
            0x01, 0x02, 0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9,
        ];

        let result = scrub_bytes(&jpeg).expect("valid JPEG");

        assert_eq!(result.format, MediaFormat::Jpeg);
        assert_eq!(result.removed_segments, 1);
        assert!(!result.bytes.windows(4).any(|window| window == b"Exif"));
        assert!(result.bytes.ends_with(&[0x12, 0x34, 0xff, 0xd9]));
    }

    #[test]
    fn rejects_unknown_formats() {
        assert_eq!(
            scrub_bytes(b"not an image"),
            Err(ScrubError::UnsupportedFormat)
        );
    }

    #[test]
    fn inspect_reports_jpeg_metadata_presence() {
        let jpeg = [
            0xff, 0xd8, 0xff, 0xe1, 0x00, 0x06, b'E', b'x', b'i', b'f', 0xff, 0xdb, 0x00, 0x04,
            0x01, 0x02, 0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9,
        ];
        let inspection = super::inspect_bytes(&jpeg).expect("valid JPEG");
        assert!(inspection.has_identity_metadata);
        assert_eq!(inspection.metadata_segments, 1);
    }
}
