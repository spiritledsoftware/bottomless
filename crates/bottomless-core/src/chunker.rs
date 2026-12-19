//! FastCDC v2020 content-defined chunking (DESIGN.md §5).

use std::io::{Cursor, Read};

use fastcdc::v2020::{Error as FastCdcError, Normalization, StreamCDC};

/// Minimum FastCDC Chunk size (`128 KiB`).
pub const CHUNK_MIN_BYTES: u32 = 128 * 1024;

/// Target average FastCDC Chunk size (`512 KiB`).
pub const CHUNK_AVG_BYTES: u32 = 512 * 1024;

/// Maximum FastCDC Chunk size (`2 MiB`).
pub const CHUNK_MAX_BYTES: u32 = 2 * 1024 * 1024;

/// FastCDC normalization level (`Normalization::Level2`).
pub const CHUNK_NORMALIZATION: Normalization = Normalization::Level2;

/// FastCDC gear-hash seed (`0`).
pub const CHUNK_SEED: u64 = 0;

/// Byte range of a single FastCDC Chunk cut point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkCut {
    pub offset: u64,
    pub length: usize,
}

/// Construct a streaming FastCDC v2020 chunker with Bottomless's canonical parameters
/// (`128 KiB` min / `512 KiB` avg / `2 MiB` max, `Normalization::Level2`, seed `0`).
pub fn chunk_stream<R: Read>(reader: R) -> StreamCDC<R> {
    StreamCDC::with_level_and_seed(
        reader,
        CHUNK_MIN_BYTES as usize,
        CHUNK_AVG_BYTES as usize,
        CHUNK_MAX_BYTES as usize,
        CHUNK_NORMALIZATION,
        CHUNK_SEED,
    )
}

/// Compute all FastCDC cut points over an in-memory byte slice.
pub fn chunk_bytes(data: &[u8]) -> Result<Vec<ChunkCut>, FastCdcError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut cuts = Vec::new();
    for item in chunk_stream(Cursor::new(data)) {
        let chunk = item?;
        cuts.push(ChunkCut {
            offset: chunk.offset,
            length: chunk.length,
        });
    }
    Ok(cuts)
}
