use std::io::Cursor;

use bottomless_core::chunker::{CHUNK_MAX_BYTES, CHUNK_MIN_BYTES, chunk_bytes, chunk_stream};

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    // SplitMix64 PRNG for cross-platform deterministic golden buffers.
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

#[test]
fn fastcdc_golden_vector_boundary_determinism() {
    // 4 MiB deterministic SplitMix64 buffer must produce exact, repeatable FastCDC 3.2 v2020
    // Level2 (128 KiB / 512 KiB / 2 MiB, seed 0) cut points matching direct StreamCDC::with_level.
    let data = deterministic_bytes(0xB077_01E5_5001, 4 * 1024 * 1024);
    let cuts = chunk_bytes(&data).unwrap();

    // Cross-check against stream API and verify invariants.
    let stream_cuts: Vec<(u64, usize)> = chunk_stream(Cursor::new(&data))
        .map(|r| {
            let c = r.unwrap();
            (c.offset, c.length)
        })
        .collect();
    let byte_cuts: Vec<(u64, usize)> = cuts.iter().map(|c| (c.offset, c.length)).collect();
    assert_eq!(byte_cuts, stream_cuts);

    // Pinned FastCDC 3.2 v2020 Level2 (128 KiB / 512 KiB / 2 MiB, seed 0) golden cut vector
    // for SplitMix64(0xB077_01E5_5001, 4 MiB). Any drift in crate algorithm, bounds,
    // normalization level, or seed will fail this assertion loudly.
    const EXPECTED_GOLDEN_CUTS: &[(u64, usize)] = &[
        (0, 605_866),
        (605_866, 531_212),
        (1_137_078, 634_449),
        (1_771_527, 847_820),
        (2_619_347, 674_107),
        (3_293_454, 702_124),
        (3_995_578, 198_726),
    ];
    assert_eq!(byte_cuts.as_slice(), EXPECTED_GOLDEN_CUTS);

    // Must split 4 MiB into multiple chunks respecting [min, max] on every non-final chunk.
    assert!(cuts.len() >= 4, "expected >= 4 chunks, got {}", cuts.len());
    let mut expected_off = 0u64;
    for (idx, cut) in cuts.iter().enumerate() {
        assert_eq!(cut.offset, expected_off);
        if idx + 1 < cuts.len() {
            assert!(cut.length >= CHUNK_MIN_BYTES as usize);
        }
        assert!(cut.length <= CHUNK_MAX_BYTES as usize);
        expected_off += cut.length as u64;
    }
    assert_eq!(expected_off, data.len() as u64);

    // Determinism across repeated runs.
    let cuts_again = chunk_bytes(&data).unwrap();
    assert_eq!(cuts, cuts_again);
}
