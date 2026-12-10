use std::io::Cursor;

use bottomless_core::chunker::{
    CHUNK_AVG_BYTES, CHUNK_MAX_BYTES, CHUNK_MIN_BYTES, CHUNK_SEED, chunk_bytes, chunk_stream,
};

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
fn fastcdc_constants_match_design_spec() {
    assert_eq!(CHUNK_MIN_BYTES, 128 * 1024);
    assert_eq!(CHUNK_AVG_BYTES, 512 * 1024);
    assert_eq!(CHUNK_MAX_BYTES, 2 * 1024 * 1024);
    assert_eq!(CHUNK_SEED, 0);
}

#[test]
fn fastcdc_small_input_below_min_produces_single_chunk() {
    let data = deterministic_bytes(0x1111, 32 * 1024);
    let cuts = chunk_bytes(&data).unwrap();
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].offset, 0);
    assert_eq!(cuts[0].length, 32 * 1024);
}

#[test]
fn fastcdc_max_chunk_bound_enforced_on_uniform_input() {
    // All-0xAA buffer has no gear-hash cut points, so every non-tail chunk must hit CHUNK_MAX_BYTES.
    let data = vec![0xAAu8; 5 * 1024 * 1024];
    let cuts = chunk_bytes(&data).unwrap();
    assert_eq!(cuts.len(), 3);
    assert_eq!((cuts[0].offset, cuts[0].length), (0, 2 * 1024 * 1024));
    assert_eq!(
        (cuts[1].offset, cuts[1].length),
        (2 * 1024 * 1024, 2 * 1024 * 1024)
    );
    assert_eq!(
        (cuts[2].offset, cuts[2].length),
        (4 * 1024 * 1024, 1024 * 1024)
    );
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

#[test]
fn fastcdc_prefix_insertion_resynchronizes_boundaries() {
    // Inserting 4 KiB at offset 0 of a 4 MiB buffer must shift all downstream cut boundaries
    // by exactly +4096 once FastCDC resynchronizes within the first 1-2 chunks.
    const INSERT_LEN: usize = 4096;
    let base = deterministic_bytes(0xCAFE_BABE_1234, 4 * 1024 * 1024);
    let base_cuts = chunk_bytes(&base).unwrap();
    assert!(base_cuts.len() >= 4);

    let mut inserted = Vec::with_capacity(INSERT_LEN + base.len());
    inserted.extend_from_slice(&deterministic_bytes(0xDEAD_BEEF, INSERT_LEN));
    inserted.extend_from_slice(&base);
    let inserted_cuts = chunk_bytes(&inserted).unwrap();

    // After the first 2 chunks, every remaining cut boundary must match `base_cuts` shifted by +4096.
    let expected_shifted_tail: Vec<(u64, usize)> = base_cuts[2..]
        .iter()
        .map(|c| (c.offset + INSERT_LEN as u64, c.length))
        .collect();
    let actual_tail: Vec<(u64, usize)> = inserted_cuts
        [inserted_cuts.len() - expected_shifted_tail.len()..]
        .iter()
        .map(|c| (c.offset, c.length))
        .collect();
    assert_eq!(actual_tail, expected_shifted_tail);
}
