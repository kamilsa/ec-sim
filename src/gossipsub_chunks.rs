//! Raw payload chunking for normal Gossipsub messages.
//!
//! Unlike the Reed-Solomon modes, every chunk is required to reconstruct the
//! original payload. Each chunk commits to the full payload hash and layout.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::chunk_signing::{
    mock_signature, proof_depth, root_from_proof, ChunkTree, Root, ROOT_LEN,
};
use crate::coding::sha256;
use crate::network::GOSSIPSUB_MAX_TRANSMIT_SIZE;

const MAX_ASSEMBLIES: usize = 4;
// Fixed bincode fields, including the u64 byte vector length.
const CHUNK_HEADER_LEN: usize = 8 + ROOT_LEN + 4 + 4 + 8;
// Reserve space for the signed Gossipsub message and its enclosing RPC.
const RPC_OVERHEAD: usize = 1024;

/// One normal-Gossipsub message carrying a contiguous payload chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipsubChunkMessage {
    pub payload_len: u64,
    pub payload_hash: [u8; 32],
    pub index: u32,
    pub chunk_count: u32,
    pub data: Vec<u8>,
}

impl GossipsubChunkMessage {
    pub fn encode(&self) -> Vec<u8> {
        bincode::serialize(self).expect("serialize gossipsub chunk")
    }

    fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), bincode::Error> {
        let chunk: Self = bincode::deserialize(bytes)?;
        let suffix = &bytes[CHUNK_HEADER_LEN + chunk.data.len()..];
        Ok((chunk, suffix))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkError {
    ZeroChunkCount,
    TooManyChunks,
}

impl fmt::Display for ChunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroChunkCount => write!(f, "chunk count must be positive"),
            Self::TooManyChunks => write!(f, "chunk count exceeds the wire format limit"),
        }
    }
}

impl std::error::Error for ChunkError {}

fn effective_chunk_count(payload_len: usize, configured_count: usize) -> Result<usize, ChunkError> {
    if configured_count == 0 {
        return Err(ChunkError::ZeroChunkCount);
    }
    let count = configured_count.min(payload_len.max(1));
    u32::try_from(count).map_err(|_| ChunkError::TooManyChunks)?;
    Ok(count)
}

fn expected_chunk_len(payload_len: usize, chunk_count: usize, index: usize) -> Option<usize> {
    if chunk_count == 0 || index >= chunk_count {
        return None;
    }
    let chunk_len = payload_len.div_ceil(chunk_count);
    let start = chunk_len.checked_mul(index)?;
    Some(payload_len.saturating_sub(start).min(chunk_len))
}

/// Split `payload` into up to `configured_count` contiguous chunks.
/// The last chunks may be empty when rounding up the chunk size.
/// An empty payload is represented by one empty chunk.
pub fn split_payload(
    payload: &[u8],
    configured_count: usize,
) -> Result<Vec<GossipsubChunkMessage>, ChunkError> {
    let chunk_count = effective_chunk_count(payload.len(), configured_count)?;
    let chunk_len = payload.len().div_ceil(chunk_count);
    let payload_hash = sha256(payload);
    let mut chunks = Vec::with_capacity(chunk_count);

    for index in 0..chunk_count {
        let start = chunk_len.saturating_mul(index).min(payload.len());
        let end = start.saturating_add(chunk_len).min(payload.len());
        chunks.push(GossipsubChunkMessage {
            payload_len: payload.len() as u64,
            payload_hash,
            index: index as u32,
            chunk_count: chunk_count as u32,
            data: payload[start..end].to_vec(),
        });
    }
    Ok(chunks)
}

pub fn validate_signed_chunk_size(
    payload_len: usize,
    configured_count: usize,
    signature_size: usize,
) -> Result<(), String> {
    let count = effective_chunk_count(payload_len, configured_count).map_err(|e| e.to_string())?;
    let message_size = payload_len
        .div_ceil(count)
        .saturating_add(CHUNK_HEADER_LEN + proof_depth(count) * ROOT_LEN + RPC_OVERHEAD)
        .saturating_add(signature_size);
    if message_size > GOSSIPSUB_MAX_TRANSMIT_SIZE {
        return Err(format!(
            "signed chunk exceeds the Gossipsub frame budget of {GOSSIPSUB_MAX_TRANSMIT_SIZE} bytes"
        ));
    }
    Ok(())
}

pub fn encode_chunks(
    payload: &[u8],
    chunk_count: usize,
    signature_size: usize,
) -> Result<impl ExactSizeIterator<Item = Vec<u8>>, ChunkError> {
    let chunks = split_payload(payload, chunk_count)?;
    let signed = (signature_size != 0).then(|| {
        let tree = ChunkTree::new(chunks.iter().map(|chunk| chunk.data.as_slice()));
        let signature = mock_signature(tree.root(), signature_size);
        (tree, signature)
    });
    Ok(chunks.into_iter().map(move |chunk| {
        let mut bytes = chunk.encode();
        if let Some((tree, signature)) = &signed {
            bytes.reserve(proof_depth(chunk.chunk_count as usize) * ROOT_LEN + signature.len());
            for sibling in tree.proof(chunk.index as usize) {
                bytes.extend_from_slice(&sibling);
            }
            bytes.extend_from_slice(signature);
        }
        bytes
    }))
}

struct Assembly {
    payload_len: usize,
    chunk_count: usize,
    chunks: HashMap<usize, Vec<u8>>,
    signed_root: Option<(Root, Vec<u8>)>,
}

/// Result from accepting one chunk into an assembler.
pub struct ChunkMergeOutcome {
    pub added: bool,
    pub distinct: usize,
    pub payload: Option<Vec<u8>>,
}

/// Collects chunks for a small number of concurrently propagated payloads.
pub struct GossipsubChunkAssembler {
    assemblies: HashMap<[u8; 32], Assembly>,
    signature_size: usize,
}

impl GossipsubChunkAssembler {
    pub fn new(signature_size: usize) -> Self {
        Self {
            assemblies: HashMap::new(),
            signature_size,
        }
    }

    pub fn receive(
        &mut self,
        bytes: &[u8],
        subnet: Option<usize>,
    ) -> Option<(u32, ChunkMergeOutcome)> {
        let (chunk, proof_and_signature) = GossipsubChunkMessage::decode(bytes).ok()?;
        if subnet.is_some_and(|subnet| chunk.index as usize != subnet) {
            return None;
        }
        Some((
            chunk.chunk_count,
            self.merge_with_proof(chunk, proof_and_signature),
        ))
    }

    #[cfg(test)]
    pub fn merge(&mut self, message: GossipsubChunkMessage) -> ChunkMergeOutcome {
        self.merge_with_proof(message, &[])
    }

    /// Validate and merge a chunk. Invalid messages and duplicate indices are
    /// ignored. A payload is returned only after every chunk is present and its
    /// SHA-256 commitment matches.
    fn merge_with_proof(
        &mut self,
        message: GossipsubChunkMessage,
        proof_and_signature: &[u8],
    ) -> ChunkMergeOutcome {
        let invalid = || ChunkMergeOutcome {
            added: false,
            distinct: 0,
            payload: None,
        };
        let Ok(payload_len) = usize::try_from(message.payload_len) else {
            return invalid();
        };
        let chunk_count = message.chunk_count as usize;
        let index = message.index as usize;
        if chunk_count == 0
            || chunk_count > payload_len.max(1)
            || index >= chunk_count
            || expected_chunk_len(payload_len, chunk_count, index) != Some(message.data.len())
        {
            return invalid();
        }

        let payload_hash = message.payload_hash;
        let existing = self.assemblies.get(&payload_hash);
        if let Some(assembly) = existing {
            if assembly.payload_len != payload_len || assembly.chunk_count != chunk_count {
                return invalid();
            }
        } else if self.assemblies.len() == MAX_ASSEMBLIES {
            return invalid();
        }
        let signed_root = if self.signature_size != 0 {
            let proof_len = proof_depth(chunk_count) * ROOT_LEN;
            let Some((proof, signature)) = proof_and_signature.split_at_checked(proof_len) else {
                return invalid();
            };
            if signature.len() != self.signature_size {
                return invalid();
            }
            let root = root_from_proof(
                &message.data,
                index,
                proof.as_chunks::<ROOT_LEN>().0.iter().copied(),
            );
            if let Some((previous_root, expected)) = existing.and_then(|a| a.signed_root.as_ref()) {
                if *previous_root != root || expected.as_slice() != signature {
                    return invalid();
                }
                None
            } else {
                let expected = mock_signature(root, self.signature_size);
                if expected != signature {
                    return invalid();
                }
                Some((root, expected))
            }
        } else {
            if !proof_and_signature.is_empty() {
                return invalid();
            }
            None
        };

        let assembly = self
            .assemblies
            .entry(payload_hash)
            .or_insert_with(|| Assembly {
                payload_len,
                chunk_count,
                chunks: HashMap::new(),
                signed_root,
            });
        let added = if let std::collections::hash_map::Entry::Vacant(entry) =
            assembly.chunks.entry(index)
        {
            entry.insert(message.data);
            true
        } else {
            false
        };
        let distinct = assembly.chunks.len();
        if distinct != chunk_count {
            return ChunkMergeOutcome {
                added,
                distinct,
                payload: None,
            };
        }

        let mut payload = Vec::with_capacity(payload_len);
        for index in 0..chunk_count {
            let Some(chunk) = assembly.chunks.get(&index) else {
                return invalid();
            };
            payload.extend_from_slice(chunk);
        }
        self.assemblies.remove(&payload_hash);
        if payload.len() != payload_len || sha256(&payload) != payload_hash {
            return ChunkMergeOutcome {
                added,
                distinct,
                payload: None,
            };
        }
        ChunkMergeOutcome {
            added,
            distinct,
            payload: Some(payload),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_reassembles_sixty_four_chunks() {
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let mut chunks = split_payload(&payload, 64).unwrap();
        assert_eq!(chunks.len(), 64);

        let mut assembler = GossipsubChunkAssembler::new(0);
        let mut recovered = None;
        while let Some(chunk) = chunks.pop() {
            recovered = assembler.merge(chunk).payload.or(recovered);
        }
        assert_eq!(recovered, Some(payload));
    }

    #[test]
    fn uneven_chunks_cover_the_payload() {
        let chunks = split_payload(b"abcdefghij", 3).unwrap();
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.data.len())
                .collect::<Vec<_>>(),
            [4, 4, 2]
        );
    }

    #[test]
    fn signed_chunk_overhead_and_reassembly() {
        let data = b"abcdefgh";
        // One chunk has no path. Six chunks round up to an eight-leaf tree
        // and leave empty chunks at the end of the original split.
        for (count, depth) in [(1, 0), (6, 3)] {
            let size = 2417;
            let unsigned = encode_chunks(data, count, 0).unwrap();
            let signed = encode_chunks(data, count, size).unwrap();
            let mut receiver = GossipsubChunkAssembler::new(size);
            let mut recovered = None;
            for (index, (unsigned, signed)) in unsigned.zip(signed).enumerate() {
                assert_eq!(signed.len() - unsigned.len(), depth * 32 + size);
                assert!(signed.starts_with(&unsigned));
                let (_, outcome) = receiver.receive(&signed, Some(index)).unwrap();
                assert!(outcome.added);
                recovered = outcome.payload;
            }
            assert_eq!(recovered.as_deref(), Some(data.as_slice()));
        }
    }

    #[test]
    fn signed_chunks_reject_bad_proofs_and_signatures() {
        let size = 2400;
        let mut signed = encode_chunks(b"abcdefghi", 3, size).unwrap();
        let chunk = signed.next().unwrap();
        let second = signed.next().unwrap();
        let mut receiver = GossipsubChunkAssembler::new(size);
        for offset in [CHUNK_HEADER_LEN + 3, chunk.len() - 1] {
            let mut tampered = chunk.clone();
            tampered[offset] ^= 1;
            assert!(!receiver.receive(&tampered, None).unwrap().1.added);
        }
        assert!(
            !receiver
                .receive(&chunk[..chunk.len() - 1], None)
                .unwrap()
                .1
                .added
        );
        assert!(receiver.receive(&chunk, None).unwrap().1.added);

        // Even a matching mock signature for a different proof root is
        // inconsistent with the root already accepted for this payload.
        let mut different_root = second;
        let (message, suffix) = GossipsubChunkMessage::decode(&different_root).unwrap();
        let mut proof = suffix[..64].as_chunks::<32>().0.to_vec();
        proof[0][0] ^= 1;
        let root = root_from_proof(&message.data, 1, proof.iter().copied());
        let proof_start = CHUNK_HEADER_LEN + message.data.len();
        different_root.truncate(proof_start);
        different_root.extend_from_slice(proof.as_flattened());
        different_root.extend_from_slice(&mock_signature(root, size));
        assert!(!receiver.receive(&different_root, None).unwrap().1.added);
    }

    #[test]
    fn count_is_capped_to_non_empty_chunks() {
        let chunks = split_payload(b"abc", 64).unwrap();
        assert_eq!(chunks.len(), 3);
        assert!(chunks.iter().all(|chunk| !chunk.data.is_empty()));
    }

    #[test]
    fn incomplete_duplicate_and_malformed_chunks_do_not_reconstruct() {
        let chunks = split_payload(b"abcdefgh", 4).unwrap();
        let mut assembler = GossipsubChunkAssembler::new(0);
        assert!(assembler.merge(chunks[0].clone()).added);
        assert!(!assembler.merge(chunks[0].clone()).added);

        let mut malformed = chunks[1].clone();
        malformed.index = malformed.chunk_count;
        assert!(!assembler.merge(malformed).added);

        assert!(assembler.merge(chunks[1].clone()).payload.is_none());
        assert!(assembler.merge(chunks[2].clone()).payload.is_none());
    }

    #[test]
    fn hash_mismatch_is_rejected() {
        let mut chunks = split_payload(b"abcdefgh", 2).unwrap();
        chunks[1].data[0] ^= 1;
        let mut assembler = GossipsubChunkAssembler::new(0);
        assert!(assembler.merge(chunks.remove(0)).payload.is_none());
        assert!(assembler.merge(chunks.remove(0)).payload.is_none());
    }

    #[test]
    fn zero_chunk_count_is_rejected() {
        assert_eq!(
            split_payload(b"payload", 0),
            Err(ChunkError::ZeroChunkCount)
        );
    }
}
