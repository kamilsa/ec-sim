//! Merkle proofs and simulated signatures for raw payload chunks.

use rand::{rngs::StdRng, RngExt, SeedableRng};
use sha2::{Digest, Sha256};

use crate::coding::sha256;

pub const DEFAULT_CHUNK_SIGNATURE_SIZE: usize = 2400;
pub const ROOT_LEN: usize = 32;
pub type Root = [u8; ROOT_LEN];

pub fn proof_depth(chunk_count: usize) -> usize {
    (usize::BITS - (chunk_count - 1).leading_zeros()) as usize
}

pub fn hash_pair(left: &Root, right: &Root) -> Root {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

pub struct ChunkTree(Vec<Vec<Root>>);

impl ChunkTree {
    pub fn new(chunks: impl ExactSizeIterator<Item = impl AsRef<[u8]>>) -> Self {
        let width = chunks.len().next_power_of_two();
        let mut leaves: Vec<_> = chunks.map(|chunk| sha256(chunk.as_ref())).collect();
        if leaves.len() < width {
            leaves.resize(width, sha256(&[]));
        }
        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            layers.push(
                layers
                    .last()
                    .unwrap()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[left, right]| hash_pair(left, right))
                    .collect(),
            );
        }
        Self(layers)
    }

    pub fn root(&self) -> Root {
        self.0.last().unwrap()[0]
    }

    pub fn proof(&self, index: usize) -> impl Iterator<Item = Root> + '_ {
        self.0[..self.0.len() - 1]
            .iter()
            .enumerate()
            .map(move |(level, layer)| layer[(index >> level) ^ 1])
    }
}

pub fn root_from_proof(
    chunk: &[u8],
    mut index: usize,
    proof: impl IntoIterator<Item = Root>,
) -> Root {
    let mut root = sha256(chunk);
    for sibling in proof {
        root = if index & 1 == 0 {
            hash_pair(&root, &sibling)
        } else {
            hash_pair(&sibling, &root)
        };
        index >>= 1;
    }
    root
}

/// Public, deterministic bytes for measuring network overhead. No signing key.
pub fn mock_signature(root: Root, size: usize) -> Vec<u8> {
    let mut signature = vec![0; size];
    if size != 0 {
        StdRng::from_seed(root).fill(signature.as_mut_slice());
    }
    signature
}
