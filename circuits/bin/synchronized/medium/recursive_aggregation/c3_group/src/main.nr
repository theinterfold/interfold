// SPDX-License-Identifier: LGPL-3.0-only

use bb_proof_verification::{UltraHonkVerificationKey, UltraHonkZKProof, verify_honk_proof};
use lib::configs::synchronized::sync_insecure_64::L_THRESHOLD;

// Eleven groups of four recipients cover all 44 non-self recipients without padding.
global ROWS: u32 = 4 * L_THRESHOLD;

fn main(
    c3_vk: UltraHonkVerificationKey,
    c3_proofs: [UltraHonkZKProof; ROWS],
    c3_key_hash: pub Field,
    c3_public: pub [[Field; 3]; ROWS],
) {
    for row in 0..ROWS {
        verify_honk_proof(c3_vk, c3_proofs[row], c3_public[row], c3_key_hash);
    }
}
