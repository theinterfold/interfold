// SPDX-License-Identifier: LGPL-3.0-only

//! Deterministic encoding of the disabled dealer/recipient joins. These inputs carry proofs, not
//! signature/chain authority. Callers authenticate children and supply canonical context/roster.

use super::{binding_json, dealers, invalid, owner, SetupBinding};
use crate::{compute_vk_hash, WitnessError};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use e3_zk_config::{
    field::get_zkp_modulus,
    synchronized::{
        public_signals::{Field, PublicSignals},
        Configs,
    },
    CircuitName,
};
use num_bigint::{BigInt, Sign};
use serde_json::{json, Value};

pub struct Child<'a> {
    pub circuit: CircuitName,
    pub proof: &'a [u8],
    pub public_signals: &'a [u8],
}

pub struct VerificationKey<'a> {
    pub fields: &'a [u8],
    pub hash: Field,
}

impl VerificationKey<'_> {
    /// Check the local bb 6 UltraHonk recursive VK and its sidecar as a pair.
    pub fn validate_recursive_honk(&self) -> Result<(), WitnessError> {
        if self.fields.len() != 115 * 32 {
            return Err(WitnessError::VerificationKey(
                "expected a 115-field UltraHonk recursive VK".into(),
            ));
        }
        let scalars = self
            .fields
            .chunks_exact(32)
            .map(|bytes| {
                canonical(bytes.try_into().unwrap())
                    .map_err(|error| WitnessError::VerificationKey(error.to_string()))?;
                Ok(Fr::from_be_bytes_mod_order(bytes))
            })
            .collect::<Result<Vec<_>, WitnessError>>()?;
        if e3_safe::bb_poseidon2_hash(&scalars)
            .into_bigint()
            .to_bytes_be()
            != self.hash
        {
            return Err(WitnessError::VerificationKey(
                "VK does not match its hash".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn insert(&self, input: &mut Value, prefix: &str) -> Result<(), WitnessError> {
        canonical(&self.hash).map_err(|error| WitnessError::VerificationKey(error.to_string()))?;
        input[format!("{prefix}_vk")] = fields(self.fields)
            .map_err(|error| WitnessError::VerificationKey(error.to_string()))?;
        input[format!("{prefix}_key_hash")] = json!(format!("0x{}", hex::encode(self.hash)));
        Ok(())
    }
}

/// Ordered immediate keys and all descendants of the recipient setup proof. The setup circuit's
/// own VK is selected separately by its verifier, not recursively included in itself.
pub struct VerificationKeys<'a> {
    pub c0: VerificationKey<'a>,
    pub c1: VerificationKey<'a>,
    pub c2: VerificationKey<'a>,
    pub c3: VerificationKey<'a>,
    pub c3_group: Option<VerificationKey<'a>>,
    pub c4: VerificationKey<'a>,
    pub node: VerificationKey<'a>,
}

pub(crate) fn hash(fields: &[Field]) -> Result<Field, WitnessError> {
    for field in fields {
        canonical(field).map_err(|error| WitnessError::VerificationKey(error.to_string()))?;
    }
    let value = compute_vk_hash(
        fields
            .iter()
            .map(|field| Fr::from_be_bytes_mod_order(field))
            .collect(),
    );
    Ok(value.into_bigint().to_bytes_be().try_into().unwrap())
}

impl VerificationKeys<'_> {
    pub fn dealer_tree(&self) -> Result<Field, WitnessError> {
        match &self.c3_group {
            Some(group) => hash(&[self.c1.hash, self.c2.hash, group.hash, self.c3.hash]),
            None => hash(&[self.c1.hash, self.c2.hash, self.c3.hash]),
        }
    }

    pub fn setup_tree(&self) -> Result<Field, WitnessError> {
        hash(&[
            self.node.hash,
            self.dealer_tree()?,
            self.c0.hash,
            self.c2.hash,
            self.c4.hash,
        ])
    }
}

pub(super) fn canonical(field: &Field) -> Result<(), WitnessError> {
    if BigInt::from_bytes_be(Sign::Plus, field) >= get_zkp_modulus() {
        return Err(invalid("noncanonical recursive field"));
    }
    Ok(())
}

pub(crate) fn fields(bytes: &[u8]) -> Result<Value, WitnessError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(32) {
        return Err(invalid("recursive fields must be nonempty 32-byte scalars"));
    }
    let mut result = Vec::new();
    for bytes in bytes.chunks_exact(32) {
        canonical(bytes.try_into().unwrap())?;
        result.push(format!("0x{}", hex::encode(bytes)));
    }
    Ok(json!(result))
}

pub(crate) fn statement(
    config: &Configs,
    child: &Child<'_>,
    expected: CircuitName,
) -> Result<PublicSignals, WitnessError> {
    if child.circuit != expected {
        return Err(invalid("unexpected synchronized child circuit"));
    }
    PublicSignals::decode(config, expected, child.public_signals)
        .map_err(|error| invalid(&error.to_string()))
}

fn identity(public: &PublicSignals, binding: SetupBinding, id: u32) -> Result<(), WitnessError> {
    if public.binding() != Some(binding) || public.party_id() != Some(id) {
        return Err(invalid("child belongs to another setup or party"));
    }
    Ok(())
}

pub(crate) fn insert_child(
    json: &mut Value,
    prefix: &str,
    child: &Child<'_>,
    key: &VerificationKey<'_>,
) -> Result<(), WitnessError> {
    key.insert(json, prefix)?;
    json[format!("{prefix}_proof")] = fields(child.proof)?;
    json[format!("{prefix}_public")] = fields(child.public_signals)?;
    Ok(())
}

/// Only public statements are hashed. Cryptographic verification/authentication belongs to the
/// caller; malformed layouts, identity, shape, order and mixed genealogy are rejected here.
pub fn dealer_batch(
    config: &Configs,
    binding: SetupBinding,
    roster: &[u32],
    nodes: &[Child<'_>],
) -> Result<Field, WitnessError> {
    dealers(config, roster)?;
    if nodes.len() != roster.len() {
        return Err(invalid("incomplete dealer batch"));
    }
    let mut payload = super::commitments::prefix(5, config, binding);
    payload.extend([
        Fr::from(roster.len() as u64),
        Fr::from(config.threshold.moduli().len() as u64),
    ]);
    let mut tree = None;
    for (&id, node) in roster.iter().zip(nodes) {
        let public = statement(config, node, CircuitName::NodeFold)?;
        identity(&public, binding, id)?;
        if tree.is_some_and(|expected| public.tree_hash() != Some(expected)) {
            return Err(invalid("mixed dealer genealogy"));
        }
        tree = public.tree_hash();
        payload.extend(
            public
                .fields()
                .iter()
                .map(|field| Fr::from_be_bytes_mod_order(field)),
        );
    }
    let value = super::commitments::commit(payload);
    let (_, bytes) = value.to_bytes_be();
    let mut field = [0; 32];
    field[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(field)
}

pub struct C3Group {
    pub inputs: Value,
    public_signals: Vec<u8>,
}

pub struct DealerInputs {
    outer: Value,
    groups: Vec<C3Group>,
}

impl DealerInputs {
    pub fn groups(&self) -> &[C3Group] {
        &self.groups
    }

    /// The consumer reconstructs each group's statement from the same C3 rows it joins to C2.
    pub fn finish(mut self, groups: &[Child<'_>]) -> Result<Value, WitnessError> {
        if groups.len() != self.groups.len() {
            return Err(invalid("wrong number of C3 group proofs"));
        }
        if !groups.is_empty() {
            let mut proofs = Vec::with_capacity(groups.len());
            for (group, expected) in groups.iter().zip(self.groups) {
                if group.circuit != CircuitName::SynchronizedC3Group
                    || group.public_signals != expected.public_signals
                {
                    return Err(invalid("C3 group does not open its expected ordered rows"));
                }
                proofs.push(fields(group.proof)?);
            }
            self.outer["group_proofs"] = Value::Array(proofs);
        }
        Ok(self.outer)
    }
}

fn c3_inputs(rows: &[Child<'_>], key: &VerificationKey<'_>) -> Result<Value, WitnessError> {
    let mut input = json!({
        "c3_proofs": rows.iter().map(|row| fields(row.proof)).collect::<Result<Vec<_>, _>>()?,
        "c3_public": rows.iter().map(|row| fields(row.public_signals)).collect::<Result<Vec<_>, _>>()?,
    });
    key.insert(&mut input, "c3")?;
    Ok(input)
}

/// Complete non-self C3 fan-out, recipient-major then threshold CRT-major. Validate the entire
/// dealer before scheduling any group proof, including joins across group boundaries.
pub fn dealer_inputs(
    config: &Configs,
    binding: SetupBinding,
    id: u32,
    c1: Child<'_>,
    c2: Child<'_>,
    c3: &[Child<'_>],
    keys: &VerificationKeys<'_>,
) -> Result<DealerInputs, WitnessError> {
    owner(config, id)?;
    let generation = statement(config, &c1, CircuitName::PkGeneration)?;
    let sharing = statement(config, &c2, CircuitName::SkShareComputation)?;
    identity(&generation, binding, id)?;
    identity(&sharing, binding, id)?;
    if generation.sk_commitment() != sharing.sk_commitment() {
        return Err(invalid("C1/C2 secret differs"));
    }
    let n = config.committee.values().n;
    let l = config.threshold.moduli().len();
    if c3.len() != (n - 1) * l {
        return Err(invalid("incomplete non-self C3 fan-out"));
    }
    let mut slot = 0;
    for recipient in (0..n).filter(|&recipient| recipient != id as usize) {
        let mut key = None;
        for limb in 0..l {
            let public = statement(config, &c3[slot], CircuitName::ShareEncryption)?;
            if public.message_commitments().unwrap()[0]
                != sharing.message_commitments().unwrap()[recipient * l + limb]
            {
                return Err(invalid("C2/C3 message differs"));
            }
            if key.is_some_and(|key| Some(key) != public.pk_commitment()) {
                return Err(invalid("C3 recipient key differs across CRT rows"));
            }
            key = public.pk_commitment();
            slot += 1;
        }
    }
    let mut groups = Vec::new();
    let mut input = match (config.c3_group_rows(), &keys.c3_group) {
        (None, None) => c3_inputs(c3, &keys.c3)?,
        (Some(width), Some(group_key)) => {
            if !c3.len().is_multiple_of(width) {
                return Err(invalid("incomplete final C3 group"));
            }
            for rows in c3.chunks_exact(width) {
                let mut public_signals = keys.c3.hash.to_vec();
                for row in rows {
                    public_signals.extend_from_slice(row.public_signals);
                }
                groups.push(C3Group {
                    inputs: c3_inputs(rows, &keys.c3)?,
                    public_signals,
                });
            }
            let mut outer = json!({
                "c3_key_hash": format!("0x{}", hex::encode(keys.c3.hash)),
                "c3_public": c3.iter().map(|row| fields(row.public_signals)).collect::<Result<Vec<_>, _>>()?,
            });
            group_key.insert(&mut outer, "group")?;
            outer
        }
        _ => {
            return Err(WitnessError::VerificationKey(
                "wrong C3 group key selection".into(),
            ))
        }
    };
    input["setup_binding"] = binding_json(binding);
    input["dealer_id"] = json!(id);
    insert_child(&mut input, "c1", &c1, &keys.c1)?;
    insert_child(&mut input, "c2", &c2, &keys.c2)?;
    Ok(DealerInputs {
        outer: input,
        groups,
    })
}

/// Direct dealer circuit inputs (Minimum and Micro).
pub fn dealer(
    config: &Configs,
    binding: SetupBinding,
    id: u32,
    c1: Child<'_>,
    c2: Child<'_>,
    c3: &[Child<'_>],
    keys: &VerificationKeys<'_>,
) -> Result<Value, WitnessError> {
    dealer_inputs(config, binding, id, c1, c2, c3, keys)?.finish(&[])
}

/// Join the selected dealers to one recipient, including recipients outside H. Its own C2 is
/// needed even outside H to anchor the outgoing half of the bidirectional bundle.
#[allow(clippy::too_many_arguments)]
pub fn recipient(
    config: &Configs,
    binding: SetupBinding,
    id: u32,
    roster: &[u32],
    c0: Child<'_>,
    c2: Child<'_>,
    c4: Child<'_>,
    nodes: &[Child<'_>],
    keys: &VerificationKeys<'_>,
) -> Result<Value, WitnessError> {
    owner(config, id)?;
    dealers(config, roster)?;
    let pk = statement(config, &c0, CircuitName::PkBfv)?;
    let own = statement(config, &c2, CircuitName::SkShareComputation)?;
    let opening = statement(config, &c4, CircuitName::DkgShareDecryption)?;
    identity(&own, binding, id)?;
    identity(&opening, binding, id)?;
    if opening.dealers().as_deref() != Some(roster)
        || own.outgoing_root() != opening.outgoing_root()
        || nodes.len() != roster.len()
    {
        return Err(invalid("C4 roster or outgoing-root anchor differs"));
    }
    let l = config.threshold.moduli().len();
    let mut trees = Vec::with_capacity(nodes.len());
    for (row, (&dealer, node)) in roster.iter().zip(nodes).enumerate() {
        let public = statement(config, node, CircuitName::NodeFold)?;
        identity(&public, binding, dealer)?;
        trees.push(public.tree_hash());
        let messages = public.message_commitments().unwrap();
        if messages[id as usize * l..(id as usize + 1) * l]
            != opening.message_commitments().unwrap()[row * l..(row + 1) * l]
        {
            return Err(invalid("C2/C4 message differs"));
        }
        if dealer == id {
            if public.outgoing_root() != own.outgoing_root()
                || public.message_commitments() != own.message_commitments()
            {
                return Err(invalid("own C2 contribution differs"));
            }
        } else if public.recipient_keys().unwrap()[id as usize] != pk.pk_commitment().unwrap() {
            return Err(invalid("C3 key differs from recipient C0"));
        }
    }
    // Check every independent statement before assigning a local-key retry disposition.
    let tree = keys.dealer_tree()?;
    if trees.iter().any(|candidate| *candidate != Some(tree)) {
        return Err(WitnessError::VerificationKey(
            "dealer genealogy differs from the local verifier keys".into(),
        ));
    }
    let mut input = json!({
        "expected_tree_hash": format!("0x{}", hex::encode(keys.setup_tree()?)),
        "setup_binding": binding_json(binding),
        "recipient_id": id,
        "dealer_ids": roster,
    });
    insert_child(&mut input, "c0", &c0, &keys.c0)?;
    insert_child(&mut input, "c2", &c2, &keys.c2)?;
    insert_child(&mut input, "c4", &c4, &keys.c4)?;
    insert_child(&mut input, "node", &nodes[0], &keys.node)?;
    input.as_object_mut().unwrap().remove("node_proof");
    input["node_proofs"] = Value::Array(
        nodes
            .iter()
            .map(|child| fields(child.proof))
            .collect::<Result<_, _>>()?,
    );
    input["node_public"] = Value::Array(
        nodes
            .iter()
            .map(|child| fields(child.public_signals))
            .collect::<Result<_, _>>()?,
    );
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use e3_committee::CiphernodesCommitteeSize;
    use e3_fhe_params::BfvProfile;

    fn key(fields: &[u8], hash: u8) -> VerificationKey<'_> {
        let mut value = [0; 32];
        value[31] = hash;
        VerificationKey {
            fields,
            hash: value,
        }
    }

    fn keys(fields: &[u8]) -> VerificationKeys<'_> {
        VerificationKeys {
            c0: key(fields, 1),
            c1: key(fields, 2),
            c2: key(fields, 3),
            c3: key(fields, 4),
            c3_group: None,
            c4: key(fields, 5),
            node: key(fields, 6),
        }
    }

    #[test]
    fn every_descendant_and_its_position_affects_the_setup_anchor() {
        let bytes = [0; 32];
        let original = keys(&bytes).setup_tree().unwrap();
        for index in 0..6 {
            let mut changed = keys(&bytes);
            let hash = match index {
                0 => &mut changed.c0.hash,
                1 => &mut changed.c1.hash,
                2 => &mut changed.c2.hash,
                3 => &mut changed.c3.hash,
                4 => &mut changed.c4.hash,
                _ => &mut changed.node.hash,
            };
            hash[31] += 10;
            assert_ne!(changed.setup_tree().unwrap(), original);
        }
        let mut grouped = keys(&bytes);
        grouped.c3_group = Some(key(&bytes, 7));
        let grouped_tree = grouped.setup_tree().unwrap();
        assert_ne!(original, grouped_tree);
        grouped.c3.hash[31] ^= 1;
        assert_ne!(grouped_tree, grouped.setup_tree().unwrap());
        grouped.c3.hash[31] ^= 1;
        grouped.c3_group = Some(key(&bytes, 8));
        assert_ne!(grouped_tree, grouped.setup_tree().unwrap());
        let mut changed = keys(&bytes);
        std::mem::swap(&mut changed.c1, &mut changed.c3);
        assert_ne!(changed.setup_tree().unwrap(), original);
        changed.c0.hash = [255; 32];
        assert!(changed.setup_tree().is_err());
        assert!(fields(&[0; 31]).is_err());
        assert!(fields(&[255; 32]).is_err());
    }

    #[test]
    fn small_dealer_groups_bind_the_c3_key_and_every_ordered_non_self_row() {
        use CircuitName::{PkGeneration, ShareEncryption, SkShareComputation, SynchronizedC3Group};
        let config = Configs::for_profile(
            BfvProfile::SyncDecX3Secure8192,
            CiphernodesCommitteeSize::Small,
        )
        .unwrap();
        let proof = [0; 32];
        let mut keys = keys(&proof);
        keys.c3_group = Some(key(&proof, 7));
        // A self slot in the middle makes a full-committee position differ from a non-self row.
        let dealer = 5u32;
        let mut c1 = [0; 5 * 32];
        let mut c2 = vec![0; (5 + 19 * 3) * 32];
        c1[95] = dealer as u8;
        c2[95] = dealer as u8;
        let mut c3 = Vec::new();
        for recipient in 0..19 {
            for limb in 0..3 {
                let slot = 3 * recipient + limb;
                let tag = (slot + 1) as u8;
                c2[(4 + slot) * 32 + 31] = tag;
                if recipient != dealer as usize {
                    let mut row = [0; 96];
                    row[31] = recipient as u8;
                    row[63] = tag;
                    row[95] = tag + 60;
                    c3.push(row);
                }
            }
        }
        let prepare = || {
            dealer_inputs(
                &config,
                [0, 0],
                dealer,
                Child {
                    circuit: PkGeneration,
                    proof: &proof,
                    public_signals: &c1,
                },
                Child {
                    circuit: SkShareComputation,
                    proof: &proof,
                    public_signals: &c2,
                },
                &c3.iter()
                    .map(|row| Child {
                        circuit: ShareEncryption,
                        proof: &proof,
                        public_signals: row,
                    })
                    .collect::<Vec<_>>(),
                &keys,
            )
            .unwrap()
        };
        let statements: Vec<Vec<u8>> = c3
            .chunks_exact(18)
            .map(|rows| {
                let mut statement = keys.c3.hash.to_vec();
                for row in rows {
                    statement.extend(row);
                }
                statement
            })
            .collect();
        let finish = |rows: &[Vec<u8>]| {
            prepare().finish(
                &rows
                    .iter()
                    .map(|row| Child {
                        circuit: SynchronizedC3Group,
                        proof: &proof,
                        public_signals: row,
                    })
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(prepare().groups().len(), 3);
        let outer = finish(&statements).unwrap();
        assert_eq!(outer["group_proofs"].as_array().unwrap().len(), 3);
        assert_eq!(outer["c3_public"].as_array().unwrap().len(), 54);
        assert!(finish(&statements[..2]).is_err());
        let mut wrong = statements.clone();
        wrong.swap(1, 2);
        assert!(finish(&wrong).is_err());
        for field in [0, 1, 54] {
            let mut wrong = statements.clone();
            wrong[2][32 * field + 31] ^= 1;
            assert!(finish(&wrong).is_err());
        }
    }

    #[test]
    fn incomplete_or_misordered_fanout_is_not_encoded() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        let mut c1 = vec![0; 5 * 32];
        let mut c2 = vec![0; 14 * 32];
        // Context [1,2], dealer 2. Same SK anchor and explicit recipient/CRT messages.
        for public in [&mut c1, &mut c2] {
            public[31] = 1;
            public[63] = 2;
            public[95] = 2;
        }
        for slot in 0..9 {
            c2[(4 + slot) * 32 + 31] = slot as u8 + 1;
        }
        let bytes = [0; 32]; // Synthetic proof bytes test encoding only.
        let mut transport = vec![vec![0; 3 * 32]; 6];
        for (slot, public) in transport.iter_mut().enumerate() {
            public[31] = (slot / 3) as u8 + 10;
            public[63] = slot as u8 + 1;
        }
        let attempt = |transport: &[Vec<u8>]| {
            dealer(
                &config,
                [1, 2],
                2,
                Child {
                    circuit: CircuitName::PkGeneration,
                    proof: &bytes,
                    public_signals: &c1,
                },
                Child {
                    circuit: CircuitName::SkShareComputation,
                    proof: &bytes,
                    public_signals: &c2,
                },
                &transport
                    .iter()
                    .map(|public| Child {
                        circuit: CircuitName::ShareEncryption,
                        proof: &bytes,
                        public_signals: public,
                    })
                    .collect::<Vec<_>>(),
                &keys(&bytes),
            )
        };
        assert!(attempt(&transport).is_ok());
        assert!(attempt(&transport[..5]).is_err());
        transport.swap(0, 1);
        assert!(attempt(&transport).is_err());
        transport.swap(0, 1);
        transport[5][31] += 1;
        assert!(attempt(&transport).is_err());
    }

    #[test]
    fn recipient_semantic_faults_precede_local_genealogy_across_all_rows() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        let bytes = [0; 32];
        let keys = keys(&bytes);
        let c0 = vec![0; 32];
        let c2 = vec![0; 14 * 32];
        let mut c4 = vec![0; 14 * 32];
        c4[4 * 32 + 31] = 2;
        let mut nodes = vec![vec![0; 27 * 32]; 2];
        for (row, node) in nodes.iter_mut().enumerate() {
            node[2 * 32 + 31] = (row * 2) as u8;
            node[3 * 32..4 * 32].copy_from_slice(&keys.dealer_tree().unwrap());
        }
        let attempt = |nodes: &[Vec<u8>]| {
            recipient(
                &config,
                [0, 0],
                0,
                &[0, 2],
                Child {
                    circuit: CircuitName::PkBfv,
                    proof: &bytes,
                    public_signals: &c0,
                },
                Child {
                    circuit: CircuitName::SkShareComputation,
                    proof: &bytes,
                    public_signals: &c2,
                },
                Child {
                    circuit: CircuitName::DkgShareDecryption,
                    proof: &bytes,
                    public_signals: &c4,
                },
                &nodes
                    .iter()
                    .map(|node| Child {
                        circuit: CircuitName::NodeFold,
                        proof: &bytes,
                        public_signals: node,
                    })
                    .collect::<Vec<_>>(),
                &keys,
            )
        };
        attempt(&nodes).unwrap();
        nodes[0][3 * 32 + 31] ^= 1;
        assert!(matches!(
            attempt(&nodes),
            Err(WitnessError::VerificationKey(_))
        ));
        // Context, C2/C4 messages, own C2 and recipient C0 are independent of local VKs.
        for (row, slot) in [(1, 0), (1, 6), (0, 5), (1, 15)] {
            let mut altered = nodes.clone();
            altered[row][slot * 32 + 31] ^= 1;
            let error = attempt(&altered).unwrap_err();
            assert!(
                !matches!(error, WitnessError::VerificationKey(_)),
                "{error}"
            );
        }
    }

    #[test]
    fn batch_commits_every_public_slot_not_only_the_threshold_keys() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        let mut rows = vec![vec![0; 27 * 32]; 2];
        for (row, bytes) in rows.iter_mut().enumerate() {
            bytes[31] = 10;
            bytes[63] = 20;
            bytes[95] = (2 * row) as u8;
            bytes[127] = 100;
        }
        let attempt = |rows: &[Vec<u8>]| {
            dealer_batch(
                &config,
                [10, 20],
                &[0, 2],
                &rows
                    .iter()
                    .map(|bytes| Child {
                        circuit: CircuitName::NodeFold,
                        proof: &[],
                        public_signals: bytes,
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let original = attempt(&rows).unwrap();
        for row in 0..2 {
            for slot in 4..27 {
                let mut altered = rows.clone();
                altered[row][slot * 32 + 31] ^= 1;
                assert_ne!(attempt(&altered).unwrap(), original);
            }
        }
        assert!(attempt(&rows[..1]).is_err());
        rows.swap(0, 1);
        assert!(attempt(&rows).is_err());
    }
}
