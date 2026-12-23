use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::model::Decision;

use super::model::PrivilegedAuditEntry;

/// Hash used before the first record in a chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Append-only destination for privileged-action audit entries.
///
/// Implementations must seal each entry so that later edits are detectable,
/// and must return the entry's position in the chain.
pub trait PrivilegedAudit {
    fn append(&mut self, entry: PrivilegedAuditEntry) -> Result<u64, PrivilegedAuditError>;
}

/// A sealed audit record: the entry plus its chain metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrivilegedAuditRecord {
    pub sequence: u64,
    pub entry: PrivilegedAuditEntry,
    pub previous_hash: String,
    pub hash: String,
}

/// Deterministic serialization used to compute the hash. Field order is fixed
/// by declaration order, so the bytes are stable across processes.
#[derive(Serialize)]
struct HashedRecord<'a> {
    sequence: u64,
    actor: &'a str,
    action: &'a str,
    resource: &'a str,
    tenant: &'a Option<String>,
    justification: &'a str,
    approver: &'a Option<String>,
    decision: Decision,
    reason: &'a str,
    previous_hash: &'a str,
}

/// In-memory append-only hash chain.
#[derive(Clone, Debug, Default)]
pub struct PrivilegedAuditLog {
    records: Vec<PrivilegedAuditRecord>,
}

impl PrivilegedAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rehydrates a chain from stored records so verification can run at
    /// startup. Records are not re-hashed here; call [`Self::verify`].
    pub fn from_records(records: Vec<PrivilegedAuditRecord>) -> Self {
        Self { records }
    }

    pub fn records(&self) -> &[PrivilegedAuditRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn last_hash(&self) -> &str {
        self.records
            .last()
            .map(|record| record.hash.as_str())
            .unwrap_or(GENESIS_HASH)
    }

    /// Verifies ordering, linkage, and every recomputed hash.
    pub fn verify(&self) -> Result<(), PrivilegedAuditError> {
        let mut previous_hash = GENESIS_HASH.to_owned();
        for (index, record) in self.records.iter().enumerate() {
            let sequence = index as u64;
            if record.sequence != sequence || record.previous_hash != previous_hash {
                return Err(PrivilegedAuditError::BrokenChain { sequence });
            }
            if hash_record(sequence, record)? != record.hash {
                return Err(PrivilegedAuditError::BrokenChain { sequence });
            }
            previous_hash.clone_from(&record.hash);
        }
        Ok(())
    }
}

impl PrivilegedAudit for PrivilegedAuditLog {
    fn append(&mut self, entry: PrivilegedAuditEntry) -> Result<u64, PrivilegedAuditError> {
        let sequence = self.records.len() as u64;
        let previous_hash = self.last_hash().to_owned();
        let mut record = PrivilegedAuditRecord {
            sequence,
            entry,
            previous_hash,
            hash: String::new(),
        };
        record.hash = hash_record(sequence, &record)?;
        self.records.push(record);
        Ok(sequence)
    }
}

fn hash_record(
    sequence: u64,
    record: &PrivilegedAuditRecord,
) -> Result<String, PrivilegedAuditError> {
    let hashed = HashedRecord {
        sequence,
        actor: &record.entry.actor,
        action: &record.entry.action,
        resource: &record.entry.resource,
        tenant: &record.entry.tenant,
        justification: &record.entry.justification,
        approver: &record.entry.approver,
        decision: record.entry.decision,
        reason: &record.entry.reason,
        previous_hash: &record.previous_hash,
    };
    let bytes = serde_json::to_vec(&hashed).map_err(|_| PrivilegedAuditError::Encode)?;
    Ok(to_hex(&Sha256::digest(&bytes)))
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Audit chain failures.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum PrivilegedAuditError {
    #[error("privileged audit record could not be encoded")]
    Encode,
    #[error("privileged audit chain is broken at sequence {sequence}")]
    BrokenChain { sequence: u64 },
}
