//! Detached publisher attestations. Never derive trust from the supplied case.
use std::str::FromStr;

use hex::FromHex;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{CaseError, CaseManifest, CaseVerification};
use crate::AnalyzedCapture;

const ATTESTATION_VERSION: u32 = 1;
const DOMAIN: &[u8] = b"fireshark-case-attestation-v1\0";

/// A recipient's independently configured Ed25519 public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublisherKey([u8; 32]);

impl FromStr for PublisherKey {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        <[u8; 32]>::from_hex(value)
            .map(Self)
            .map_err(|_| "expected a 64-digit hexadecimal Ed25519 public key")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseAttestation {
    pub attestation_version: u32,
    /// Claimed Ed25519 public key, in hexadecimal. This is not a trust anchor.
    pub public_key: String,
    /// Ed25519 signature in hexadecimal.
    pub signature: String,
}

/// A present but damaged sidecar must not be interpreted as an unsigned case.
pub enum AttestationInput {
    Absent,
    Malformed,
    Supplied(CaseAttestation),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Absent,
    /// Valid signature by the independently pinned publisher.
    Trusted,
    /// Valid signature, but the key was not pinned or did not match.
    Untrusted,
    Invalid,
    UnsupportedVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplayStatus {
    Reproduced,
    SourceChanged,
    UnsupportedVersion,
    InvalidQuery,
    Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReport {
    pub report_version: u32,
    /// Size observed from the supplied capture, alongside the top-level digest.
    pub observed_bytes: u64,
    /// Compare digest and size even for a producer we cannot replay.
    pub source_matches: bool,
    pub replay: ReplayStatus,
    pub signature: SignatureStatus,
    /// Available only for a valid signature. Check signature status for trust.
    pub publisher_key: Option<String>,
}

impl CaseManifest {
    /// V1 signs the typed manifest, including the recorded queries, source
    /// identity, versions and all findings. Stream the fixed-order encoding to
    /// avoid buffering a second copy of a potentially large frame map.
    fn signing_input(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut digest = Sha256::new();
        serde_json::to_writer(&mut digest, self)?;
        let mut input = DOMAIN.to_vec();
        input.extend_from_slice(&digest.finalize());
        Ok(input)
    }

    /// The publisher chooses a local signing key explicitly. No field of the
    /// manifest can select a key, file or command.
    pub fn sign(&self, pkcs8: &[u8]) -> Result<CaseAttestation, &'static str> {
        // OpenSSL produces PKCS#8 v1 without a public key. ring derives it
        // from the seed and also accepts v2 documents containing the key.
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
            .map_err(|_| "expected an Ed25519 private key in unencrypted PKCS#8 DER")?;
        let input = self.signing_input().map_err(|_| "cannot encode case")?;
        Ok(CaseAttestation {
            attestation_version: ATTESTATION_VERSION,
            public_key: hex::encode(key.public_key().as_ref()),
            signature: hex::encode(key.sign(&input).as_ref()),
        })
    }

    /// Unlike legacy verification, a failed replay is a reportable outcome.
    /// Only successful replay supplies findings. A signature never substitutes
    /// for the comparison with the actual recording.
    pub fn verify_with_report(
        &self,
        capture: &AnalyzedCapture,
        attestation: AttestationInput,
        trusted: Option<PublisherKey>,
    ) -> Result<CaseVerification, CaseError> {
        let source = capture.source.as_ref().ok_or(CaseError::MissingSource)?;
        let source_matches =
            source.sha256 == self.source_sha256 && source.bytes == self.source_bytes;
        let (signature, publisher_key) = match attestation {
            AttestationInput::Supplied(proof) => proof.check(self, trusted),
            AttestationInput::Absent => (SignatureStatus::Absent, None),
            AttestationInput::Malformed => (SignatureStatus::Invalid, None),
        };
        let (replay, findings) = match self.verify(capture) {
            Ok(result) => (ReplayStatus::Reproduced, result.findings),
            Err(error) => {
                let status = match error {
                    CaseError::MissingSource => return Err(error),
                    CaseError::Version => ReplayStatus::UnsupportedVersion,
                    CaseError::SourceChanged => ReplayStatus::SourceChanged,
                    CaseError::Filter(_) | CaseError::Profile(_) => ReplayStatus::InvalidQuery,
                    CaseError::Replay => ReplayStatus::Mismatch,
                };
                (status, Vec::new())
            }
        };
        Ok(CaseVerification {
            verified: replay == ReplayStatus::Reproduced,
            source_sha256: source.sha256.clone(),
            frame_count: capture.packet_count() + capture.decode_failures.len(),
            findings,
            report: Some(EvidenceReport {
                report_version: 1,
                observed_bytes: source.bytes,
                source_matches,
                replay,
                signature,
                publisher_key,
            }),
        })
    }
}

impl CaseAttestation {
    fn check(
        &self,
        case: &CaseManifest,
        trusted: Option<PublisherKey>,
    ) -> (SignatureStatus, Option<String>) {
        if self.attestation_version != ATTESTATION_VERSION {
            return (SignatureStatus::UnsupportedVersion, None);
        }
        let (Ok(key), Ok(signature)) = (
            self.public_key.parse::<PublisherKey>(),
            <[u8; 64]>::from_hex(&self.signature),
        ) else {
            return (SignatureStatus::Invalid, None);
        };
        let Ok(input) = case.signing_input() else {
            return (SignatureStatus::Invalid, None);
        };
        if UnparsedPublicKey::new(&ED25519, key.0)
            .verify(&input, &signature)
            .is_err()
        {
            return (SignatureStatus::Invalid, None);
        }
        let status = if trusted == Some(key) {
            SignatureStatus::Trusted
        } else {
            SignatureStatus::Untrusted
        };
        (status, Some(hex::encode(key.0)))
    }
}
