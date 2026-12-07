use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fmt;

const RECEIPT_DOMAIN: &[u8] = b"signnode:attendance-receipt:v1\0";

#[derive(Debug, Eq, PartialEq)]
pub enum ReceiptError {
    EmptyIdentifier,
    IdentifierTooLong,
    InvalidPublicKey,
    InvalidSignature,
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyIdentifier => formatter.write_str("receipt identifiers must not be empty"),
            Self::IdentifierTooLong => formatter.write_str("receipt identifier is too long"),
            Self::InvalidPublicKey => formatter.write_str("invalid server public key"),
            Self::InvalidSignature => formatter.write_str("receipt signature verification failed"),
        }
    }
}

impl std::error::Error for ReceiptError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttendanceReceipt {
    pub receipt_id: String,
    pub session_id: String,
    pub student_id: String,
    pub course_id: String,
    pub issued_at_unix: u64,
    pub signature: [u8; 64],
}

impl AttendanceReceipt {
    pub fn issue(
        receipt_id: String,
        session_id: String,
        student_id: String,
        course_id: String,
        issued_at_unix: u64,
        server_key: &SigningKey,
    ) -> Result<Self, ReceiptError> {
        let mut receipt = Self {
            receipt_id,
            session_id,
            student_id,
            course_id,
            issued_at_unix,
            signature: [0; 64],
        };
        receipt.signature = server_key.sign(&receipt.signing_bytes()?).to_bytes();
        Ok(receipt)
    }

    pub fn verify(&self, server_public_key: &[u8; 32]) -> Result<(), ReceiptError> {
        let key = VerifyingKey::from_bytes(server_public_key)
            .map_err(|_| ReceiptError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&self.signing_bytes()?, &signature)
            .map_err(|_| ReceiptError::InvalidSignature)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, ReceiptError> {
        let mut bytes = Vec::with_capacity(RECEIPT_DOMAIN.len() + 128);
        bytes.extend_from_slice(RECEIPT_DOMAIN);
        append_identifier(&mut bytes, &self.receipt_id)?;
        append_identifier(&mut bytes, &self.session_id)?;
        append_identifier(&mut bytes, &self.student_id)?;
        append_identifier(&mut bytes, &self.course_id)?;
        bytes.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        Ok(bytes)
    }
}

fn append_identifier(bytes: &mut Vec<u8>, identifier: &str) -> Result<(), ReceiptError> {
    if identifier.is_empty() {
        return Err(ReceiptError::EmptyIdentifier);
    }
    let length = u32::try_from(identifier.len()).map_err(|_| ReceiptError::IdentifierTooLong)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(identifier.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn receipt(key: &SigningKey) -> AttendanceReceipt {
        AttendanceReceipt::issue(
            "receipt-1".into(),
            "session-1".into(),
            "student-1".into(),
            "course-1".into(),
            1_800_000_000,
            key,
        )
        .unwrap()
    }

    #[test]
    fn verifies_server_signed_receipt() {
        let key = test_key(7);
        let receipt = receipt(&key);

        assert_eq!(receipt.verify(key.verifying_key().as_bytes()), Ok(()));
    }

    #[test]
    fn rejects_receipt_field_tampering() {
        let key = test_key(7);
        let mut receipt = receipt(&key);
        receipt.student_id = "another-student".into();

        assert_eq!(
            receipt.verify(key.verifying_key().as_bytes()),
            Err(ReceiptError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_signature_from_another_server() {
        let key = test_key(7);
        let receipt = receipt(&key);

        assert_eq!(
            receipt.verify(test_key(8).verifying_key().as_bytes()),
            Err(ReceiptError::InvalidSignature)
        );
    }

    #[test]
    fn refuses_empty_identifiers() {
        let result = AttendanceReceipt::issue(
            String::new(),
            "session-1".into(),
            "student-1".into(),
            "course-1".into(),
            1_800_000_000,
            &test_key(7),
        );

        assert_eq!(result, Err(ReceiptError::EmptyIdentifier));
    }
}
