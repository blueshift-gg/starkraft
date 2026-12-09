/// Every way verification can fail. Malformed input never panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    UnsupportedConfig,
    BadHeader,
    NonCanonicalField,
    OodPointInDomain,
    ZeroDenominator,
    OodEvaluationMismatch,
    MerkleRootMismatch,
    MerkleStackNotEmpty,
    FriRowMismatch,
    FinalPolyMismatch,
    PowWitness,
    Transcript,
    TrailingData,
    Incomplete,
    AlreadyFailed,
    BadState,
    /// The statement does not fit the configuration: a key statement that
    /// is not a canonical point of edwards25519.
    BadStatement,
}

impl From<stark_protocol::transcript::TranscriptError> for VerifyError {
    fn from(_: stark_protocol::transcript::TranscriptError) -> Self {
        VerifyError::Transcript
    }
}
