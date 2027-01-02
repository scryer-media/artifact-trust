//! The closed set of causes behind this crate's [`Error`](crate::Error). A
//! caller decides on the variant; the text an operator reads comes from it.
use std::fmt;

use serde::Deserialize;

/// Why a signed artifact or its bundle was refused.
#[derive(Debug, thiserror::Error)]
pub enum ValidationFault {
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore bundle UTF-8: {0}")]
    BundleUtf8(#[source] std::str::Utf8Error),
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore bundle: {0}")]
    BundleJson(#[source] serde_json::Error),
    #[error(
        "unsupported Sigstore bundle content; expected a Cosign v2 blob signature or a Sigstore v0.3 message signature"
    )]
    UnsupportedBundleContent,
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore v0.3 bundle: {0}")]
    V03BundleParse(#[source] BundleParseFault),
    #[error("unsupported Sigstore message-signature bundle media type: {0}")]
    UnsupportedBundleMediaType(String),
    #[error("Sigstore v0.3 bundle is missing verification material")]
    MissingVerificationMaterial,
    #[error("Sigstore v0.3 bundle contains too many RFC3161 timestamps")]
    TooManyTimestamps,
    #[error("Sigstore v0.3 bundle must contain exactly one transparency-log entry")]
    TlogEntryCount,
    #[error("Sigstore v0.3 keyless bundle must contain exactly one leaf certificate")]
    MissingLeafCertificate,
    #[error("Sigstore v0.3 bundle contains an empty leaf certificate")]
    EmptyLeafCertificate,
    #[error("Sigstore v0.3 plugin bundle must contain a message signature")]
    MissingMessageSignature,
    #[error("Sigstore v0.3 bundle contains an empty message signature")]
    EmptyMessageSignature,
    #[error("Sigstore v0.3 bundle is missing its artifact digest")]
    MissingArtifactDigest,
    #[error("Sigstore v0.3 plugin bundle must identify the artifact with SHA-256")]
    ArtifactDigestNotSha256,
    #[error("Sigstore v0.3 bundle digest does not match the plugin artifact")]
    ArtifactDigestMismatch,
    #[error("Sigstore v0.3 transparency-log entry has invalid required fields")]
    InvalidTlogEntry,
    #[error("Sigstore v0.3 bundle is missing the Rekor kind/version")]
    MissingRekorKindVersion,
    #[error("unsupported Sigstore v0.3 Rekor entry; expected hashedrekord v0.0.1")]
    UnsupportedRekorEntry { kind: String, version: String },
    #[error("Sigstore v0.3 bundle is missing the Rekor log ID")]
    MissingRekorLogId,
    #[error("Sigstore v0.3 bundle contains an invalid Rekor log ID")]
    InvalidRekorLogId,
    #[error("Sigstore Rekor public key '{log_id}' is not trusted")]
    RekorKeyNotTrusted { log_id: String },
    #[error("Sigstore Rekor public key '{log_id}' was not valid at the integrated time")]
    RekorKeyNotValid { log_id: String },
    #[error("Sigstore v0.3 bundle requires a Rekor inclusion promise for trusted signing time")]
    MissingInclusionPromise,
    #[error("Sigstore v0.3 bundle contains an empty Rekor inclusion promise")]
    EmptyInclusionPromise,
    #[cfg(feature = "verification")]
    #[error("failed to canonicalize Sigstore v0.3 Rekor payload: {0}")]
    V03RekorPayloadCanonicalize(#[source] serde_json::Error),
    #[cfg(feature = "verification")]
    #[error("Sigstore v0.3 Rekor inclusion-promise verification failed: {0}")]
    InclusionPromiseSignature(#[source] SignatureFault),
    #[error("Sigstore v0.3 bundle is missing its Rekor inclusion proof")]
    MissingInclusionProof,
    #[error("Sigstore Rekor inclusion proof has a negative index")]
    InclusionProofNegativeIndex,
    #[error("Sigstore Rekor inclusion proof has an invalid tree size")]
    InclusionProofTreeSize,
    #[error("Sigstore Rekor inclusion proof index is outside its tree")]
    InclusionProofIndexOutsideTree,
    #[error("Sigstore v0.3 Rekor inclusion proof is missing its signed checkpoint")]
    MissingCheckpoint,
    #[error("Sigstore Rekor inclusion proof does not match its signed tree root")]
    InclusionProofRootMismatch,
    #[error("Sigstore Rekor checkpoint contains unsupported line endings")]
    CheckpointLineEndings,
    #[error("Sigstore Rekor checkpoint has an invalid envelope")]
    CheckpointEnvelope,
    #[error("Sigstore Rekor checkpoint is missing its tree size")]
    CheckpointMissingTreeSize,
    #[error("Sigstore Rekor checkpoint has an invalid tree size")]
    CheckpointInvalidTreeSize,
    #[error("Sigstore Rekor checkpoint is missing its root hash")]
    CheckpointMissingRoot,
    #[error("Sigstore Rekor checkpoint does not match the inclusion-proof tree size")]
    CheckpointTreeSizeMismatch,
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore Rekor checkpoint root encoding: {0}")]
    CheckpointRootEncoding(#[source] base64::DecodeError),
    #[error("Sigstore Rekor checkpoint does not match the inclusion-proof root")]
    CheckpointRootMismatch,
    #[error("Sigstore Rekor log ID is too short for a checkpoint")]
    CheckpointLogIdTooShort,
    #[error("Sigstore Rekor checkpoint signature is malformed")]
    CheckpointSignatureMalformed,
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore Rekor checkpoint signature encoding: {0}")]
    CheckpointSignatureEncoding(#[source] base64::DecodeError),
    #[error("Sigstore Rekor checkpoint signature is too short")]
    CheckpointSignatureTooShort,
    #[error("Sigstore Rekor checkpoint is missing its signature")]
    CheckpointMissingSignature,
    #[error("Sigstore Rekor checkpoint signature verification failed")]
    CheckpointSignatureMismatch,
    #[error("Sigstore Rekor inclusion proof has {actual} hashes; expected {expected}")]
    InclusionProofHashCount { actual: usize, expected: u64 },
    #[error("Sigstore {0} must contain exactly 32 bytes")]
    HashLength(HashField),
    #[error("Sigstore RFC3161 timestamp does not bind the plugin signature")]
    TimestampSignatureMismatch,
    #[error("Sigstore RFC3161 CMS message digest does not bind the timestamp info")]
    TimestampInfoDigestMismatch,
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore timestamp signer certificate: {0}")]
    TimestampSignerParse(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("failed to encode Sigstore timestamp signer issuer: {0}")]
    TimestampSignerIssuerEncode(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore timestamp signer certificate: {0}")]
    TimestampSignerInvalid(#[source] webpki::Error),
    #[cfg(feature = "verification")]
    #[error("failed to encode Sigstore timestamp signer public key: {0}")]
    TimestampSignerKeyEncode(#[source] x509_cert::der::Error),
    #[error("Sigstore RFC3161 timestamp signature or timestamp-authority chain is invalid")]
    TimestampUntrusted,
    #[error("Sigstore RFC3161 timestamp authority did not grant the timestamp")]
    TimestampNotGranted,
    #[error("unsupported Sigstore RFC3161 CMS signed-data version")]
    TimestampSignedDataVersion,
    #[error("Sigstore RFC3161 timestamps with CMS revocation data are unsupported")]
    TimestampRevocationData,
    #[error("unsupported Sigstore RFC3161 CMS signer-info version")]
    TimestampSignerInfoVersion,
    #[error("unsupported Sigstore RFC3161 TSTInfo version")]
    TimestampInfoVersion,
    #[error("Sigstore RFC3161 generation time is not ASCII")]
    TimestampTimeNotAscii,
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore RFC3161 generation time: {0}")]
    TimestampTime(#[source] TimeTextError),
    #[error("Sigstore RFC3161 CMS signed attributes are not DER-sorted")]
    SignedAttributesUnsorted,
    #[error("Sigstore RFC3161 CMS content-type attribute is duplicated")]
    DuplicateContentType,
    #[error("Sigstore RFC3161 CMS content type is not TSTInfo")]
    ContentTypeNotTstInfo,
    #[error("Sigstore RFC3161 CMS message-digest attribute is duplicated")]
    DuplicateMessageDigest,
    #[error("Sigstore RFC3161 signing-certificate attribute is duplicated")]
    DuplicateSigningCertificate,
    #[error("Sigstore RFC3161 CMS signed attributes are missing content type")]
    MissingContentType,
    #[error("Sigstore RFC3161 CMS signed attributes are missing message digest")]
    MissingMessageDigest,
    #[error("Sigstore RFC3161 CMS signed attributes are missing signing certificate")]
    MissingSigningCertificate,
    #[error("Sigstore SHA-256 algorithm has invalid parameters")]
    Sha256AlgorithmParameters,
    #[error("unsupported Sigstore RFC3161 CMS signature algorithm")]
    UnsupportedCmsSignatureAlgorithm,
    #[error("Sigstore RFC3161 CMS signature algorithm has invalid parameters")]
    CmsSignatureAlgorithmParameters,
    #[error("Sigstore {field} {fault}")]
    Der { field: DerField, fault: DerFault },
    #[cfg(feature = "verification")]
    #[error("failed to canonicalize Sigstore Rekor payload: {0}")]
    RekorPayloadCanonicalize(#[source] serde_json::Error),
    #[cfg(feature = "verification")]
    #[error("Sigstore Rekor bundle verification failed: {0}")]
    RekorBundleSignature(#[source] SignatureFault),
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore certificate: {0}")]
    CertificateParse(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("failed to encode Sigstore certificate public key: {0}")]
    CertificateKeyEncode(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore certificate public key: {0}")]
    CertificateKey(#[source] KeyFault),
    #[cfg(feature = "verification")]
    #[error("Sigstore blob signature verification failed: {0}")]
    BlobSignature(#[source] SignatureFault),
    #[cfg(feature = "verification")]
    #[error("invalid Rekor body encoding: {0}")]
    RekorBodyEncoding(#[source] base64::DecodeError),
    #[cfg(feature = "verification")]
    #[error("invalid Rekor body JSON: {0}")]
    RekorBodyJson(#[source] serde_json::Error),
    #[error("unsupported Rekor body; expected hashedrekord v0.0.1")]
    UnsupportedRekorBody { kind: String, version: String },
    #[error("unsupported Rekor hashedrekord digest algorithm: {0}")]
    UnsupportedRekorDigest(String),
    #[error("Rekor hashedrekord digest does not match the plugin artifact")]
    RekorDigestMismatch,
    #[cfg(feature = "verification")]
    #[error("invalid bundle signature encoding: {0}")]
    BundleSignatureEncoding(#[source] base64::DecodeError),
    #[cfg(feature = "verification")]
    #[error("invalid Rekor signature encoding: {0}")]
    RekorSignatureEncoding(#[source] base64::DecodeError),
    #[error("Rekor hashedrekord signature does not match the bundle signature")]
    RekorSignatureMismatch,
    #[error("Rekor hashedrekord certificate does not match the bundle certificate")]
    RekorCertificateMismatch,
    #[cfg(feature = "verification")]
    #[error("failed to encode Sigstore certificate: {0}")]
    CertificateEncode(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore certificate: {0}")]
    CertificateInvalid(#[source] webpki::Error),
    #[cfg(feature = "verification")]
    #[error("Sigstore Fulcio certificate chain verification failed at the Rekor integrated time{}", cause_suffix(.0))]
    FulcioChain(#[source] Option<webpki::Error>),
    #[error("Sigstore Rekor integrated time is negative")]
    IntegratedTimeNegative,
    #[cfg(feature = "verification")]
    #[error("failed to read Sigstore certificate SCT: {0}")]
    SctRead(#[source] x509_cert::der::Error),
    #[error("Sigstore certificate is missing its embedded SCT")]
    MissingSct,
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore certificate SCT list: {0:?}")]
    SctListParse(x509_cert::ext::pkix::sct::Error),
    #[error("Sigstore certificate must contain exactly one embedded SCT")]
    SctCount,
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore certificate SCT: {0:?}")]
    SctParse(x509_cert::ext::pkix::sct::Error),
    #[error("Sigstore certificate SCT timestamp is out of range")]
    SctTimeOutOfRange,
    #[error("Sigstore certificate SCT is newer than the Rekor integrated time")]
    SctNewerThanRekor,
    #[error("Sigstore Fulcio chain was not valid at the SCT timestamp")]
    FulcioChainNotValidAtSct,
    #[error("Sigstore CT log public key '{log_id}' is not trusted")]
    CtKeyNotTrusted { log_id: String },
    #[error("Sigstore CT log public key '{log_id}' was not valid at the SCT timestamp")]
    CtKeyNotValid { log_id: String },
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore Fulcio issuer: {0}")]
    FulcioIssuerParse(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("failed to encode Sigstore Fulcio issuer public key: {0}")]
    FulcioIssuerKeyEncode(#[source] x509_cert::der::Error),
    #[cfg(feature = "verification")]
    #[error("failed to reconstruct Sigstore precertificate: {0}")]
    PrecertificateEncode(#[source] x509_cert::der::Error),
    #[error("Sigstore SCT extensions are too large")]
    SctExtensionsTooLarge,
    #[cfg(feature = "verification")]
    #[error("Sigstore certificate SCT verification failed: {0}")]
    SctSignature(#[source] SignatureFault),
    #[error("Sigstore SCT algorithm does not match trusted CT key type '{0}'")]
    SctAlgorithmMismatch(KeyDetails),
    #[error("Sigstore precertificate is too large")]
    PrecertificateTooLarge,
    #[error("Sigstore OIDC issuer mismatch: expected '{expected}'")]
    IssuerMismatch { expected: &'static str },
    #[error("Sigstore signer repo mismatch: expected '{expected}'")]
    RepositoryMismatch { expected: String },
    #[error("Sigstore workflow identity mismatch for '{repository}'; expected '{workflow}@{}'", git_ref.as_deref().unwrap_or("a refs/tags/* release ref"))]
    WorkflowMismatch {
        repository: String,
        workflow: String,
        git_ref: Option<String>,
    },
    #[error("Sigstore signer policy cannot require a Git ref without a workflow")]
    RefWithoutWorkflow,
    #[error("Sigstore bundle missing {0}")]
    MissingRekorBodyField(RekorBodyField),
    #[cfg(feature = "verification")]
    #[error("invalid base64 Sigstore certificate: {0}")]
    CertificateEncoding(#[source] base64::DecodeError),
    #[error("Sigstore certificate contains duplicate extension {0}")]
    DuplicateExtension(SignerExtension),
    #[error("Sigstore certificate extension {0} is not valid UTF-8")]
    ExtensionUtf8(SignerExtension),
    #[cfg(feature = "verification")]
    #[error("Sigstore certificate extension {extension} is not valid DER UTF8String: {error}")]
    ExtensionDerUtf8 {
        extension: SignerExtension,
        #[source]
        error: x509_cert::der::Error,
    },
    #[cfg(feature = "verification")]
    #[error("failed to read certificate SAN: {0}")]
    CertificateSanRead(#[source] x509_cert::der::Error),
}

/// Why a trust root could not be loaded, or a check could not run.
#[derive(Debug, thiserror::Error)]
pub enum RepositoryFault {
    #[error("plugin verification worker is closed")]
    WorkerClosed,
    #[cfg(feature = "verification")]
    #[error("plugin signature verification panicked: {0}")]
    WorkerPanicked(#[source] tokio::task::JoinError),
    #[error("failed to initialize Sigstore trust material")]
    TrustMaterialInit,
    #[error("Sigstore trust-root cache lock is poisoned")]
    TrustCachePoisoned,
    #[cfg(feature = "verification")]
    #[error("failed to parse embedded Sigstore trust-root provenance: {0}")]
    ProvenanceParse(#[source] serde_json::Error),
    #[error("embedded Sigstore trust-root provenance has an invalid schema, source, or target")]
    ProvenanceInvalid,
    #[error("embedded Sigstore trust-root digest mismatch: expected {expected}, got {actual}")]
    TrustRootDigestMismatch { expected: String, actual: String },
    #[cfg(feature = "verification")]
    #[error("failed to load Sigstore trust root: {0}")]
    TrustRootFetch(#[source] TufFault),
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore trusted_root.json: {0}")]
    TrustRootParse(#[source] serde_json::Error),
    #[error("unsupported Sigstore trusted-root media type '{0}'")]
    UnsupportedTrustRootMediaType(String),
    #[error("Sigstore Rekor trust root is empty")]
    RekorTrustRootEmpty,
    #[error("Sigstore CT trust root is empty")]
    CtTrustRootEmpty,
    #[error("Sigstore Fulcio trust root is empty")]
    FulcioTrustRootEmpty,
    #[error("Sigstore timestamp-authority trust root is empty")]
    TimestampTrustRootEmpty,
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore {log} public key '{key_id}': {error}")]
    TrustedLogKey {
        log: TrustedLog,
        key_id: String,
        #[source]
        error: KeyFault,
    },
    #[error("Sigstore trust root contains duplicate {log} log ID '{key_id}'")]
    DuplicateTrustedLog { log: TrustedLog, key_id: String },
    #[error("Sigstore Fulcio authority {index} has an empty certificate chain")]
    AuthorityChainEmpty {
        authority: TrustedAuthority,
        index: usize,
    },
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore Fulcio authority {index} anchor: {error}")]
    AuthorityAnchor {
        authority: TrustedAuthority,
        index: usize,
        #[source]
        error: webpki::Error,
    },
    #[cfg(feature = "verification")]
    #[error("failed to parse Sigstore Fulcio certificate validity: {error}")]
    AuthorityCertificateParse {
        authority: TrustedAuthority,
        #[source]
        error: x509_cert::der::Error,
    },
    #[error("Sigstore Fulcio certificate notBefore is out of range")]
    AuthorityNotBeforeOutOfRange { authority: TrustedAuthority },
    #[error("Sigstore Fulcio certificate notAfter is out of range")]
    AuthorityNotAfterOutOfRange { authority: TrustedAuthority },
    #[cfg(feature = "verification")]
    #[error("invalid Sigstore trust-root {bound} timestamp '{value}': {error}")]
    TrustRootTime {
        bound: TimeBound,
        value: String,
        #[source]
        error: TimeTextError,
    },
    #[cfg(feature = "verification")]
    #[error("invalid base64 encoding for Sigstore trust-root {field}: {error}")]
    TrustRootEncoding {
        field: TrustRootField,
        #[source]
        error: base64::DecodeError,
    },
    #[error("Sigstore trust-root refresh timed out after {seconds} seconds")]
    RefreshTimedOut { seconds: u64 },
    #[error("Sigstore trust material was not refreshed from the network")]
    TrustMaterialNotRefreshed,
}

/// The DER element of an RFC 3161 timestamp that was being read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerField {
    Rfc3161TimestampResponse,
    Rfc3161Status,
    Rfc3161StatusCode,
    Rfc3161StatusField,
    Rfc3161TimestampCmsContentInfo,
    CmsSignedDataContentType,
    CmsSignedDataWrapper,
    CmsContentInfo,
    CmsSignedDataSequence,
    CmsSignedDataVersion,
    CmsDigestAlgorithms,
    CmsSha256DigestAlgorithm,
    CmsEncapsulatedContent,
    Rfc3161TstInfoContentType,
    CmsTimestampContentWrapper,
    Rfc3161TstInfoOctets,
    CmsEmbeddedCertificates,
    CmsSignerInfos,
    CmsSignedData,
    CmsSignerInfo,
    CmsSignerInfoVersion,
    CmsSignerIdentifier,
    CmsSignerIssuer,
    CmsSignerSerialNumber,
    CmsSignerDigestAlgorithm,
    CmsSignedAttributes,
    CmsSignatureAlgorithm,
    CmsSignature,
    CmsUnsignedAttributes,
    Rfc3161TstInfo,
    Rfc3161TstInfoVersion,
    Rfc3161TimestampPolicy,
    Rfc3161MessageImprint,
    Rfc3161MessageImprintAlgorithm,
    Rfc3161MessageImprintDigest,
    Rfc3161TimestampSerialNumber,
    Rfc3161GenerationTime,
    Rfc3161TstInfoOptionalField,
    CmsSignedAttribute,
    CmsAttributeOid,
    CmsAttributeValues,
    CmsContentTypeAttribute,
    CmsMessageDigestAttribute,
    CmsSigningCertificateV2,
    CmsSigningCertificateV2Certificates,
    CmsEssCertIdV2Certificate,
    CmsSigningCertificateV2Policy,
    CmsEssCertIdV2HashAlgorithm,
    CmsEssCertIdV2CertificateDigest,
    CmsEssCertIdV2IssuerSerial,
    Sha256Algorithm,
    Sha256AlgorithmParameters,
    Sha256AlgorithmIdentifier,
    CmsSignatureAlgorithmOid,
    CmsSignatureParameters,
}

impl DerField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rfc3161TimestampResponse => "RFC3161 timestamp response",
            Self::Rfc3161Status => "RFC3161 status",
            Self::Rfc3161StatusCode => "RFC3161 status code",
            Self::Rfc3161StatusField => "RFC3161 status field",
            Self::Rfc3161TimestampCmsContentInfo => "RFC3161 timestamp CMS content info",
            Self::CmsSignedDataContentType => "CMS signed-data content type",
            Self::CmsSignedDataWrapper => "CMS signed-data wrapper",
            Self::CmsContentInfo => "CMS content info",
            Self::CmsSignedDataSequence => "CMS signed-data sequence",
            Self::CmsSignedDataVersion => "CMS signed-data version",
            Self::CmsDigestAlgorithms => "CMS digest algorithms",
            Self::CmsSha256DigestAlgorithm => "CMS SHA-256 digest algorithm",
            Self::CmsEncapsulatedContent => "CMS encapsulated content",
            Self::Rfc3161TstInfoContentType => "RFC3161 TSTInfo content type",
            Self::CmsTimestampContentWrapper => "CMS timestamp content wrapper",
            Self::Rfc3161TstInfoOctets => "RFC3161 TSTInfo octets",
            Self::CmsEmbeddedCertificates => "CMS embedded certificates",
            Self::CmsSignerInfos => "CMS signer infos",
            Self::CmsSignedData => "CMS signed data",
            Self::CmsSignerInfo => "CMS signer info",
            Self::CmsSignerInfoVersion => "CMS signer-info version",
            Self::CmsSignerIdentifier => "CMS signer identifier",
            Self::CmsSignerIssuer => "CMS signer issuer",
            Self::CmsSignerSerialNumber => "CMS signer serial number",
            Self::CmsSignerDigestAlgorithm => "CMS signer digest algorithm",
            Self::CmsSignedAttributes => "CMS signed attributes",
            Self::CmsSignatureAlgorithm => "CMS signature algorithm",
            Self::CmsSignature => "CMS signature",
            Self::CmsUnsignedAttributes => "CMS unsigned attributes",
            Self::Rfc3161TstInfo => "RFC3161 TSTInfo",
            Self::Rfc3161TstInfoVersion => "RFC3161 TSTInfo version",
            Self::Rfc3161TimestampPolicy => "RFC3161 timestamp policy",
            Self::Rfc3161MessageImprint => "RFC3161 message imprint",
            Self::Rfc3161MessageImprintAlgorithm => "RFC3161 message-imprint algorithm",
            Self::Rfc3161MessageImprintDigest => "RFC3161 message-imprint digest",
            Self::Rfc3161TimestampSerialNumber => "RFC3161 timestamp serial number",
            Self::Rfc3161GenerationTime => "RFC3161 generation time",
            Self::Rfc3161TstInfoOptionalField => "RFC3161 TSTInfo optional field",
            Self::CmsSignedAttribute => "CMS signed attribute",
            Self::CmsAttributeOid => "CMS attribute OID",
            Self::CmsAttributeValues => "CMS attribute values",
            Self::CmsContentTypeAttribute => "CMS content-type attribute",
            Self::CmsMessageDigestAttribute => "CMS message-digest attribute",
            Self::CmsSigningCertificateV2 => "CMS SigningCertificateV2",
            Self::CmsSigningCertificateV2Certificates => "CMS SigningCertificateV2 certificates",
            Self::CmsEssCertIdV2Certificate => "CMS ESSCertIDv2 certificate",
            Self::CmsSigningCertificateV2Policy => "CMS SigningCertificateV2 policy",
            Self::CmsEssCertIdV2HashAlgorithm => "CMS ESSCertIDv2 hash algorithm",
            Self::CmsEssCertIdV2CertificateDigest => "CMS ESSCertIDv2 certificate digest",
            Self::CmsEssCertIdV2IssuerSerial => "CMS ESSCertIDv2 issuer/serial",
            Self::Sha256Algorithm => "SHA-256 algorithm",
            Self::Sha256AlgorithmParameters => "SHA-256 algorithm parameters",
            Self::Sha256AlgorithmIdentifier => "SHA-256 algorithm identifier",
            Self::CmsSignatureAlgorithmOid => "CMS signature algorithm OID",
            Self::CmsSignatureParameters => "CMS signature parameters",
        }
    }
}

impl fmt::Display for DerField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What was wrong with a DER element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerFault {
    UnsupportedOid,
    NotPositiveInteger,
    IntegerNotMinimal,
    UnexpectedTag,
    InvalidHeader,
    InvalidLength,
    LengthOverflow,
    TruncatedLength,
    LengthNotMinimal,
    ElementLengthOverflow,
    Truncated,
    TrailingData,
}

impl DerFault {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedOid => "is unsupported",
            Self::NotPositiveInteger => "is not a positive DER integer",
            Self::IntegerNotMinimal => "is not minimally encoded",
            Self::UnexpectedTag => "has an unexpected DER tag",
            Self::InvalidHeader => "has an invalid DER header",
            Self::InvalidLength => "uses an invalid DER length",
            Self::LengthOverflow => "DER length overflow",
            Self::TruncatedLength => "has a truncated DER length",
            Self::LengthNotMinimal => "DER length is not minimally encoded",
            Self::ElementLengthOverflow => "DER element length overflow",
            Self::Truncated => "contains truncated DER",
            Self::TrailingData => "contains unexpected trailing DER data",
        }
    }
}

impl fmt::Display for DerFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A value that has to be one SHA-256 digest long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashField {
    RekorProofRoot,
    RekorProofHash,
    TimestampMessageImprint,
    TimestampMessageDigest,
    TimestampSigningCertificate,
}

impl HashField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RekorProofRoot => "Rekor inclusion-proof root",
            Self::RekorProofHash => "Rekor inclusion-proof hash",
            Self::TimestampMessageImprint => "RFC3161 message-imprint digest",
            Self::TimestampMessageDigest => "RFC3161 CMS message-digest attribute",
            Self::TimestampSigningCertificate => "RFC3161 signing-certificate digest",
        }
    }
}

impl fmt::Display for HashField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A field of a Rekor `hashedrekord` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekorBodyField {
    Kind,
    ApiVersion,
    DigestAlgorithm,
    Digest,
    Signature,
    Certificate,
}

impl RekorBodyField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kind => "Rekor body kind",
            Self::ApiVersion => "Rekor body apiVersion",
            Self::DigestAlgorithm => "Rekor hashedrekord SHA-256 algorithm",
            Self::Digest => "Rekor hashedrekord digest",
            Self::Signature => "Rekor hashedrekord signature",
            Self::Certificate => "Rekor hashedrekord certificate",
        }
    }
}

impl fmt::Display for RekorBodyField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A kind of transparency log the trusted root lists keys for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustedLog {
    Rekor,
    Ct,
}

impl TrustedLog {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rekor => "Rekor",
            Self::Ct => "CT",
        }
    }
}

impl fmt::Display for TrustedLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A kind of certificate authority the trusted root lists chains for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustedAuthority {
    Fulcio,
    Timestamp,
}

impl TrustedAuthority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fulcio => "Fulcio",
            Self::Timestamp => "timestamp",
        }
    }
}

impl fmt::Display for TrustedAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An end of a validity range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeBound {
    Start,
    End,
}

impl TimeBound {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::End => "end",
        }
    }
}

impl fmt::Display for TimeBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Fulcio certificate extension that carries the signer identity, shown as its
/// dotted object identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerExtension {
    OidcIssuer,
    GithubWorkflowRepository,
    OidcIssuerV2,
    BuildSignerUri,
    SourceRepositoryUri,
    BuildConfigUri,
}

impl SignerExtension {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OidcIssuer => "1.3.6.1.4.1.57264.1.1",
            Self::GithubWorkflowRepository => "1.3.6.1.4.1.57264.1.5",
            Self::OidcIssuerV2 => "1.3.6.1.4.1.57264.1.8",
            Self::BuildSignerUri => "1.3.6.1.4.1.57264.1.9",
            Self::SourceRepositoryUri => "1.3.6.1.4.1.57264.1.12",
            Self::BuildConfigUri => "1.3.6.1.4.1.57264.1.18",
        }
    }
}

impl fmt::Display for SignerExtension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The key type a trusted root states for a log key. A type this crate does not
/// verify with keeps the word it was written as.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(from = "String")]
pub enum KeyDetails {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    Ed25519,
    Other(String),
}

impl KeyDetails {
    pub fn as_str(&self) -> &str {
        match self {
            Self::EcdsaP256Sha256 => "PKIX_ECDSA_P256_SHA_256",
            Self::EcdsaP384Sha384 => "PKIX_ECDSA_P384_SHA_384",
            Self::Ed25519 => "PKIX_ED25519",
            Self::Other(word) => word,
        }
    }
}

impl From<String> for KeyDetails {
    fn from(word: String) -> Self {
        match word.as_str() {
            "PKIX_ECDSA_P256_SHA_256" => Self::EcdsaP256Sha256,
            "PKIX_ECDSA_P384_SHA_384" => Self::EcdsaP384Sha384,
            "PKIX_ED25519" => Self::Ed25519,
            _ => Self::Other(word),
        }
    }
}

impl fmt::Display for KeyDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The value of a trusted root that was not valid base64.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustRootField {
    LogId {
        log: TrustedLog,
    },
    LogKey {
        log: TrustedLog,
        key_id: String,
    },
    AuthorityCertificate {
        authority: TrustedAuthority,
        authority_index: usize,
        certificate_index: usize,
    },
}

impl fmt::Display for TrustRootField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LogId { log } => write!(f, "{log} log ID"),
            Self::LogKey { log, key_id } => write!(f, "{log} public key '{key_id}'"),
            Self::AuthorityCertificate {
                authority,
                authority_index,
                certificate_index,
            } => write!(
                f,
                "{authority} authority {authority_index} certificate {certificate_index}"
            ),
        }
    }
}

/// Why a time in signed material was not read.
#[cfg(feature = "verification")]
#[derive(Debug, thiserror::Error)]
pub enum TimeTextError {
    /// The text is not in the one spelling the format allows.
    #[error("the time is not written in the expected form")]
    Shape,
    /// The spelling is right and the value is not a real time, or is out of range.
    #[error("{0}")]
    Value(#[source] jiff::Error),
}

/// Why a Sigstore v0.3 bundle document was not read.
#[cfg(feature = "verification")]
#[derive(Debug, thiserror::Error)]
pub enum BundleParseFault {
    #[error("{0}")]
    Json(#[source] serde_json::Error),
    #[error("bundle sets more than one content field")]
    MultipleContents,
    #[error("verification material sets more than one content field")]
    MultipleVerificationMaterials,
}

/// Why a public key could not be used.
#[cfg(feature = "verification")]
#[derive(Debug, thiserror::Error)]
pub enum KeyFault {
    #[error("cannot parse SubjectPublicKeyInfo: {0}")]
    Parse(#[source] x509_cert::der::Error),
    #[error("EC key is missing its curve identifier")]
    MissingCurve,
    #[error("cannot parse EC curve identifier: {0}")]
    CurveParse(#[source] x509_cert::der::Error),
    #[error("unsupported EC curve {0}")]
    UnsupportedCurve(x509_cert::der::asn1::ObjectIdentifier),
    #[error("unsupported public key algorithm {0}")]
    UnsupportedAlgorithm(x509_cert::der::asn1::ObjectIdentifier),
}

/// Why a signature was refused.
#[cfg(feature = "verification")]
#[derive(Debug, thiserror::Error)]
pub enum SignatureFault {
    #[error("signature does not match the public key")]
    Mismatch,
    #[error("invalid base64 signature: {0}")]
    Encoding(#[source] base64::DecodeError),
}

/// Why the trusted root could not be fetched from the Sigstore TUF repository.
#[cfg(feature = "verification")]
#[derive(Debug, thiserror::Error)]
pub enum TufFault {
    #[error("invalid Sigstore TUF metadata URL: {0}")]
    MetadataUrl(#[source] url::ParseError),
    #[error("invalid Sigstore TUF target URL: {0}")]
    TargetUrl(#[source] url::ParseError),
    #[error("failed to build the Sigstore TUF HTTP client: {0}")]
    HttpClient(#[source] reqwest::Error),
    #[error("failed to load the Sigstore TUF repository: {0}")]
    Load(#[source] Box<tough::error::Error>),
    #[error("invalid Sigstore TUF target name: {0}")]
    TargetName(#[source] Box<tough::error::Error>),
    #[error("failed to read Sigstore TUF target: {0}")]
    ReadTarget(#[source] Box<tough::error::Error>),
    #[error("Sigstore TUF repository has no {target} target")]
    TargetMissing { target: &'static str },
    #[error("failed to download Sigstore TUF target: {0}")]
    Download(#[source] Box<tough::error::Error>),
}

#[cfg(feature = "verification")]
fn cause_suffix(cause: &Option<webpki::Error>) -> String {
    cause
        .as_ref()
        .map(|error| format!(": {error}"))
        .unwrap_or_default()
}

#[cfg(all(test, feature = "verification"))]
mod tests {
    use super::*;
    use crate::Error;

    fn base64_error() -> base64::DecodeError {
        base64::DecodeError::InvalidByte(2, b'!')
    }

    /// An operator reads these lines in a host's log, so their text is fixed.
    #[test]
    fn a_typed_cause_reads_as_the_text_it_replaced() {
        let validation: Vec<(ValidationFault, &str)> = vec![
            (
                ValidationFault::RekorKeyNotTrusted {
                    log_id: "ab".to_string(),
                },
                "validation: Sigstore Rekor public key 'ab' is not trusted",
            ),
            (
                ValidationFault::Der {
                    field: DerField::CmsSignerSerialNumber,
                    fault: DerFault::NotPositiveInteger,
                },
                "validation: Sigstore CMS signer serial number is not a positive DER integer",
            ),
            (
                ValidationFault::Der {
                    field: DerField::Sha256Algorithm,
                    fault: DerFault::UnsupportedOid,
                },
                "validation: Sigstore SHA-256 algorithm is unsupported",
            ),
            (
                ValidationFault::HashLength(HashField::TimestampMessageDigest),
                "validation: Sigstore RFC3161 CMS message-digest attribute must contain exactly 32 bytes",
            ),
            (
                ValidationFault::InclusionProofHashCount {
                    actual: 2,
                    expected: 3,
                },
                "validation: Sigstore Rekor inclusion proof has 2 hashes; expected 3",
            ),
            (
                ValidationFault::MissingRekorBodyField(RekorBodyField::ApiVersion),
                "validation: Sigstore bundle missing Rekor body apiVersion",
            ),
            (
                ValidationFault::UnsupportedRekorBody {
                    kind: "rekord".to_string(),
                    version: "0.0.1".to_string(),
                },
                "validation: unsupported Rekor body; expected hashedrekord v0.0.1",
            ),
            (
                ValidationFault::SctAlgorithmMismatch(KeyDetails::from("PKIX_NEW".to_string())),
                "validation: Sigstore SCT algorithm does not match trusted CT key type 'PKIX_NEW'",
            ),
            (
                ValidationFault::BlobSignature(SignatureFault::Mismatch),
                "validation: Sigstore blob signature verification failed: signature does not match the public key",
            ),
            (
                ValidationFault::InclusionPromiseSignature(
                    SignatureFault::Encoding(base64_error()),
                ),
                "validation: Sigstore v0.3 Rekor inclusion-promise verification failed: invalid base64 signature: Invalid symbol 33, offset 2.",
            ),
            (
                ValidationFault::CertificateKey(KeyFault::MissingCurve),
                "validation: failed to parse Sigstore certificate public key: EC key is missing its curve identifier",
            ),
            (
                ValidationFault::V03BundleParse(BundleParseFault::MultipleContents),
                "validation: failed to parse Sigstore v0.3 bundle: bundle sets more than one content field",
            ),
            (
                ValidationFault::FulcioChain(None),
                "validation: Sigstore Fulcio certificate chain verification failed at the Rekor integrated time",
            ),
            (
                ValidationFault::FulcioChain(Some(webpki::Error::UnknownIssuer)),
                "validation: Sigstore Fulcio certificate chain verification failed at the Rekor integrated time: UnknownIssuer",
            ),
            (
                ValidationFault::DuplicateExtension(SignerExtension::SourceRepositoryUri),
                "validation: Sigstore certificate contains duplicate extension 1.3.6.1.4.1.57264.1.12",
            ),
            (
                ValidationFault::WorkflowMismatch {
                    repository: "o/r".to_string(),
                    workflow: "w.yml".to_string(),
                    git_ref: None,
                },
                "validation: Sigstore workflow identity mismatch for 'o/r'; expected 'w.yml@a refs/tags/* release ref'",
            ),
            (
                ValidationFault::WorkflowMismatch {
                    repository: "o/r".to_string(),
                    workflow: "w.yml".to_string(),
                    git_ref: Some("refs/tags/v1".to_string()),
                },
                "validation: Sigstore workflow identity mismatch for 'o/r'; expected 'w.yml@refs/tags/v1'",
            ),
        ];
        for (fault, text) in validation {
            assert_eq!(Error::from(fault).to_string(), text);
        }

        let repository: Vec<(RepositoryFault, &str)> = vec![
            (
                RepositoryFault::RefreshTimedOut { seconds: 120 },
                "repository: Sigstore trust-root refresh timed out after 120 seconds",
            ),
            (
                RepositoryFault::TrustRootFetch(TufFault::TargetMissing {
                    target: "trusted_root.json",
                }),
                "repository: failed to load Sigstore trust root: Sigstore TUF repository has no trusted_root.json target",
            ),
            (
                RepositoryFault::TrustRootEncoding {
                    field: TrustRootField::LogKey {
                        log: TrustedLog::Ct,
                        key_id: "ab".to_string(),
                    },
                    error: base64_error(),
                },
                "repository: invalid base64 encoding for Sigstore trust-root CT public key 'ab': Invalid symbol 33, offset 2.",
            ),
            (
                RepositoryFault::TrustRootEncoding {
                    field: TrustRootField::AuthorityCertificate {
                        authority: TrustedAuthority::Timestamp,
                        authority_index: 1,
                        certificate_index: 0,
                    },
                    error: base64_error(),
                },
                "repository: invalid base64 encoding for Sigstore trust-root timestamp authority 1 certificate 0: Invalid symbol 33, offset 2.",
            ),
            (
                RepositoryFault::TrustRootTime {
                    bound: TimeBound::End,
                    value: "soon".to_string(),
                    error: TimeTextError::Shape,
                },
                "repository: invalid Sigstore trust-root end timestamp 'soon': the time is not written in the expected form",
            ),
            (
                RepositoryFault::TrustedLogKey {
                    log: TrustedLog::Rekor,
                    key_id: "ab".to_string(),
                    error: KeyFault::MissingCurve,
                },
                "repository: failed to parse Sigstore Rekor public key 'ab': EC key is missing its curve identifier",
            ),
            (
                RepositoryFault::AuthorityChainEmpty {
                    authority: TrustedAuthority::Timestamp,
                    index: 2,
                },
                "repository: Sigstore Fulcio authority 2 has an empty certificate chain",
            ),
        ];
        for (fault, text) in repository {
            assert_eq!(Error::from(fault).to_string(), text);
        }
    }

    #[test]
    fn key_details_keep_a_word_they_do_not_know() {
        for word in [
            "PKIX_ECDSA_P256_SHA_256",
            "PKIX_ECDSA_P384_SHA_384",
            "PKIX_ED25519",
        ] {
            let details = KeyDetails::from(word.to_string());
            assert!(!matches!(details, KeyDetails::Other(_)), "{word}");
            assert_eq!(details.as_str(), word);
        }
        let unknown: KeyDetails =
            serde_json::from_str("\"PKIX_ML_DSA_65\"").expect("read an unknown key type");
        assert_eq!(unknown, KeyDetails::Other("PKIX_ML_DSA_65".to_string()));
    }
}
