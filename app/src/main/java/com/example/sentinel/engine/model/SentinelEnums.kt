package com.example.sentinel.engine.model

enum class Severity(val rank: Int) {
    INFO(0),
    LOW(1),
    MEDIUM(2),
    HIGH(3),
    CRITICAL(4)
}

enum class Confidence(val rank: Int) {
    LOW(0),
    MEDIUM(1),
    HIGH(2)
}

/**
 * Deterministic Verdict values (D-023).
 * NOT_FLAGGED means "no issues detected by the checks that ran" — never "safe".
 */
enum class Verdict {
    NOT_FLAGGED,
    SUSPICIOUS,
    LIKELY_MALICIOUS,
    KNOWN_MALICIOUS,
    UNDETERMINED
}

/**
 * Explicit separation of evidence types (Audit Section 4).
 */
enum class EvidenceClass {
    OBSERVATION,
    POLICY_BLOCK,
    HEURISTIC,
    REPUTATION_MATCH,
    CONFIRMED_INDICATOR
}

enum class FindingCategory {
    INTEL,
    STRUCTURE,
    OBFUSCATION,
    CAPABILITY,
    IDENTITY,
    NETWORK
}

enum class EventMode {
    LIVE,
    IMPORTED,
    MANUAL,
    SIMULATED
}

enum class SourceModule {
    DEVICE,
    FILE,
    URL,
    NETWORK,
    INTEL,
    CASE,
    SYSTEM
}

enum class IndicatorType {
    SHA256,
    SHA1,
    MD5,
    DOMAIN,
    URL,
    IPV4,
    IPV6,
    CERT_SHA256,
    PACKAGE_NAME
}

enum class CapabilityState {
    AVAILABLE,
    CONDITIONAL,
    UNAVAILABLE,
    UNOBSERVABLE
}

enum class AnalysisStatus {
    RUNNING,
    COMPLETE,
    PARTIAL_LIMIT_HIT,
    FAILED,
    CANCELLED
}

/**
 * Audit C-04: Complex parsers never fall back automatically to IN_PROCESS.
 */
enum class IsolationMode {
    RESTRICTED_GENERIC,
    ISOLATED_SERVICE
}

enum class AlertState {
    NONE,
    OPEN,
    ACKNOWLEDGED,
    DISMISSED
}

enum class CaseStatus {
    OPEN,
    IN_PROGRESS,
    CLOSED,
    ARCHIVED
}

enum class CorrelationRelation {
    SHARES_INDICATOR,
    SAME_ENTITY,
    TEMPORAL_PROXIMITY
}

enum class LimitKind {
    TIME,
    BYTES_READ,
    IMPORT_SIZE,
    ENTRIES,
    DEPTH,
    STRINGS,
    OUTPUT_SIZE,
    MEMORY,
    COMPRESSION_RATIO
}

enum class ThemePreference {
    SYSTEM,
    DARK,
    LIGHT
}
