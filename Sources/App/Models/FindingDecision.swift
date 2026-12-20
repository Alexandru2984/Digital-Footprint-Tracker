import Fluent
import Foundation
import Vapor

/// Owner-scoped triage and risk-acceptance decision for a specific finding or
/// remediation fix on a target. Active `accepted_risk` and `mitigated` entries
/// suppress recurring monitor alerts until their optional snooze expires.
final class FindingDecision: Model {
    static let schema = "finding_decisions"

    enum Status: String, Codable, CaseIterable, Sendable {
        case open
        case investigating
        case mitigated
        case acceptedRisk = "accepted_risk"

        var suppressesAlert: Bool {
            self == .mitigated || self == .acceptedRisk
        }
    }

    @ID(key: .id) var id: UUID?
    @Parent(key: "user_id") var user: User

    @Field(key: "target") var targetCipher: String
    @Field(key: "target_hash") var targetHash: String

    /// Matches either a `Remediation.Fix.id` (e.g. `dmarc:example.com`) or a
    /// `MonitorFingerprint.of(...)` key.
    @Field(key: "fingerprint") var fingerprint: String

    @Field(key: "status") var statusRaw: String

    @OptionalField(key: "note") var noteCipher: String?
    @OptionalField(key: "expires_at") var expiresAt: Date?
    @Timestamp(key: "created_at", on: .create) var createdAt: Date?
    @Timestamp(key: "updated_at", on: .update) var updatedAt: Date?

    var target: String {
        get throws {
            try FieldCrypto.decryptStored(targetCipher, field: .findingDecisionTarget, recordID: id)
        }
    }

    func setTarget(_ plaintext: String) {
        let normalized = plaintext.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        targetCipher = FieldCrypto.encrypt(normalized, field: .findingDecisionTarget, recordID: encryptionID)
        targetHash = FieldCrypto.blindIndex(normalized)
    }

    var note: String? {
        get throws {
            try noteCipher.map {
                try FieldCrypto.decryptStored($0, field: .findingDecisionNote, recordID: id)
            }
        }
    }

    func setNote(_ plaintext: String?) {
        let trimmed = plaintext?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let trimmed, !trimmed.isEmpty {
            noteCipher = FieldCrypto.encrypt(trimmed, field: .findingDecisionNote, recordID: encryptionID)
        } else {
            noteCipher = nil
        }
    }

    var status: Status {
        get { Status(rawValue: statusRaw) ?? .open }
        set { statusRaw = newValue.rawValue }
    }

    func isActive(at now: Date = Date()) -> Bool {
        guard let expiresAt else { return true }
        return expiresAt > now
    }

    func isSuppressed(at now: Date = Date()) -> Bool {
        status.suppressesAlert && isActive(at: now)
    }

    init() {}

    init(
        id: UUID? = nil,
        userID: UUID,
        target: String,
        fingerprint: String,
        status: Status,
        note: String? = nil,
        expiresAt: Date? = nil
    ) {
        let recordID = id ?? UUID()
        self.id = recordID
        self.$user.id = userID
        let normalized = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.targetCipher = FieldCrypto.encrypt(normalized, field: .findingDecisionTarget, recordID: recordID)
        self.targetHash = FieldCrypto.blindIndex(normalized)
        self.fingerprint = fingerprint
        self.statusRaw = status.rawValue
        let trimmedNote = note?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.noteCipher = (trimmedNote?.isEmpty == false)
            ? FieldCrypto.encrypt(trimmedNote!, field: .findingDecisionNote, recordID: recordID)
            : nil
        self.expiresAt = expiresAt
    }

    private var encryptionID: UUID {
        guard let id else { preconditionFailure("FindingDecision must have an ID before encryption") }
        return id
    }
}
