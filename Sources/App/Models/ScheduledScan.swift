import Fluent
import Vapor

final class ScheduledScan: Model {
    static let schema = "scheduled_scans"

    enum Interval: String, Codable {
        case daily, weekly

        var duration: TimeInterval { self == .daily ? 86_400 : 7 * 86_400 }
    }

    struct AlertPolicy: Content, Equatable, Sendable {
        let minRiskScore: Int?
        let alertOnNewPort: Bool
        let alertOnNewCVE: Bool
        let alertOnNewBreach: Bool
        let alertOnAnyNew: Bool

        static let `default` = Self(
            minRiskScore: nil,
            alertOnNewPort: true,
            alertOnNewCVE: true,
            alertOnNewBreach: true,
            alertOnAnyNew: true
        )

        /// Evaluates whether a scheduled diff should trigger an alert under this policy.
        func shouldAlert(
            riskScore: Int,
            newResultsCount: Int,
            newPortsCount: Int,
            newCVEsCount: Int,
            newBreachesCount: Int,
            newUrgentFixesCount: Int
        ) -> Bool {
            guard newResultsCount > 0 else { return false }
            if let minRiskScore, riskScore >= minRiskScore { return true }
            if alertOnNewPort && newPortsCount > 0 { return true }
            if alertOnNewCVE && newCVEsCount > 0 { return true }
            if alertOnNewBreach && newBreachesCount > 0 { return true }
            if alertOnAnyNew { return true }
            if minRiskScore == nil && !alertOnNewPort && !alertOnNewCVE && !alertOnNewBreach {
                return newUrgentFixesCount > 0
            }
            return false
        }
    }

    @ID(key: .id) var id: UUID?
    @Parent(key: "user_id") var user: User
    @Field(key: "input") var inputCipher: String
    var input: String {
        get throws {
            try FieldCrypto.decryptStored(inputCipher, field: .scheduledScanInput, recordID: id)
        }
    }
    func setInput(_ newValue: String) {
        inputCipher = FieldCrypto.encrypt(newValue, field: .scheduledScanInput, recordID: encryptionID)
    }
    @Field(key: "interval") var interval: Interval
    @Field(key: "is_active") var isActive: Bool
    @OptionalField(key: "last_run_at") var lastRunAt: Date?
    @Field(key: "next_run_at") var nextRunAt: Date
    @OptionalField(key: "min_risk_score") var minRiskScore: Int?
    @Field(key: "alert_on_new_port") var alertOnNewPort: Bool
    @Field(key: "alert_on_new_cve") var alertOnNewCVE: Bool
    @Field(key: "alert_on_new_breach") var alertOnNewBreach: Bool
    @Field(key: "alert_on_any_new") var alertOnAnyNew: Bool

    var alertPolicy: AlertPolicy {
        AlertPolicy(
            minRiskScore: minRiskScore,
            alertOnNewPort: alertOnNewPort,
            alertOnNewCVE: alertOnNewCVE,
            alertOnNewBreach: alertOnNewBreach,
            alertOnAnyNew: alertOnAnyNew
        )
    }

    func applyPolicy(_ policy: AlertPolicy) {
        minRiskScore = policy.minRiskScore
        alertOnNewPort = policy.alertOnNewPort
        alertOnNewCVE = policy.alertOnNewCVE
        alertOnNewBreach = policy.alertOnNewBreach
        alertOnAnyNew = policy.alertOnAnyNew
    }

    init() {}
    init(
        id: UUID? = nil,
        userID: UUID,
        input: String,
        interval: Interval,
        nextRunAt: Date,
        policy: AlertPolicy = .default
    ) {
        let recordID = id ?? UUID()
        self.id = recordID
        self.$user.id = userID
        self.inputCipher = FieldCrypto.encrypt(input, field: .scheduledScanInput, recordID: recordID)
        self.interval = interval
        self.isActive = true
        self.lastRunAt = nil
        self.nextRunAt = nextRunAt
        self.minRiskScore = policy.minRiskScore
        self.alertOnNewPort = policy.alertOnNewPort
        self.alertOnNewCVE = policy.alertOnNewCVE
        self.alertOnNewBreach = policy.alertOnNewBreach
        self.alertOnAnyNew = policy.alertOnAnyNew
    }

    private var encryptionID: UUID {
        guard let id else { preconditionFailure("ScheduledScan must have an ID before encryption") }
        return id
    }
}
