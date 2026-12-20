import Fluent

struct AddAlertPolicyToScheduledScans: AsyncMigration {
    func prepare(on database: Database) async throws {
        // One field per `.update()` for SQLite test-DB compatibility.
        try await database.schema("scheduled_scans").field("min_risk_score", .int).update()
        try await database.schema("scheduled_scans")
            .field("alert_on_new_port", .bool, .required, .sql(.default(true))).update()
        try await database.schema("scheduled_scans")
            .field("alert_on_new_cve", .bool, .required, .sql(.default(true))).update()
        try await database.schema("scheduled_scans")
            .field("alert_on_new_breach", .bool, .required, .sql(.default(true))).update()
        try await database.schema("scheduled_scans")
            .field("alert_on_any_new", .bool, .required, .sql(.default(true))).update()
    }

    func revert(on database: Database) async throws {
        try await database.schema("scheduled_scans").deleteField("min_risk_score").update()
        try await database.schema("scheduled_scans").deleteField("alert_on_new_port").update()
        try await database.schema("scheduled_scans").deleteField("alert_on_new_cve").update()
        try await database.schema("scheduled_scans").deleteField("alert_on_new_breach").update()
        try await database.schema("scheduled_scans").deleteField("alert_on_any_new").update()
    }
}
