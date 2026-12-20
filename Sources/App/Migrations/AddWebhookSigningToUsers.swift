import Fluent

struct AddWebhookSigningToUsers: AsyncMigration {
    func prepare(on database: Database) async throws {
        // One field per `.update()` for SQLite test-DB compatibility.
        try await database.schema("users").field("webhook_signing_secret", .string).update()
        try await database.schema("users").field("webhook_previous_secret", .string).update()
        try await database.schema("users").field("webhook_previous_secret_expires_at", .datetime).update()
    }

    func revert(on database: Database) async throws {
        try await database.schema("users").deleteField("webhook_signing_secret").update()
        try await database.schema("users").deleteField("webhook_previous_secret").update()
        try await database.schema("users").deleteField("webhook_previous_secret_expires_at").update()
    }
}
