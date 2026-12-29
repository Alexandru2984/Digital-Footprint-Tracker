import Fluent

/// Columns for a pending password reset: the hash of the emailed token and when
/// it stops working. Nullable, so existing rows and the previous release are
/// unaffected.
struct AddPasswordResetToUsers: AsyncMigration {
    func prepare(on database: Database) async throws {
        // One field per `.update()`: SQLite allows a single ADD COLUMN each.
        try await database.schema("users").field("password_reset_token", .string).update()
        try await database.schema("users").field("password_reset_expires", .datetime).update()
    }

    func revert(on database: Database) async throws {
        try await database.schema("users").deleteField("password_reset_token").update()
        try await database.schema("users").deleteField("password_reset_expires").update()
    }
}
