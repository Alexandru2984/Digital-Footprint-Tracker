import Fluent

struct CreateFindingDecisions: AsyncMigration {
    func prepare(on database: Database) async throws {
        try await database.schema("finding_decisions")
            .id()
            .field("user_id", .uuid, .required, .references("users", "id", onDelete: .cascade))
            .field("target", .string, .required)
            .field("target_hash", .string, .required)
            .field("fingerprint", .string, .required)
            .field("status", .string, .required)
            .field("note", .string)
            .field("expires_at", .datetime)
            .field("created_at", .datetime)
            .field("updated_at", .datetime)
            .unique(on: "user_id", "target_hash", "fingerprint")
            .create()
    }

    func revert(on database: Database) async throws {
        try await database.schema("finding_decisions").delete()
    }
}
