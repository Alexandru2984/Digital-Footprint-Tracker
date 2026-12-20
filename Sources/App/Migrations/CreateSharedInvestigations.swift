import Fluent

struct CreateSharedInvestigations: AsyncMigration {
    func prepare(on database: Database) async throws {
        try await database.schema("shared_investigations")
            .id()
            .field("investigation_id", .uuid, .required, .references("investigations", "id", onDelete: .cascade))
            .field("token_hash", .string, .required)
            .field("expires_at", .datetime)
            .field("password_hash", .string)
            .field("max_views", .int)
            .field("view_count", .int, .required, .sql(.default(0)))
            .field("created_at", .datetime)
            .unique(on: "token_hash")
            .create()
    }

    func revert(on database: Database) async throws {
        try await database.schema("shared_investigations").delete()
    }
}
