import Fluent

struct AddMaxViewsToSharedReports: AsyncMigration {
    func prepare(on database: Database) async throws {
        try await database.schema("shared_reports")
            .field("max_views", .int)
            .update()
    }

    func revert(on database: Database) async throws {
        try await database.schema("shared_reports")
            .deleteField("max_views")
            .update()
    }
}
