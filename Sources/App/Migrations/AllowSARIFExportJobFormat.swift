import Fluent
import SQLKit

struct AllowSARIFExportJobFormat: AsyncMigration {
    func prepare(on database: Database) async throws {
        guard let sql = database as? SQLDatabase,
              sql.dialect.name.lowercased().contains("postgres") else { return }
        try await sql.raw("""
            ALTER TABLE export_jobs
              DROP CONSTRAINT IF EXISTS export_jobs_format_check,
              ADD CONSTRAINT export_jobs_format_check
                CHECK (format IN ('json', 'graphml', 'markdown', 'html', 'pdf', 'stix', 'sarif'))
            """).run()
    }

    func revert(on database: Database) async throws {
        guard let sql = database as? SQLDatabase,
              sql.dialect.name.lowercased().contains("postgres") else { return }
        try await sql.raw("""
            ALTER TABLE export_jobs
              DROP CONSTRAINT IF EXISTS export_jobs_format_check,
              ADD CONSTRAINT export_jobs_format_check
                CHECK (format IN ('json', 'graphml', 'markdown', 'html', 'pdf', 'stix'))
            """).run()
    }
}
