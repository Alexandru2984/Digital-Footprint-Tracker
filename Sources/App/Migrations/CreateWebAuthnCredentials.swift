import Fluent
import SQLKit

struct CreateWebAuthnCredentials: AsyncMigration {
    func prepare(on database: Database) async throws {
        try await database.schema(WebAuthnCredential.schema)
            .id()
            .field("user_id", .uuid, .required, .references(User.schema, "id", onDelete: .cascade))
            .field("credential_id", .string, .required)
            .field("public_key_x963", .string, .required)
            .field("sign_count", .int64, .required)
            .field("label", .string, .required)
            .field("transports", .string)
            .field("last_used_at", .datetime)
            .field("created_at", .datetime)
            .unique(on: "credential_id")
            .create()

        if let sql = database as? SQLDatabase {
            try await sql.raw(
                "CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_id ON webauthn_credentials (user_id)"
            ).run()
        }
    }

    func revert(on database: Database) async throws {
        try await database.schema(WebAuthnCredential.schema).delete()
    }
}
