import Fluent
import Vapor

final class WebAuthnCredential: Model {
    static let schema = "webauthn_credentials"

    @ID(key: .id)
    var id: UUID?

    @Parent(key: "user_id")
    var user: User

    @Field(key: "credential_id")
    var credentialID: String

    @Field(key: "public_key_x963")
    var publicKeyX963: String

    @Field(key: "sign_count")
    var signCount: Int64

    @Field(key: "label")
    var label: String

    @OptionalField(key: "transports")
    var transportsRaw: String?

    @OptionalField(key: "last_used_at")
    var lastUsedAt: Date?

    @Timestamp(key: "created_at", on: .create)
    var createdAt: Date?

    init() {}

    init(
        id: UUID? = nil,
        userID: UUID,
        credentialID: String,
        publicKeyX963: String,
        signCount: Int64,
        label: String,
        transports: [String] = []
    ) {
        self.id = id
        self.$user.id = userID
        self.credentialID = credentialID
        self.publicKeyX963 = publicKeyX963
        self.signCount = signCount
        self.label = label
        let allowed: Set<String> = ["ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"]
        let filtered = transports
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { allowed.contains($0) }
        let unique = Array(Set(filtered)).sorted()
        self.transportsRaw = unique.isEmpty ? nil : unique.joined(separator: ",")
    }

    var transports: [String] {
        guard let transportsRaw, !transportsRaw.isEmpty else { return [] }
        return transportsRaw.split(separator: ",").map(String.init)
    }

    struct Public: Content, Sendable {
        let id: UUID?
        let label: String
        let transports: [String]
        let signCount: Int64
        let createdAt: Date?
        let lastUsedAt: Date?
    }

    func toPublic() -> Public {
        Public(
            id: id,
            label: label,
            transports: transports,
            signCount: signCount,
            createdAt: createdAt,
            lastUsedAt: lastUsedAt
        )
    }
}
