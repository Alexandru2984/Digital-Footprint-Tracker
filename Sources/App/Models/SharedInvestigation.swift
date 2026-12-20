import Fluent
import Foundation
import Vapor

final class SharedInvestigation: Model, Content {
    static let schema = "shared_investigations"

    @ID(key: .id) var id: UUID?
    @Field(key: "investigation_id") var investigationID: UUID
    @Field(key: "token_hash") var tokenHash: String
    @OptionalField(key: "expires_at") var expiresAt: Date?
    @OptionalField(key: "password_hash") var passwordHash: String?
    @OptionalField(key: "max_views") var maxViews: Int?
    @Field(key: "view_count") var viewCount: Int
    @Timestamp(key: "created_at", on: .create) var createdAt: Date?

    init() {}

    init(
        id: UUID? = nil,
        investigationID: UUID,
        tokenHash: String,
        expiresAt: Date? = nil,
        passwordHash: String? = nil,
        maxViews: Int? = nil
    ) {
        self.id = id
        self.investigationID = investigationID
        self.tokenHash = tokenHash
        self.expiresAt = expiresAt
        self.passwordHash = passwordHash
        self.maxViews = maxViews
        self.viewCount = 0
    }
}
