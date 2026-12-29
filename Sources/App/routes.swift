import Vapor

func routes(_ app: Application) throws {
    app.get { _ async in
        "Digital Footprint Tracker API is running!"
    }

    // Serve OpenAPI specification
    app.get("openapi.yaml") { req throws -> Response in
        // Default resolves relative to the app's working directory instead of a
        // machine-specific absolute path; OPENAPI_PATH still overrides.
        let yamlPath = Environment.get("OPENAPI_PATH")
            ?? req.application.directory.workingDirectory + "frontend/openapi.yaml"
        guard FileManager.default.fileExists(atPath: yamlPath),
              let content = try? String(contentsOfFile: yamlPath, encoding: .utf8) else {
            throw Abort(.notFound)
        }
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "application/yaml; charset=utf-8")
        return Response(status: .ok, headers: headers, body: .init(string: content))
    }

    // Serve RFC 9116 vulnerability disclosure policy
    @Sendable func serveSecurityTxt(_ req: Request) throws -> Response {
        let txtPath = Environment.get("SECURITY_TXT_PATH")
            ?? req.application.directory.workingDirectory + "frontend/security.txt"
        guard FileManager.default.fileExists(atPath: txtPath),
              let content = try? String(contentsOfFile: txtPath, encoding: .utf8) else {
            throw Abort(.notFound)
        }
        var headers = HTTPHeaders()
        headers.add(name: .contentType, value: "text/plain; charset=utf-8")
        return Response(status: .ok, headers: headers, body: .init(string: content))
    }
    app.get("security.txt", use: serveSecurityTxt)
    app.get(".well-known", "security.txt", use: serveSecurityTxt)

    let scanController = ScanController()
    try app.register(collection: scanController)
    try registerAuthAndAccountControllers(on: app)
    try registerScanFeatureControllers(on: app)
    try registerPlatformControllers(on: app)
}

private func registerAuthAndAccountControllers(on app: Application) throws {
    try app.register(collection: AuthController())
    try app.register(collection: PasswordResetController())
    try app.register(collection: TwoFactorController())
    try app.register(collection: WebAuthnController())
    try app.register(collection: UserController())
    try app.register(collection: APIKeyController())
    try app.register(collection: AccountController())
    try app.register(collection: AdminController())
}

private func registerScanFeatureControllers(on app: Application) throws {
    try app.register(collection: StatsController())
    try app.register(collection: ReportController())
    try app.register(collection: ExportController())
    try app.register(collection: ExportJobController())
    try app.register(collection: TagController())
    try app.register(collection: TargetController())
    try app.register(collection: ScheduledScanController())
    try app.register(collection: CorrelationController())
    try app.register(collection: IdentityController())
    try app.register(collection: TimelineController())
    try app.register(collection: RemediationController())
    try app.register(collection: FindingDecisionController())
    try app.register(collection: DiffController())
}

private func registerPlatformControllers(on app: Application) throws {
    try app.register(collection: NotificationController())
    try app.register(collection: HealthController())
    try app.register(collection: BadgeController())
    try app.register(collection: ToolsController())
    try app.register(collection: ShareController())
    try app.register(collection: BulkScanController())
    try app.register(collection: InvestigationController())
    try app.register(collection: DarkWebInvestigationController())
}
