import Crypto
import Foundation
import Vapor

/// Pure-Swift WebAuthn / FIDO2 verifier for ES256 (NIST P-256) credentials.
///
/// Implements W3C WebAuthn Level 2 registration (`attestation: "none"`) and
/// assertion verification using `swift-crypto` (`P256.Signing`) and a bounded,
/// non-streaming CBOR decoder with zero third-party dependencies.
enum WebAuthnVerifier {
    static let maxPayloadBytes = 16_384
    static let maxCBORDepth = 5

    enum VerificationError: Error, Equatable, Sendable {
        case malformedBase64URL
        case payloadTooLarge
        case malformedCBOR
        case malformedClientData
        case invalidCeremonyType
        case challengeMismatch
        case originNotAllowed
        case rpIDMismatch
        case userNotPresent
        case userVerificationRequired
        case missingAttestedCredentialData
        case invalidCredentialIDLength
        case unsupportedCOSEKey
        case invalidPublicKey
        case invalidSignature
        case clonedAuthenticatorSuspected

        var reason: String {
            switch self {
            case .challengeMismatch:
                return "Passkey challenge expired or did not match. Please try again."
            case .originNotAllowed, .rpIDMismatch:
                return "Passkey origin or relying-party ID did not match this site."
            case .userNotPresent:
                return "Authenticator did not confirm user presence."
            case .userVerificationRequired:
                return "Biometric or PIN verification is required on this passkey."
            case .unsupportedCOSEKey, .invalidPublicKey:
                return "Passkey must use an ES256 (P-256) public key."
            case .invalidSignature:
                return "Passkey cryptographic signature verification failed."
            case .clonedAuthenticatorSuspected:
                return "Authenticator signature counter regressed; possible cloned credential."
            default:
                return "Invalid WebAuthn authenticator payload."
            }
        }
    }

    struct RegisteredCredential: Sendable {
        let credentialID: String
        let publicKeyX963Base64: String
        let initialSignCount: Int64
        let userVerified: Bool
    }

    struct VerifiedAssertion: Sendable {
        let newSignCount: Int64
        let userVerified: Bool
    }

    // MARK: - Base64URL helpers

    static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func base64URLDecode(_ raw: String) throws -> Data {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxPayloadBytes * 2 else {
            throw VerificationError.malformedBase64URL
        }
        var standard = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = standard.utf8.count % 4
        if remainder == 1 {
            throw VerificationError.malformedBase64URL
        } else if remainder > 0 {
            standard.append(String(repeating: "=", count: 4 - remainder))
        }
        guard let decoded = Data(base64Encoded: standard), decoded.count <= maxPayloadBytes else {
            throw VerificationError.malformedBase64URL
        }
        return decoded
    }

    // MARK: - Ceremony verification

    static func verifyRegistration(
        attestationObjectB64: String,
        clientDataJSONB64: String,
        expectedChallenge: Data,
        expectedRPID: String,
        allowedOrigins: [String],
        environment: Environment
    ) throws -> RegisteredCredential {
        let attestationData = try base64URLDecode(attestationObjectB64)
        let clientDataRaw = try base64URLDecode(clientDataJSONB64)

        try verifyClientData(
            clientDataRaw,
            expectedType: "webauthn.create",
            expectedChallenge: expectedChallenge,
            expectedRPID: expectedRPID,
            allowedOrigins: allowedOrigins,
            environment: environment
        )

        let (rootValue, _) = try CBORDecoder.decodeItem(from: attestationData, offset: 0, depth: 0)
        guard case .map(let pairs) = rootValue,
              let authDataValue = pairs.first(where: { $0.key == .text("authData") })?.value,
              case .bytes(let authData) = authDataValue,
              authData.count >= 55 else {
            throw VerificationError.malformedCBOR
        }

        try verifyRPIDHash(authData: authData, expectedRPID: expectedRPID)
        let flags = authData[32]
        guard (flags & 0x01) != 0 else { throw VerificationError.userNotPresent }
        guard (flags & 0x40) != 0 else { throw VerificationError.missingAttestedCredentialData }
        let userVerified = (flags & 0x04) != 0
        let signCount = Int64(readUInt32BE(authData, at: 33))

        // Bytes 37..<53 are AAGUID (16 bytes); 53..<55 are credentialIdLength (UInt16 BE).
        let credIDLen = Int(UInt16(authData[53]) << 8 | UInt16(authData[54]))
        guard (16...512).contains(credIDLen), authData.count > 55 + credIDLen else {
            throw VerificationError.invalidCredentialIDLength
        }
        let credIDBytes = authData.subdata(in: 55..<(55 + credIDLen))
        let coseOffset = 55 + credIDLen
        let (coseValue, _) = try CBORDecoder.decodeItem(from: authData, offset: coseOffset, depth: 0)
        let publicKey = try extractP256PublicKey(from: coseValue)

        return RegisteredCredential(
            credentialID: base64URLEncode(credIDBytes),
            publicKeyX963Base64: publicKey.x963Representation.base64EncodedString(),
            initialSignCount: signCount,
            userVerified: userVerified
        )
    }

    static func verifyAssertion(
        authenticatorDataB64: String,
        clientDataJSONB64: String,
        signatureB64: String,
        storedPublicKeyX963Base64: String,
        storedSignCount: Int64,
        expectedChallenge: Data,
        expectedRPID: String,
        requireUserVerification: Bool,
        allowedOrigins: [String],
        environment: Environment
    ) throws -> VerifiedAssertion {
        let authData = try base64URLDecode(authenticatorDataB64)
        let clientDataRaw = try base64URLDecode(clientDataJSONB64)
        let signatureBytes = try base64URLDecode(signatureB64)
        guard authData.count >= 37 else { throw VerificationError.malformedCBOR }
        guard let x963 = Data(base64Encoded: storedPublicKeyX963Base64) else {
            throw VerificationError.invalidPublicKey
        }

        try verifyClientData(
            clientDataRaw,
            expectedType: "webauthn.get",
            expectedChallenge: expectedChallenge,
            expectedRPID: expectedRPID,
            allowedOrigins: allowedOrigins,
            environment: environment
        )
        try verifyRPIDHash(authData: authData, expectedRPID: expectedRPID)

        let flags = authData[32]
        guard (flags & 0x01) != 0 else { throw VerificationError.userNotPresent }
        let userVerified = (flags & 0x04) != 0
        if requireUserVerification && !userVerified {
            throw VerificationError.userVerificationRequired
        }

        let publicKey: P256.Signing.PublicKey
        do {
            publicKey = try P256.Signing.PublicKey(x963Representation: x963)
        } catch {
            throw VerificationError.invalidPublicKey
        }

        let signature: P256.Signing.ECDSASignature
        do {
            signature = try P256.Signing.ECDSASignature(derRepresentation: signatureBytes)
        } catch {
            throw VerificationError.invalidSignature
        }

        let clientDataHash = Data(SHA256.hash(data: clientDataRaw))
        var signedPayload = Data(capacity: authData.count + clientDataHash.count)
        signedPayload.append(authData)
        signedPayload.append(clientDataHash)
        guard publicKey.isValidSignature(signature, for: signedPayload) else {
            throw VerificationError.invalidSignature
        }

        let newSignCount = Int64(readUInt32BE(authData, at: 33))
        if storedSignCount > 0 || newSignCount > 0 {
            guard newSignCount > storedSignCount else {
                throw VerificationError.clonedAuthenticatorSuspected
            }
        }
        return VerifiedAssertion(newSignCount: newSignCount, userVerified: userVerified)
    }

    // MARK: - Internal validation helpers

    private struct ClientData: Decodable {
        let type: String
        let challenge: String
        let origin: String
    }

    private static func verifyClientData(
        _ raw: Data,
        expectedType: String,
        expectedChallenge: Data,
        expectedRPID: String,
        allowedOrigins: [String],
        environment: Environment
    ) throws {
        guard let parsed = try? JSONDecoder().decode(ClientData.self, from: raw) else {
            throw VerificationError.malformedClientData
        }
        guard parsed.type == expectedType else {
            throw VerificationError.invalidCeremonyType
        }
        let receivedChallenge = try base64URLDecode(parsed.challenge)
        guard constantTimeEquals(receivedChallenge, expectedChallenge) else {
            throw VerificationError.challengeMismatch
        }
        guard CSRFMiddleware.isAllowed(parsed.origin, allowedOrigins: allowedOrigins, environment: environment),
              let originHost = URL(string: parsed.origin)?.host?.lowercased(),
              originHost == expectedRPID.lowercased() else {
            throw VerificationError.originNotAllowed
        }
    }

    private static func verifyRPIDHash(authData: Data, expectedRPID: String) throws {
        let expectedHash = Data(SHA256.hash(data: Data(expectedRPID.lowercased().utf8)))
        let actualHash = authData.subdata(in: 0..<32)
        guard constantTimeEquals(actualHash, expectedHash) else {
            throw VerificationError.rpIDMismatch
        }
    }

    private static func extractP256PublicKey(from coseValue: CBORValue) throws -> P256.Signing.PublicKey {
        guard case .map(let pairs) = coseValue else {
            throw VerificationError.unsupportedCOSEKey
        }
        func lookup(_ key: Int64) -> CBORValue? {
            pairs.first(where: { $0.key == .int(key) })?.value
        }
        // COSE_Key parameters: 1=kty (2=EC2), 3=alg (-7=ES256), -1=crv (1=P-256), -2=x, -3=y.
        guard lookup(1) == .int(2),
              lookup(3) == .int(-7),
              lookup(-1) == .int(1),
              case .bytes(let xCoord)? = lookup(-2),
              case .bytes(let yCoord)? = lookup(-3),
              xCoord.count == 32,
              yCoord.count == 32 else {
            throw VerificationError.unsupportedCOSEKey
        }
        var x963 = Data([0x04])
        x963.append(xCoord)
        x963.append(yCoord)
        do {
            return try P256.Signing.PublicKey(x963Representation: x963)
        } catch {
            throw VerificationError.invalidPublicKey
        }
    }

    private static func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
        (UInt32(data[offset]) << 24)
            | (UInt32(data[offset + 1]) << 16)
            | (UInt32(data[offset + 2]) << 8)
            | UInt32(data[offset + 3])
    }

    private static func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for idx in 0..<lhs.count {
            diff |= lhs[idx] ^ rhs[idx]
        }
        return diff == 0
    }

    // MARK: - Bounded CBOR Decoder

    struct CBORPair: Equatable {
        let key: CBORValue
        let value: CBORValue
    }

    enum CBORValue: Equatable {
        case int(Int64)
        case bytes(Data)
        case text(String)
        case array([CBORValue])
        case map([CBORPair])
        case simple(UInt8)
    }

    private enum CBORDecoder {
        static func decodeItem(from data: Data, offset: Int, depth: Int) throws -> (CBORValue, Int) {
            guard data.count <= maxPayloadBytes,
                  depth <= maxCBORDepth,
                  offset < data.count else {
                throw VerificationError.malformedCBOR
            }
            let initial = data[offset]
            let major = initial >> 5
            let info = initial & 0x1f
            guard info != 31 else {
                // Indefinite-length streaming items are forbidden by CTAP2 canonical CBOR.
                throw VerificationError.malformedCBOR
            }
            let (argument, nextOffset) = try readArgument(info: info, from: data, offset: offset + 1)

            switch major {
            case 0:
                guard argument <= UInt64(Int64.max) else { throw VerificationError.malformedCBOR }
                return (.int(Int64(argument)), nextOffset)
            case 1:
                guard argument < UInt64(Int64.max) else { throw VerificationError.malformedCBOR }
                return (.int(-1 - Int64(argument)), nextOffset)
            case 2:
                let length = try boundedLength(argument, remaining: data.count - nextOffset)
                return (.bytes(data.subdata(in: nextOffset..<(nextOffset + length))), nextOffset + length)
            case 3:
                let length = try boundedLength(argument, remaining: data.count - nextOffset)
                let slice = data.subdata(in: nextOffset..<(nextOffset + length))
                guard let str = String(bytes: slice, encoding: .utf8) else {
                    throw VerificationError.malformedCBOR
                }
                return (.text(str), nextOffset + length)
            case 4:
                let count = try boundedCollectionCount(argument, remaining: data.count - nextOffset)
                var items: [CBORValue] = []
                items.reserveCapacity(count)
                var cursor = nextOffset
                for _ in 0..<count {
                    let (val, after) = try decodeItem(from: data, offset: cursor, depth: depth + 1)
                    items.append(val)
                    cursor = after
                }
                return (.array(items), cursor)
            case 5:
                let count = try boundedCollectionCount(argument, remaining: data.count - nextOffset)
                var pairs: [CBORPair] = []
                pairs.reserveCapacity(count)
                var cursor = nextOffset
                for _ in 0..<count {
                    let (key, afterKey) = try decodeItem(from: data, offset: cursor, depth: depth + 1)
                    let (val, afterVal) = try decodeItem(from: data, offset: afterKey, depth: depth + 1)
                    pairs.append(CBORPair(key: key, value: val))
                    cursor = afterVal
                }
                return (.map(pairs), cursor)
            case 7:
                guard argument <= 255 else { throw VerificationError.malformedCBOR }
                return (.simple(UInt8(argument)), nextOffset)
            default:
                throw VerificationError.malformedCBOR
            }
        }

        private static func readArgument(info: UInt8, from data: Data, offset: Int) throws -> (UInt64, Int) {
            if info < 24 { return (UInt64(info), offset) }
            let width: Int
            switch info {
            case 24: width = 1
            case 25: width = 2
            case 26: width = 4
            case 27: width = 8
            default: throw VerificationError.malformedCBOR
            }
            guard offset + width <= data.count else { throw VerificationError.malformedCBOR }
            var value: UInt64 = 0
            for idx in 0..<width {
                value = (value << 8) | UInt64(data[offset + idx])
            }
            return (value, offset + width)
        }

        private static func boundedLength(_ raw: UInt64, remaining: Int) throws -> Int {
            guard raw <= UInt64(remaining), raw <= UInt64(maxPayloadBytes) else {
                throw VerificationError.malformedCBOR
            }
            return Int(raw)
        }

        private static func boundedCollectionCount(_ raw: UInt64, remaining: Int) throws -> Int {
            guard raw <= UInt64(remaining), raw <= 64 else {
                throw VerificationError.malformedCBOR
            }
            return Int(raw)
        }
    }
}
