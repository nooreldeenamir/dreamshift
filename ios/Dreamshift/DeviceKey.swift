import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// This phone's own P-256 keys in the Secure Enclave: the website-logins key that opens the vaults' "keep" boxes
/// (LoginsKey in WebLogins.swift, PwCrypto.openKeep in PasswordShared.swift, also in the AutoFill extension) and the
/// Mac guard key that signs (MacGuardKey in MacGuard.swift). Each is kept as its blob (`dataRepresentation`) in the
/// Keychain: usable only on this phone, only after Face ID (`userPresence`).
///
/// Simulator test runs only (Debug builds for the simulator with the launch argument `-simEnclave 1`,
/// AutoFillLiveTests and scripts/ios-autofill-live.sh): a simulator without a Secure Enclave (`SecureEnclave.isAvailable`
/// is false there) gets a software key instead, its blob marked with `simKeyMark`, so the live AutoFill test runs the
/// real app, extension, server and crypto. Every caller still asks Face ID first (LAContext.evaluatePolicy); only where
/// the key lives differs. None of this is compiled into a build for a phone.
enum DeviceKey {
    #if DEBUG && targetEnvironment(simulator)
    static let simKeyMark = Data("dreamshift-sim-key/v1\n".utf8)

    /// The software key's raw bytes when `blob` is one of the simulator's keys.
    static func simKey(_ blob: Data) -> Data? {
        blob.starts(with: simKeyMark) ? Data(blob.dropFirst(simKeyMark.count)) : nil
    }

    /// The app was started for the live AutoFill test on a simulator without a Secure Enclave.
    static var simWanted: Bool { !SecureEnclave.isAvailable && UserDefaults.standard.bool(forKey: "simEnclave") }
    #endif

    /// Whether this phone can make its keys.
    static var available: Bool {
        #if DEBUG && targetEnvironment(simulator)
        if simWanted { return true }
        #endif
        return SecureEnclave.isAvailable
    }

    // MARK: Key agreement (the website-logins key)

    static func makeAgreement(_ access: SecAccessControl) throws -> (blob: Data, publicKey: P256.KeyAgreement.PublicKey) {
        #if DEBUG && targetEnvironment(simulator)
        if simWanted {
            let k = P256.KeyAgreement.PrivateKey()
            return (simKeyMark + k.rawRepresentation, k.publicKey)
        }
        #endif
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return (k.dataRepresentation, k.publicKey)
    }

    /// The public half of a key-agreement blob, without Face ID; nil when it is not a key of this phone.
    static func agreementPublicKey(_ blob: Data) -> P256.KeyAgreement.PublicKey? {
        #if DEBUG && targetEnvironment(simulator)
        if let raw = simKey(blob) { return (try? P256.KeyAgreement.PrivateKey(rawRepresentation: raw))?.publicKey }
        #endif
        return (try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob))?.publicKey
    }

    /// The key of `blob` for opening sealed boxes (`context` has passed Face ID): its public half and the agreement
    /// with a box's ephemeral key.
    static func agreement(_ blob: Data, context: LAContext?) throws -> (publicKey: P256.KeyAgreement.PublicKey, agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret) {
        #if DEBUG && targetEnvironment(simulator)
        if let raw = simKey(blob) {
            let k = try P256.KeyAgreement.PrivateKey(rawRepresentation: raw)
            return (k.publicKey, { try k.sharedSecretFromKeyAgreement(with: $0) })
        }
        #endif
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: context)
        return (k.publicKey, { try k.sharedSecretFromKeyAgreement(with: $0) })
    }

    // MARK: Signing (the Mac guard key)

    static func makeSigning(_ access: SecAccessControl) throws -> (blob: Data, publicKey: P256.Signing.PublicKey) {
        #if DEBUG && targetEnvironment(simulator)
        if simWanted {
            let k = P256.Signing.PrivateKey()
            return (simKeyMark + k.rawRepresentation, k.publicKey)
        }
        #endif
        let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        return (k.dataRepresentation, k.publicKey)
    }

    static func signingPublicKey(_ blob: Data) -> P256.Signing.PublicKey? {
        #if DEBUG && targetEnvironment(simulator)
        if let raw = simKey(blob) { return (try? P256.Signing.PrivateKey(rawRepresentation: raw))?.publicKey }
        #endif
        return (try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob))?.publicKey
    }

    /// Signs exactly these bytes with the key of `blob` (`context` has passed Face ID).
    static func sign(_ data: Data, blob: Data, context: LAContext?) throws -> P256.Signing.ECDSASignature {
        #if DEBUG && targetEnvironment(simulator)
        if let raw = simKey(blob) { return try P256.Signing.PrivateKey(rawRepresentation: raw).signature(for: data) }
        #endif
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context).signature(for: data)
    }
}
