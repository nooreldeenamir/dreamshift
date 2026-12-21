import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Mac guard (server/macguard.ts, server/macguardmac.ts): a P-256 key in this iPhone's Secure Enclave. The paired Mac
/// trusts its public key and runs nothing for the Dreamshift server without a grant signed by it. Signing needs Face ID
/// (or the passcode); the private key never leaves the Secure Enclave.
enum MacGuardKey {
    private static let service = KeychainNames.macGuard
    private static let account = "secure-enclave-key"

    enum Failure: LocalizedError {
        case noSecureEnclave, cancelled, keychain(OSStatus)
        var errorDescription: String? {
            switch self {
            case .noSecureEnclave: return tr("This phone has no Secure Enclave.")
            case .cancelled: return tr("Cancelled.")
            case let .keychain(s): return tr("Keychain error {status}.", ["status": s])
            }
        }
    }

    /// The key's blob (only this iPhone's Secure Enclave can use it), from the Keychain.
    private static func blob() -> Data? { KeychainNames.data(service, account: account) }

    /// The public key if there is one already (nil: never made), without making one.
    static func existingPublicKey() -> String? {
        guard let b = blob(), let k = DeviceKey.signingPublicKey(b) else { return nil }
        return k.x963Representation.base64EncodedString()
    }

    /// The public key (x9.63, base64), made on first use.
    static func publicKey() throws -> String {
        guard DeviceKey.available else { throw Failure.noSecureEnclave }
        if let b = blob(), let k = DeviceKey.signingPublicKey(b) { return k.x963Representation.base64EncodedString() }
        var err: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &err) else { throw Failure.keychain(-1) }
        let k = try DeviceKey.makeSigning(access)
        let add: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account, kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecValueData as String: k.blob]
        KeychainNames.delete(service, account: account)
        let s = SecItemAdd(add as CFDictionary, nil)
        guard s == errSecSuccess else { throw Failure.keychain(s) }
        return k.publicKey.x963Representation.base64EncodedString()
    }

    /// The one code of a pairing (server/macguardsig.ts pairCode): it covers this iPhone's key, the Mac's
    /// website-logins key (nil: the Mac has none), this iPhone's nonce and the Mac's, so one comparison tells the Mac
    /// which phone to trust and this iPhone which logins key is the Mac's. XXXX-XXXX-XXXX-XXXX.
    static func pairCode(_ publicKey: String, loginsKey: String?, nonce: String, macNonce: String) -> String {
        let hex = SHA256.hash(data: Data("taskdesk-pair/v2\n\(publicKey)\n\(loginsKey ?? "")\n\(nonce)\n\(macNonce)".utf8)).map { String(format: "%02X", $0) }.joined()
        return stride(from: 0, to: 16, by: 4).map { i in String(hex.dropFirst(i).prefix(4)) }.joined(separator: "-")
    }

    /// The commitment sent first (server/macguardsig.ts pairCommit): key and nonce are revealed only after the Mac's
    /// answer, so nobody in between can fit keys to the code.
    static func pairCommit(_ publicKey: String, nonce: String) -> String {
        Data(SHA256.hash(data: Data("taskdesk-pair/v2/commit\n\(publicKey)\n\(nonce)".utf8))).base64EncodedString()
    }

    /// 16 random bytes, base64 (see pairCommit).
    static func pairNonce() -> String {
        var b = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, b.count, &b)
        return Data(b).base64EncodedString()
    }

    /// The Mac's logins key the last pairing's code covered, kept on this iPhone (never taken from the server later):
    /// the only key this iPhone signs and seals the on-request vaults to.
    private static let loginsKeyKey = "macGuardLoginsKey"
    static var pairedLoginsKey: String? {
        get { UserDefaults.standard.string(forKey: loginsKeyKey) }
        set { if let newValue { UserDefaults.standard.set(newValue, forKey: loginsKeyKey) } else { UserDefaults.standard.removeObject(forKey: loginsKeyKey) } }
    }

    /// Signs exactly these bytes (the context has passed Face ID already): for texts that must not be a plain string,
    /// e.g. a website-login approval (0xFF + prefix + text, WebLogins.swift `shownBytes`).
    static func sign(data: Data, context ctx: LAContext) throws -> String {
        guard let b = blob() else { throw Failure.keychain(errSecItemNotFound) }
        return try DeviceKey.sign(data, blob: b, context: ctx).derRepresentation.base64EncodedString()
    }

    /// Signs exactly this text with a context that has passed Face ID already (one Face ID for several keys).
    static func sign(_ text: String, context ctx: LAContext) throws -> String {
        guard let b = blob() else { throw Failure.keychain(errSecItemNotFound) }
        return try DeviceKey.sign(Data(text.utf8), blob: b, context: ctx).derRepresentation.base64EncodedString()
    }

    /// Signs exactly this text (Face ID first). DER signature, base64.
    static func sign(_ text: String, reason: String) async throws -> String {
        guard let b = blob() else { throw Failure.keychain(errSecItemNotFound) }
        let ctx = LAContext()
        ctx.localizedReason = reason
        do {
            try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            throw Failure.cancelled
        }
        return try DeviceKey.sign(Data(text.utf8), blob: b, context: ctx).derRepresentation.base64EncodedString()
    }

    /// How long one approval lasts, this iPhone's own setting (the server cannot change it): in minutes, 0 = every
    /// time. For a while it covers every task and every kind of job, so the Mac works freely until then.
    static let windowKey = "macGuardWindow"
    static let windows: [(minutes: Int, label: String)] = [(0, "Every time"), (15, "15 minutes"), (60, "1 hour"), (120, "2 hours"), (240, "4 hours"), (480, "8 hours"), (1440, "24 hours")]
    static var window: Int {
        let v = UserDefaults.standard.object(forKey: windowKey) as? Int ?? 120
        return windows.contains { $0.minutes == v } ? v : 120
    }
    static func windowText(_ minutes: Int) -> String {
        minutes == 0 ? tr("this one step") : minutes < 60 ? "\(minutes) min" : minutes == 60 ? tr("1 hour") : tr("{n} hours", ["n": minutes / 60])
    }

    /// The grant text for a request: what the Mac checks (this Mac, the task or every task, the scopes, until then).
    /// With a window: every task and every kind of job until its end. "Every time": this job only.
    static func grantText(_ g: MacGrantItem, window: Int = MacGuardKey.window) -> String {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        var o: [String: Any] = ["v": 1, "kind": "grant", "id": g.id, "mac": g.mac, "reason": g.reason]
        if window > 0 {
            o["task"] = "*"
            o["scopes"] = ["shell", "session", "tools"]
            o["notAfter"] = now + Int64(window) * 60_000
        } else {
            o["task"] = g.taskId
            o["scopes"] = g.scopes
            o["notAfter"] = now + 10 * 60_000
            o["once"] = true
        }
        return String(data: (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data(), encoding: .utf8) ?? ""
    }

    /// The signed "unpair" (server/macguardsig.ts readUnpairOf): the Mac forgets this iPhone. keep: the guard stays on
    /// (then the Mac asks with Touch ID only); else it goes off too. at: now, so it cannot end a later pairing.
    static func unpairText(mac: String, keep: Bool) -> String {
        var o: [String: Any] = ["v": 1, "kind": "unpair", "mac": mac, "at": Int64(Date().timeIntervalSince1970 * 1000)]
        if keep { o["keep"] = true }
        return String(data: (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data(), encoding: .utf8) ?? ""
    }

    static func revokeText(_ g: MacGrantItem) -> String {
        let o: [String: Any] = ["v": 1, "kind": "revoke", "id": g.id, "mac": g.mac]
        return String(data: (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data(), encoding: .utf8) ?? ""
    }
}

struct MacGrantItem: Codable, Identifiable {
    var id: String
    var taskId: String
    var taskTitle: String
    var mac: String
    var scopes: [String]
    var minutes: Int
    var reason: String
    var state: String
    var until: Double?
    var allTasks: Bool?
    var once: Bool?
}

struct VaultMac: Codable {
    var connected: Bool
    /// An iPhone is paired with the Mac (its key: `phone`; this one only when that is this iPhone's key).
    var paired: Bool
    /// The Mac guard is on: the Mac's own setting (switched there with Touch ID, or by a pairing).
    var on: Bool?
    var phone: String?
    /// This iPhone's unpair waits on the server for the Mac (it was offline).
    var unpairQueued: Bool?
    /// The Mac can switch its guard itself (its Touch ID helper).
    var setOnMac: Bool?
    var id: String?
    var grants: [MacGrantItem]
    /// The connected Mac can do the one pairing that also covers its logins key (`guard-pair2`; false while it is offline).
    var pair2: Bool?
    /// The Mac logins key the server has (added by this iPhone right after the pairing), or nil.
    var loginsMac: String?
    /// The computer the phone pairs with: mac, windows or linux (older servers: missing, a Mac).
    var platform: String?
}

extension MacGrantItem {
    var scopeText: String {
        scopes.map { s in s == "shell" ? tr("commands and files") : s == "session" ? tr("a whole chat") : s == "tools" ? tr("tools (Cua Driver)") : s }.joined(separator: ", ")
    }
}

/// How a computer approves, for the texts: Touch ID on a Mac, Windows Hello or the desktop app's confirmation on
/// Windows (`presence` from the server: hello or dialog), the desktop app's confirmation on Linux (no Touch ID
/// equivalent there). Only a Mac has the Computer guard (its signed Touch ID helper).
enum ComputerCheck {
    static func hasGuard(_ platform: String?) -> Bool { (platform ?? "mac") == "mac" }
    /// The computer's word by its platform (web/device.ts computerName): "Mac", "PC", "Linux computer", else "computer".
    static func word(_ platform: String?) -> String {
        switch platform {
        case "mac": return tr("Mac")
        case "windows": return tr("PC")
        case "linux": return tr("Linux computer")
        default: return tr("computer")
        }
    }
    static func name(_ platform: String?, presence: String?) -> String {
        switch platform ?? "mac" {
        case "windows":
            if presence == "hello" { return "Windows Hello" } // i18n-ignore
            return presence == "dialog" ? tr("a confirmation in the desktop app") : tr("Windows Hello or a confirmation in the desktop app")
        case "linux": return tr("a confirmation in the desktop app")
        default: return "Touch ID" // i18n-ignore
        }
    }
}

/// The name of this device's biometry for the texts: Face ID, or Touch ID on an iPhone without Face ID (iPhone Duo).
enum Biometry {
    static let name: String = {
        let ctx = LAContext()
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return ctx.biometryType == .touchID ? "Touch ID" : "Face ID"
    }()
}
