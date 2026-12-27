// Secure Enclave sealer for credential-vault. Same construction the
// previous app proved in src/macos/enclave: CryptoKit
// SecureEnclave.P256.KeyAgreement.PrivateKey with biometryCurrentSet
// and privateKeyUsage. dataRepresentation is an encrypted blob only
// this Mac's enclave can use. Go stores that blob in a 0600 file.
// Wrap is public-key ECDH + HKDF + AES-GCM in Go and does not prompt.
// Unwrap first asks the person through an LAContext (evaluatePolicy with
// the caller's text), and only after that succeeds loads the key with the
// same context and does ECDH. The handle is a file any process of the user
// can replace, so the prompt never depends on the key's own access control:
// a key made without one still asks. The key's access control is checked by
// the Secure Enclave as before, with the context already approved.
//
// Return codes match codes.go:
//   0 ok, 1 error, 2 unknown key, 3 not approved, 4 invalidated,
//   5 withdrawn, 6 unavailable (enclave), 7 no Touch ID (no sensor, none
//   paired, none enrolled; only those LAError codes).

import CryptoKit
import Foundation
import LocalAuthentication

private func cstr(_ s: String) -> UnsafeMutablePointer<CChar> { strdup(s) }

private func copyOut(_ d: Data, _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ len: UnsafeMutablePointer<Int>) {
    let n = d.count
    let p = malloc(max(n, 1))!.assumingMemoryBound(to: UInt8.self)
    if n > 0 { d.copyBytes(to: p, count: n) }
    out.pointee = p
    len.pointee = n
}

private let pendingLock = NSLock()
private var pending: [Int64: LAContext] = [:]
private var withdrawn: Set<Int64> = []

private func register(_ token: Int64, _ ctx: LAContext) -> Bool {
    pendingLock.lock(); defer { pendingLock.unlock() }
    if withdrawn.contains(token) { return false }
    if token != 0 { pending[token] = ctx }
    return true
}

private func finish(_ token: Int64) -> Bool {
    pendingLock.lock(); defer { pendingLock.unlock() }
    pending.removeValue(forKey: token)
    return withdrawn.remove(token) != nil
}

@_cdecl("cv_sealer_cancel")
public func cv_sealer_cancel(_ token: Int64) {
    pendingLock.lock()
    let ctx = pending[token]
    if token != 0 { withdrawn.insert(token) }
    pendingLock.unlock()
    ctx?.invalidate()
}

private func isInvalidated(_ error: Error?) -> Bool {
    guard let error = error else { return false }
    let ns = error as NSError
    if ns.domain == "CryptoTokenKit" && ns.code == -3 { return true }
    let text = ns.localizedDescription.lowercased()
    if text.contains("invalidated") { return true }
    if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError {
        return isInvalidated(underlying)
    }
    return false
}

// noBiometry is true only for "this Mac has no usable Touch ID": no sensor,
// none paired, or no fingerprint enrolled. Lockout, cancel and every other
// error are not this.
private func noBiometry(_ error: Error?) -> Bool {
    guard let ns = error as NSError?, ns.domain == LAErrorDomain else { return false }
    switch ns.code {
    case LAError.biometryNotAvailable.rawValue,
         LAError.biometryNotEnrolled.rawValue,
         LAError.biometryNotPaired.rawValue:
        return true
    default:
        return false
    }
}

// Key policies, same numbers as policy.go:
//   0 touchid: biometryCurrentSet (today)
//   1 password: devicePasscode only (the Mac login password)
private func accessFlags(_ policy: Int32) -> SecAccessControlCreateFlags? {
    switch policy {
    case 0: return [.privateKeyUsage, .biometryCurrentSet]
    case 1: return [.privateKeyUsage, .devicePasscode]
    default: return nil
    }
}

@_cdecl("cv_sealer_create")
public func cv_sealer_create(
    _ policy: Int32,
    _ handle: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ handleLen: UnsafeMutablePointer<Int>,
    _ pub: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ pubLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        err.pointee = cstr("no Secure Enclave")
        return 6
    }
    guard let flags = accessFlags(policy) else {
        err.pointee = cstr("unknown key policy \(policy)")
        return 1
    }
    // A biometryCurrentSet key cannot be made without Touch ID; check first
    // (no prompt) so the caller gets a plain answer, not an OS status.
    // Only the Touch ID policy needs this; a password key does not.
    var canErr: NSError?
    if policy == 0, !LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &canErr), noBiometry(canErr) {
        err.pointee = cstr(canErr?.localizedDescription ?? "Touch ID not available")
        return 7
    }
    var cfErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        flags,
        &cfErr
    ) else {
        err.pointee = cstr("access control failed")
        return 1
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
        copyOut(key.dataRepresentation, handle, handleLen)
        copyOut(key.publicKey.x963Representation, pub, pubLen)
        return 0
    } catch {
        err.pointee = cstr("create: \(error)")
        return 6
    }
}

// Asked carries the answer of evaluatePolicy out of its reply block.
private final class Asked: @unchecked Sendable {
    var ok = false
    var error: Error?
}

// Return codes: 0 ok, 1 error, 3 not approved, 4 invalidated, 5 withdrawn,
// 7 no Touch ID.
@_cdecl("cv_sealer_agree")
public func cv_sealer_agree(
    _ handle: UnsafePointer<UInt8>, _ handleLen: Int,
    _ peer: UnsafePointer<UInt8>, _ peerLen: Int,
    _ reason: UnsafePointer<CChar>,
    _ allowPassword: Int32,
    _ token: Int64,
    _ out: UnsafeMutablePointer<UInt8>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let ctx = LAContext()
    ctx.localizedReason = String(cString: reason)
    // A key that allows the Mac password must show the "Use Password…"
    // button; a Touch ID only key keeps it hidden.
    if allowPassword == 0 { ctx.localizedFallbackTitle = "" }
    // Zero: a touch that unlocked the Mac a moment ago never counts.
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    guard register(token, ctx) else {
        _ = finish(token)
        err.pointee = cstr("withdrawn")
        return 5
    }
    // Ask the person before the key is touched. A Touch ID key asks for a
    // fingerprint only; a password key asks for the Mac password (the sheet
    // may offer Touch ID first, and the key then still wants the password).
    // The key below gets this same context, so its own access control is
    // met by the approval just given and no second sheet shows for it.
    let policy: LAPolicy = allowPassword == 0 ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
    let asked = Asked()
    let done = DispatchSemaphore(value: 0)
    ctx.evaluatePolicy(policy, localizedReason: String(cString: reason)) { ok, e in
        asked.ok = ok
        asked.error = e
        done.signal()
    }
    done.wait()
    guard asked.ok else {
        if finish(token) {
            err.pointee = cstr("withdrawn")
            return 5
        }
        let ns = asked.error as NSError?
        if let ns = ns, ns.domain == LAErrorDomain,
           ns.code == LAError.invalidContext.rawValue || ns.code == LAError.appCancel.rawValue {
            err.pointee = cstr("withdrawn")
            return 5
        }
        if noBiometry(asked.error) {
            err.pointee = cstr(ns?.localizedDescription ?? "Touch ID not available")
            return 7
        }
        // Cancel, "Use Password…" on a Touch ID key, a system cancel, a
        // lockout and anything else: not approved.
        err.pointee = cstr(ns?.localizedDescription ?? "not approved")
        return 3
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: handle, count: handleLen),
            authenticationContext: ctx
        )
        let pk = try P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peer, count: peerLen))
        let secret = try key.sharedSecretFromKeyAgreement(with: pk)
        if finish(token) {
            err.pointee = cstr("withdrawn")
            return 5
        }
        var n = 0
        secret.withUnsafeBytes { raw in
            n = raw.count
            if n == 32 {
                raw.copyBytes(to: UnsafeMutableRawBufferPointer(start: out, count: 32))
            }
        }
        if n != 32 {
            err.pointee = cstr("agree: shared secret is not 32 bytes")
            return 1
        }
        return 0
    } catch let e as LAError {
        if finish(token) {
            err.pointee = cstr("withdrawn")
            return 5
        }
        if e.code == .invalidContext {
            err.pointee = cstr("withdrawn")
            return 5
        }
        if noBiometry(e) {
            err.pointee = cstr(e.localizedDescription)
            return 7
        }
        err.pointee = cstr(e.localizedDescription)
        return 3
    } catch {
        if finish(token) {
            err.pointee = cstr("withdrawn")
            return 5
        }
        if isInvalidated(error) {
            err.pointee = cstr("key invalidated: Touch ID fingerprints changed")
            return 4
        }
        err.pointee = cstr("agree: \(error)")
        return 3
    }
}

// cv_auth_capabilities reports what this Mac can do, without any prompt.
// out[0] secure enclave available (0/1)
// out[1] biometry type: 0 none, 1 touchID, 2 faceID, 3 opticID, 4 unknown
// out[2] canEvaluate biometrics: 0 ok, else a category (see below)
// out[3] canEvaluate deviceOwnerAuthentication: 0 ok, else a category
// Categories are named here from LAError.Code, not by raw number, and match
// the la* constants in capabilities.go:
//   1 other, 2 biometry not available, 3 not enrolled, 4 lockout,
//   5 disconnected, 6 passcode not set
@_cdecl("cv_auth_capabilities")
public func cv_auth_capabilities(_ out: UnsafeMutablePointer<Int32>) {
    out[0] = SecureEnclave.isAvailable ? 1 : 0
    let bio = LAContext()
    var e1: NSError?
    let okBio = bio.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &e1)
    switch bio.biometryType {
    case .touchID: out[1] = 1
    case .faceID: out[1] = 2
    case .opticID: out[1] = 3
    case .none: out[1] = 0
    @unknown default: out[1] = 4
    }
    out[2] = okBio ? 0 : category(e1)
    let any = LAContext()
    var e2: NSError?
    let okAny = any.canEvaluatePolicy(.deviceOwnerAuthentication, error: &e2)
    out[3] = okAny ? 0 : category(e2)
}

private func category(_ e: NSError?) -> Int32 {
    guard let e = e, e.domain == LAErrorDomain, let code = LAError.Code(rawValue: e.code) else { return 1 }
    switch code {
    case .biometryNotAvailable: return 2
    case .biometryNotEnrolled: return 3
    case .biometryLockout: return 4
    case .biometryDisconnected: return 5
    case .passcodeNotSet: return 6
    default: return 1
    }
}
