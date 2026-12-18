// The only native code in credential-vault. It is linked into the cv binary
// (Swift static library, called from Go through cgo), so the Touch ID result
// never leaves the cv process.
//
// Functions:
//   cv_enclave_create -> a Secure Enclave P-256 key-agreement key that only
//                        Touch ID (current enrollment, no passcode fallback)
//                        can use. Returns its opaque handle and public key.
//   cv_enclave_agree  -> after a Touch ID prompt showing <reason>, ECDH with
//                        a peer public key, written into a 32-byte buffer the
//                        caller owns. All other crypto is done in Go.
//   cv_enclave_agree_ctx -> the same, with a token: cv_enclave_cancel(token)
//                        withdraws the prompt (LAContext.invalidate) if the
//                        asker gives up or the wait times out.
//   cv_enclave_verify -> a biometric-only Touch ID check (no key, no
//                        passcode fallback) showing <reason>, for approvals
//                        that belong to no vault (pairing an MCP client).

import CryptoKit
import Foundation
import LocalAuthentication

// C ABI for Go (cgo). Return codes: 0 ok, 1 error, 3 Touch ID cancelled/failed,
// 4 key invalidated (fingerprints changed). Buffers are malloc'd; caller frees.

private func cstr(_ s: String) -> UnsafeMutablePointer<CChar> { strdup(s) }

private func copyOut(_ d: Data, _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ len: UnsafeMutablePointer<Int>) {
    let p = malloc(d.count)!.assumingMemoryBound(to: UInt8.self)
    d.copyBytes(to: p, count: d.count)
    out.pointee = p
    len.pointee = d.count
}

@_cdecl("cv_enclave_create")
public func cv_enclave_create(
    _ handle: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ handleLen: UnsafeMutablePointer<Int>,
    _ pub: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ pubLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    guard SecureEnclave.isAvailable else { err.pointee = cstr("no Secure Enclave"); return 1 }
    var cfErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                   [.privateKeyUsage, .biometryCurrentSet], &cfErr) else {
        err.pointee = cstr("access control failed"); return 1
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
        copyOut(key.dataRepresentation, handle, handleLen)
        copyOut(key.publicKey.x963Representation, pub, pubLen)
        return 0
    } catch {
        err.pointee = cstr("create: \(error)"); return 1
    }
}

// Prompts waiting for an answer, by the Go caller's token, so they can be
// withdrawn. A cancelled token is remembered until its call returns, so the
// result says "withdrawn" (5) rather than "cancelled by the user" (3).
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

@_cdecl("cv_enclave_cancel")
public func cv_enclave_cancel(_ token: Int64) {
    pendingLock.lock()
    let ctx = pending[token]
    if token != 0 { withdrawn.insert(token) }
    pendingLock.unlock()
    ctx?.invalidate()
}

@_cdecl("cv_enclave_agree")
public func cv_enclave_agree(
    _ handle: UnsafePointer<UInt8>, _ handleLen: Int,
    _ peer: UnsafePointer<UInt8>, _ peerLen: Int,
    _ reason: UnsafePointer<CChar>,
    _ out: UnsafeMutablePointer<UInt8>, // 32 bytes
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    return cv_enclave_agree_ctx(handle, handleLen, peer, peerLen, reason, 0, out, err)
}

// Return codes as cv_enclave_agree, plus 5: withdrawn with cv_enclave_cancel.
@_cdecl("cv_enclave_agree_ctx")
public func cv_enclave_agree_ctx(
    _ handle: UnsafePointer<UInt8>, _ handleLen: Int,
    _ peer: UnsafePointer<UInt8>, _ peerLen: Int,
    _ reason: UnsafePointer<CChar>,
    _ token: Int64,
    _ out: UnsafeMutablePointer<UInt8>, // 32 bytes
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let ctx = LAContext()
    ctx.localizedReason = String(cString: reason)
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    guard register(token, ctx) else { _ = finish(token); err.pointee = cstr("withdrawn"); return 5 }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: handle, count: handleLen), authenticationContext: ctx)
        let pk = try P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peer, count: peerLen))
        let secret = try key.sharedSecretFromKeyAgreement(with: pk)
        if finish(token) { err.pointee = cstr("withdrawn"); return 5 }
        secret.withUnsafeBytes { raw in
            guard raw.count == 32 else { return }
            raw.copyBytes(to: UnsafeMutableRawBufferPointer(start: out, count: 32))
        }
        return 0
    } catch let e as LAError {
        if finish(token) { err.pointee = cstr("withdrawn"); return 5 }
        err.pointee = cstr(e.localizedDescription); return 3
    } catch {
        if finish(token) { err.pointee = cstr("withdrawn"); return 5 }
        let ns = error as NSError
        if ns.domain == "CryptoTokenKit" && ns.code == -3 {
            err.pointee = cstr("key invalidated: Touch ID fingerprints changed"); return 4
        }
        err.pointee = cstr("agree: \(error)"); return 3
    }
}

// A biometric-only check with no key: Touch ID (any enrolled finger), no
// passcode fallback, no reuse of an earlier touch. 0 ok, 1 error (no Touch
// ID on this Mac), 3 not approved, 5 withdrawn.
@_cdecl("cv_enclave_verify")
public func cv_enclave_verify(
    _ reason: UnsafePointer<CChar>, _ token: Int64,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let ctx = LAContext()
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    var canErr: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &canErr) else {
        err.pointee = cstr("Touch ID isn't available: \(canErr?.localizedDescription ?? "unknown")"); return 1
    }
    guard register(token, ctx) else { _ = finish(token); err.pointee = cstr("withdrawn"); return 5 }
    let done = DispatchSemaphore(value: 0)
    var ok = false
    var why = ""
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: String(cString: reason)) { success, e in
        ok = success
        why = e?.localizedDescription ?? ""
        done.signal()
    }
    done.wait()
    if finish(token) { err.pointee = cstr("withdrawn"); return 5 }
    if ok { return 0 }
    err.pointee = cstr(why.isEmpty ? "not approved" : why); return 3
}
