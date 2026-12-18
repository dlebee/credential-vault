// The only native code in credential-vault. It is linked into the cv binary
// (Swift static library, called from Go through cgo), so the Touch ID result
// never leaves the cv process.
//
// Two functions:
//   cv_enclave_create -> a Secure Enclave P-256 key-agreement key that only
//                        Touch ID (current enrollment, no passcode fallback)
//                        can use. Returns its opaque handle and public key.
//   cv_enclave_agree  -> after a Touch ID prompt showing <reason>, ECDH with
//                        a peer public key, written into a 32-byte buffer the
//                        caller owns. All other crypto is done in Go.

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

@_cdecl("cv_enclave_agree")
public func cv_enclave_agree(
    _ handle: UnsafePointer<UInt8>, _ handleLen: Int,
    _ peer: UnsafePointer<UInt8>, _ peerLen: Int,
    _ reason: UnsafePointer<CChar>,
    _ out: UnsafeMutablePointer<UInt8>, // 32 bytes
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let ctx = LAContext()
    ctx.localizedReason = String(cString: reason)
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: handle, count: handleLen), authenticationContext: ctx)
        let pk = try P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peer, count: peerLen))
        let secret = try key.sharedSecretFromKeyAgreement(with: pk)
        secret.withUnsafeBytes { raw in
            guard raw.count == 32 else { return }
            raw.copyBytes(to: UnsafeMutableRawBufferPointer(start: out, count: 32))
        }
        return 0
    } catch let e as LAError {
        err.pointee = cstr(e.localizedDescription); return 3
    } catch {
        let ns = error as NSError
        if ns.domain == "CryptoTokenKit" && ns.code == -3 {
            err.pointee = cstr("key invalidated: Touch ID fingerprints changed"); return 4
        }
        err.pointee = cstr("agree: \(error)"); return 3
    }
}
