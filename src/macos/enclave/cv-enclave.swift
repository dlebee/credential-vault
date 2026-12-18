// cv-enclave: the only native code in credential-vault.
//
// It does two things, and nothing else:
//   create  -> make a Secure Enclave P-256 key-agreement key that only Touch ID
//              (current enrollment, no passcode fallback) can use. Prints the
//              opaque key handle and the public key.
//   agree   -> (exit 3: Touch ID cancelled/failed; exit 4: key invalidated
//              because fingerprints changed) after a Touch ID prompt showing <reason>, do ECDH between the
//              Secure Enclave key and a peer public key, and print the shared
//              secret. All other crypto (HKDF, AES-GCM) is done in Go.
//
// Input and output are JSON on stdin/stdout. Nothing is written to disk.
// The key handle is useless on another Mac or without the enrolled finger.

import CryptoKit
import Foundation
import LocalAuthentication

struct CreateOut: Codable { let handle: String; let publicKey: String }
struct AgreeIn: Codable { let handle: String; let peerPublicKey: String; let reason: String }
struct AgreeOut: Codable { let sharedSecret: String }
struct ErrOut: Codable { let error: String }

func emit<T: Encodable>(_ v: T) {
    let data = try! JSONEncoder().encode(v)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write("\n".data(using: .utf8)!)
}

func fail(_ msg: String, code: Int32 = 1) -> Never {
    emit(ErrOut(error: msg))
    exit(code)
}

func accessControl() -> SecAccessControl {
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet],
        &err
    ) else {
        fail("access control: \(err!.takeRetainedValue())")
    }
    return ac
}

guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this Mac", code: 2) }
let args = CommandLine.arguments
guard args.count == 2 else { fail("usage: cv-enclave create|agree", code: 64) }

switch args[1] {
case "create":
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        emit(CreateOut(
            handle: key.dataRepresentation.base64EncodedString(),
            publicKey: key.publicKey.x963Representation.base64EncodedString()
        ))
    } catch {
        fail("create: \(error)")
    }

case "agree":
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard let req = try? JSONDecoder().decode(AgreeIn.self, from: input),
          let handle = Data(base64Encoded: req.handle),
          let peerRaw = Data(base64Encoded: req.peerPublicKey) else {
        fail("agree: bad input", code: 64)
    }
    let ctx = LAContext()
    ctx.localizedReason = req.reason
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: handle, authenticationContext: ctx)
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: peerRaw)
        let secret = try key.sharedSecretFromKeyAgreement(with: peer)
        let raw = secret.withUnsafeBytes { Data($0) }
        emit(AgreeOut(sharedSecret: raw.base64EncodedString()))
    } catch let e as LAError {
        fail("agree: \(e.localizedDescription)", code: 3) // cancelled or failed
    } catch {
        let ns = error as NSError
        if ns.domain == "CryptoTokenKit" && ns.code == -3 {
            // The Secure Enclave refuses the key without prompting: with
            // .biometryCurrentSet this happens once fingerprints change.
            fail("key invalidated: Touch ID fingerprints changed since this vault was created", code: 4)
        }
        fail("agree: \(error)", code: 3)
    }

default:
    fail("unknown command \(args[1])", code: 64)
}
