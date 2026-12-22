// Platform passkey with the WebAuthn PRF extension for credential-vault.
// Register creates a passkey; Assert returns PRF output for one or two
// salts. The system sheet is ASAuthorizationController (iCloud Keychain
// passkeys, and "iPhone, iPad or Android device" through QR and Bluetooth).
// It needs a build signed with the associated-domains entitlement and a
// Developer ID provisioning profile; without them Available reports
// unavailable and nothing is shown. The sheet shows the relying party, not
// our reason text.
//
// Go calls from a worker thread: the controller runs on the main thread and
// the call waits on a semaphore. PRF bytes are copied into the caller's
// buffer and are never logged or printed here.
//
// Return codes match codes.go:
//   0 ok, 1 error, 3 not approved, 5 withdrawn, 6 unavailable, 7 no PRF.

import AppKit
import AuthenticationServices
import Foundation
import Security

private func cstr(_ s: String) -> UnsafeMutablePointer<CChar> { strdup(s) }

private let lock = NSLock()
private var live: [Int64: ASAuthorizationController] = [:]
private var withdrawn: Set<Int64> = []

@_cdecl("cv_passkey_cancel")
public func cv_passkey_cancel(_ token: Int64) {
    lock.lock()
    if token != 0 { withdrawn.insert(token) }
    let c = live[token]
    lock.unlock()
    DispatchQueue.main.async { c?.cancel() }
}

// The entitlement check is the whole availability test: a build without the
// associated-domains entitlement is refused by the system with "no
// application identifier" (error 1004) before any sheet.
@_cdecl("cv_passkey_available")
public func cv_passkey_available(_ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32 {
    guard #available(macOS 15.0, *) else {
        err.pointee = cstr("passkeys with PRF need macOS 15 or later")
        return 6
    }
    guard let task = SecTaskCreateFromSelf(nil),
          let v = SecTaskCopyValueForEntitlement(task, "com.apple.developer.associated-domains" as CFString, nil),
          let domains = v as? [String],
          domains.contains(where: { $0.hasPrefix("webcredentials:") })
    else {
        err.pointee = cstr("this build has no webcredentials associated domain")
        return 6
    }
    return 0
}

private final class Run: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    let sem = DispatchSemaphore(value: 0)
    var code: Int32 = 1
    var detail = ""
    var credentialID = Data()
    var prfSupported = false
    var first: Data?
    var second: Data?

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        NSApp.keyWindow ?? NSApp.mainWindow ?? NSApp.windows.first ?? NSWindow()
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization a: ASAuthorization) {
        // Register and assert refuse to start on older systems.
        guard #available(macOS 15.0, *) else {
            code = 6
            detail = "macOS 15 or later"
            sem.signal()
            return
        }
        if let r = a.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration {
            credentialID = r.credentialID
            prfSupported = r.prf?.isSupported ?? false
            code = 0
        } else if let r = a.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
            credentialID = r.credentialID
            if let p = r.prf {
                first = p.first.withUnsafeBytes { Data($0) }
                second = p.second.map { k in k.withUnsafeBytes { Data($0) } }
                code = 0
            } else {
                code = 7
                detail = "no PRF output"
            }
        } else {
            detail = "unexpected credential type"
        }
        sem.signal()
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let ns = error as NSError
        if ns.domain == ASAuthorizationError.errorDomain, ns.code == ASAuthorizationError.canceled.rawValue {
            code = 3
            detail = "cancelled"
        } else if ns.localizedDescription.lowercased().contains("application identifier") {
            code = 6
            detail = "this build has no application identifier (associated-domains entitlement and profile)"
        } else {
            code = 1
            detail = "\(ns.domain) \(ns.code)"
        }
        sem.signal()
    }
}

private func perform(_ token: Int64, _ make: @escaping (Run) -> ASAuthorizationRequest) -> Run {
    let run = Run()
    lock.lock()
    let gone = withdrawn.contains(token)
    lock.unlock()
    if gone { run.code = 5; run.detail = "withdrawn"; return run }
    // The sheet runs on the main thread and this call waits for it: from the
    // main thread that would wait forever.
    if Thread.isMainThread { run.code = 1; run.detail = "called from the main thread"; return run }
    DispatchQueue.main.async {
        let c = ASAuthorizationController(authorizationRequests: [make(run)])
        c.delegate = run
        c.presentationContextProvider = run
        // A cancel that arrived while this block was queued found no
        // controller to cancel: check again here, or the sheet would appear
        // with nobody to dismiss it.
        lock.lock()
        if withdrawn.contains(token) {
            lock.unlock()
            run.code = 5; run.detail = "withdrawn"
            run.sem.signal()
            return
        }
        live[token] = c
        lock.unlock()
        c.performRequests()
    }
    run.sem.wait()
    lock.lock()
    live.removeValue(forKey: token)
    let w = withdrawn.remove(token) != nil
    lock.unlock()
    if w && run.code != 0 { run.code = 5; run.detail = "withdrawn" }
    return run
}

@_cdecl("cv_passkey_register")
public func cv_passkey_register(
    _ rp: UnsafePointer<CChar>, _ name: UnsafePointer<CChar>, _ token: Int64,
    _ id: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ idLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    guard #available(macOS 15.0, *) else { err.pointee = cstr("macOS 15 or later"); return 6 }
    let rpID = String(cString: rp), user = String(cString: name)
    var challenge = Data(count: 32)
    _ = challenge.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
    let run = perform(token) { _ in
        let p = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
        var uid = Data(count: 16)
        _ = uid.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        let r = p.createCredentialRegistrationRequest(challenge: challenge, name: user, userID: uid)
        r.prf = .checkForSupport
        return r
    }
    if run.code == 0 && !run.prfSupported { run.code = 7; run.detail = "this passkey provider has no PRF" }
    if run.code != 0 { err.pointee = cstr(run.detail); return run.code }
    let n = run.credentialID.count
    let p = malloc(max(n, 1))!.assumingMemoryBound(to: UInt8.self)
    run.credentialID.copyBytes(to: p, count: n)
    id.pointee = p
    idLen.pointee = n
    return 0
}

@_cdecl("cv_passkey_assert")
public func cv_passkey_assert(
    _ rp: UnsafePointer<CChar>, _ id: UnsafePointer<UInt8>, _ idLen: Int,
    _ salt1: UnsafePointer<UInt8>, _ salt1Len: Int,
    _ salt2: UnsafePointer<UInt8>?, _ salt2Len: Int,
    _ token: Int64,
    _ out1: UnsafeMutablePointer<UInt8>, _ out2: UnsafeMutablePointer<UInt8>?,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    guard #available(macOS 15.0, *) else { err.pointee = cstr("macOS 15 or later"); return 6 }
    let rpID = String(cString: rp)
    let cred = Data(bytes: id, count: idLen)
    let s1 = Data(bytes: salt1, count: salt1Len)
    let s2 = salt2.map { Data(bytes: $0, count: salt2Len) }
    var challenge = Data(count: 32)
    _ = challenge.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
    let run = perform(token) { _ in
        let p = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
        let r = p.createCredentialAssertionRequest(challenge: challenge)
        r.allowedCredentials = [ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: cred)]
        r.prf = .inputValues(.init(saltInput1: s1, saltInput2: s2))
        return r
    }
    if run.code == 0 {
        guard run.credentialID == cred else { err.pointee = cstr("another credential answered"); return 7 }
        guard let f = run.first, f.count == 32 else { err.pointee = cstr("no PRF output"); return 7 }
        f.copyBytes(to: out1, count: 32)
        if s2 != nil {
            guard let o = out2, let s = run.second, s.count == 32 else { err.pointee = cstr("no second PRF output"); return 7 }
            s.copyBytes(to: o, count: 32)
        }
        return 0
    }
    err.pointee = cstr(run.detail)
    return run.code
}
