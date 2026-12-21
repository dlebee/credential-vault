// Touch ID for credential-vault. Linked into the Go process as a static
// library (see apps/macos/native/Makefile). Biometry only: no passcode
// fallback. The reason string is shown unchanged.
//
// Return codes match codes.go:
//   0 approved, 1 unavailable, 2 user cancel, 3 system cancel,
//   4 app cancel, 5 lockout, 6 withdrawn, 7 failed, 8 error.

import Foundation
import LocalAuthentication

private func cstr(_ s: String) -> UnsafeMutablePointer<CChar> { strdup(s) }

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

@_cdecl("cv_biometric_cancel")
public func cv_biometric_cancel(_ token: Int64) {
    pendingLock.lock()
    let ctx = pending[token]
    if token != 0 { withdrawn.insert(token) }
    pendingLock.unlock()
    ctx?.invalidate()
}

private func mapLA(_ error: Error?) -> Int32 {
    guard let error = error else { return 8 }
    let ns = error as NSError
    if ns.domain == LAErrorDomain {
        switch ns.code {
        case LAError.userCancel.rawValue:
            return 2
        case LAError.systemCancel.rawValue:
            return 3
        case LAError.appCancel.rawValue:
            return 4
        case LAError.biometryLockout.rawValue:
            return 5
        case LAError.biometryNotAvailable.rawValue,
             LAError.biometryNotEnrolled.rawValue,
             LAError.biometryNotPaired.rawValue:
            return 1
        case LAError.authenticationFailed.rawValue,
             LAError.userFallback.rawValue:
            return 7
        case LAError.invalidContext.rawValue:
            return 6
        default:
            return 8
        }
    }
    return 8
}

private func mapCanEvaluate(_ error: NSError?) -> Int32 {
    guard let error = error else { return 1 }
    if error.domain == LAErrorDomain {
        switch error.code {
        case LAError.biometryLockout.rawValue:
            return 5
        case LAError.biometryNotAvailable.rawValue,
             LAError.biometryNotEnrolled.rawValue,
             LAError.biometryNotPaired.rawValue,
             LAError.passcodeNotSet.rawValue:
            return 1
        default:
            return 1
        }
    }
    return 1
}

// Biometric-only check. Reuse of an earlier touch is off. The reason is
// the exact dialog text.
@_cdecl("cv_biometric_evaluate")
public func cv_biometric_evaluate(
    _ reason: UnsafePointer<CChar>,
    _ allowPassword: Int32,
    _ token: Int64,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let policy: LAPolicy = allowPassword == 0 ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
    let text = String(cString: reason)
    let ctx = LAContext()
    ctx.localizedReason = text
    // Biometrics only: hide the fallback button. With the Mac password
    // allowed, keep the system's own button and behaviour: a custom title
    // could turn the click into a userFallback error instead of a password
    // field (not yet tested on real hardware either way).
    if allowPassword == 0 {
        ctx.localizedFallbackTitle = ""
    }
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    ctx.localizedCancelTitle = "Cancel"

    var canErr: NSError?
    guard ctx.canEvaluatePolicy(policy, error: &canErr) else {
        err.pointee = cstr(canErr?.localizedDescription ?? "biometry unavailable")
        return mapCanEvaluate(canErr)
    }
    guard register(token, ctx) else {
        _ = finish(token)
        err.pointee = cstr("withdrawn")
        return 6
    }

    let done = DispatchSemaphore(value: 0)
    var ok = false
    var evalErr: Error?
    ctx.evaluatePolicy(policy, localizedReason: text) { success, e in
        ok = success
        evalErr = e
        done.signal()
    }
    done.wait()
    if finish(token) {
        err.pointee = cstr("withdrawn")
        return 6
    }
    if ok { return 0 }
    let code = mapLA(evalErr)
    err.pointee = cstr(evalErr?.localizedDescription ?? "not approved")
    return code
}

// Prompt-free check: can Touch ID be used now? 0 available, 1 no sensor /
// none paired / none enrolled, 5 locked out, 8 anything else (unknown).
@_cdecl("cv_biometric_available")
public func cv_biometric_available() -> Int32 {
    var canErr: NSError?
    if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &canErr) {
        return 0
    }
    guard let e = canErr, e.domain == LAErrorDomain else { return 8 }
    switch e.code {
    case LAError.biometryNotAvailable.rawValue,
         LAError.biometryNotEnrolled.rawValue,
         LAError.biometryNotPaired.rawValue:
        return 1
    case LAError.biometryLockout.rawValue:
        return 5
    default:
        return 8
    }
}
