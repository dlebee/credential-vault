# Testing a security key (real hardware)

For anyone with a YubiKey or another FIDO2 key (it must support `hmac-secret`:
YubiKey 5 series, Security Key by Yubico, and most current keys do). Use a Mac
with this build installed. Takes about 15 minutes. Use a **spare** key, or at
least one you can reset: step 4 sets a PIN and step 5 gets it wrong on purpose.

Write down for each step: pass / fail, what you saw, and anything odd (a
prompt that never went away, a wrong message, a crash).

0. **Setup.** Key not plugged in. Open the app, Settings, Unlock methods. The
   Security key row can be added all the same. Adding it waits at "Plug in your
   security key" and goes on by itself when you plug the key in.
1. **Enroll.** Add a security key and name it. Expect **two taps** (the key
   blinks): one to register it, one to seal the unlock with it, and Touch ID or
   your current method once in between. A PIN is asked **once**. Expected: it
   appears as a method, with the name you gave.
2. **Unlock.** Lock a vault, then unlock it with the key as the way in
   (Use another method if Touch ID is the default). Touch the key.
   Expected: the vault opens after **one tap** (and the PIN if the key has one).
3. **Wrong key.** Plug in a different key (if you have one) and try to unlock.
   Expected: it does not open, with a clear message, and no crash.
4. **PIN.** Set a PIN on the key (with the key's own tool), then enroll it
   again and unlock. Expected: the app asks for the PIN, then for the touch.
5. **Wrong PIN.** Unlock with a wrong PIN once. Expected: refused, and the
   message says how many tries are left. Then the right PIN works. Do not
   go to zero tries unless you are ready to reset the key.
6. **Unplugged key.** Unplug the key and try to unlock with it.
   Expected: a clear "no key" message, not a hang. Plug it back in; unlock works.
7. **Cancel.** Start an unlock and cancel the app's prompt without touching the
   key. Expected: the prompt closes and the vault stays locked. Then start one
   and let it wait about a minute: it should time out with a message.
8. **Set as default.** Make the key the default unlock method. Lock and unlock:
   the key is offered first. Switch the default back to Touch ID.
9. **Remove.** Remove the key from Unlock methods. Expected: it is gone, and
   unlocking with it is no longer offered. Make sure Touch ID or the recovery
   code still works first.
10. **Backups.** After the first key the app offers a backup key (any one key opens
    your vaults; up to three keys). Add a second key and unlock with each alone.
    Try Back in the middle of an add: nothing should change.
11. **MCP.** With the key as the default, ask for an unlock from the MCP
    (an assistant tool): the approval and touch should happen on the Mac.

Report results with the macOS version, the key model and firmware, and whether
a hub was involved.
