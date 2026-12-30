# prompt fake

Scripted secure prompt for tests. Built only with `-tags fakes`.

```go
p := prompt.New()
p.Script(prompt.Answer{Value: []byte("s3cret")}, prompt.Answer{Cancel: true})
got, err := p.AskSecret(ctx, prompt.Request{Vault: "prod", Plugin: "Hello", Reason: "token", Label: "token"})
shown := p.Requests()

err = p.ShowRecoveryCode(ctx, []byte("AAAA-BBBB"))
p.ScriptRecovery(prompt.Answer{Value: []byte("AAAA-BBBB")})
code, err := p.AskRecoveryCode(ctx)
err = p.CheckRecoveryCode(ctx, []byte("AAAA-BBBB"))
p.ScriptCheck(prompt.CheckAnswer{Mismatch: true}, prompt.CheckAnswer{Cancel: true})
err = p.ShowPairingCode(ctx, "Cursor", []byte("cvp_…"))
p.SetPairingCancel(true)
shown := p.ShownPairingCodes()
```

An empty AskSecret or AskRecoveryCode script returns `prompt.ErrCancelled`. `Requests` records every secret dialog. `ShownCodes` records every recovery code that was shown. `LastReturned` is the slice last handed out by AskSecret, so a test can check the engine zeroed it. `LastAsked` is the same for AskRecoveryCode.

ShowRecoveryCode confirms by default so setup tests keep working. `SetShowCancel(true)` makes it return `ErrCancelled`. CheckRecoveryCode matches by default. `ScriptCheck` queues mismatch or cancel.

ShowPairingCode confirms by default and records the code. `SetPairingCancel(true)` makes it return `ErrCancelled`. `ShownPairingCodes` returns copies of every pairing code that was shown.

`Answer{Choose: true}` presses AskSecret's Choose button. `ScriptPick` queues what `Pick` chooses, by a row's name; an empty script cancels. `PickRequests` records every list.

## Decisions

- The default secret answer is cancel, so a test that forgets to script fails closed.
- The returned slice is a copy. The engine wipes that copy after writing the pipe. `LastReturned` is the same slice.
- ShowRecoveryCode confirms unless a test asks it to cancel, because setup always shows the recovery code.
- CheckRecoveryCode matches unless a test scripts mismatch or cancel.
- ShowPairingCode confirms unless a test asks it to cancel, so pairing tests can read the shown code.

## Open issues

- The fake does not draw a window. Headless tests script the answer.
