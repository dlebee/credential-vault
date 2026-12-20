# cli

DigitalOcean plugin daemon. It listens on `CV_CONTROL_SOCKET` and `CV_CHANNEL_SECRET_SOCKET`, keeps doctl's config in `CV_DATA_DIR`, runs `doctl`, and accepts an API token on the secret channel.

See `../README.md` for the JSON-RPC methods, the secret-channel framing, and the tests.

## Decisions

- `Runner` is the only exec path, so tests can fake it or point a fakes build at the stand-in.
- Sign-in writes `access-token` to doctl's config (`0600`) and checks it with `doctl account get`. The token is not put on argv, in env, or on a pipe to `doctl auth init`.
- A failed sign-in is kept as `signInError`. The secret channel still acknowledges receipt so `askSecret` can finish; the error is on `status`.

## Open issues

- A normal build finds `doctl` on `PATH` or at `/usr/local/lib/cv/tools/doctl`.
