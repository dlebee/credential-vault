# wasm

DigitalOcean `plugin.wasm`. Exports `start`, `stop`, `ui`, and `merge`. Host calls: `daemon`, `askSecret`, `audit`, `log`.

The token prompt is `askSecret` (`cli` / `secret`). Slow clicks return a progress tree; a daemon `notify` redraws the finished view. The view never includes the token.

See `../README.md` for screen states.
