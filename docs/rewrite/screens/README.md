# Approved screens (19 Dec 2026)

Copies of the design canvas "Credential Vault screens", pages "Docker style" and "Plugins".
Each `*.dc.html` is one screen at 1280 px wide. `canvas.json` gives their titles and layout.

The UI (milestone M5) is built to match these, using the design system in `../design-system/`
and the component set in `../samples/components/COMPONENTS.md`.

Decisions they show:
- The vault is the top level: the sidebar lists vaults; Plugins, Shells, Activity
  (Network and Audit), Rules and Settings are tabs inside a vault.
- Rules are never removed; every rule can be blocked, and unblocking asks for Touch ID.
- General settings (behind the gear): General, Vault buddy, Paired apps (MCP, with a
  global switch), Recovery (one sign-in for all vaults, Destroy all vaults), About.
- Plugin sources, updates and the developer folder live in the Plugin catalog.
- Each plugin draws its own screen with the component set; Git uses `tabs`.
- API tokens go through `askSecret`: a native prompt drawn by the app, the value
  written straight to the plugin's daemon in the vault.
- Vault shells turn on macOS Secure Keyboard Entry while focused.
- The ⌘K search is drawn but not part of the first version.
