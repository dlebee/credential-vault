# Audit

This folder is the evidence that credential-vault does what it claims. The rules:

1. **Every claim gets a test.** A security claim in the docs is either backed by an entry here, with the commands and output that show it, or marked *untested*.
2. **Entries are dated and never rewritten.** New results go in new files. If a later test contradicts an earlier one, the later file says so and links back.
3. **Open risks are listed, not hidden.** [open-risks.md](open-risks.md) is the honest list of what is *not* defended, kept up to date.
4. **External reviews go here in full**, along with the fixes, or the reasons a finding was not fixed.

## Index

| Date | Entry | Kind |
|---|---|---|
| 2026-12-17 | [Feasibility lab](2026-12-17-feasibility-lab.md) | Lab tests before any code |
| — | [Open risks](open-risks.md) | Living list |
