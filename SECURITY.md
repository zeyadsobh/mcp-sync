# Security

## Reporting a problem

Please don't open a public issue for a security bug. Report it privately through [GitHub's vulnerability reporting](https://github.com/zeyadsobh/mcp-sync/security/advisories/new) instead.

It helps if you include the version or commit you tested, what goes wrong and what an attacker could do with it, and steps to reproduce if you have them.

I'll reply within a few days. Once a fix is out I'll publish an advisory and credit you, unless you'd rather not be named.

Only the latest version on `main` gets fixes.

## What counts

mcp-sync handles credentials, so I treat these as security bugs:

- a secret value written in plain text to `manifest.toml`, `.mcp-sync-state.json`, the log, or terminal output;
- a file that can contain secrets being written without the owner-only permissions described in the README;
- a secret reaching a client that doesn't reference it;
- the daemon starting or stopping a process that isn't mcp-sync;
- the opt-in `secrets.json` file being readable by anyone but its owner.
