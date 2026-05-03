---
"@shinzolabs/gmail-mcp": patch
---

Don't crash the entire server when the HTTP transport's port is already in use.

Previously, if `PORT` (default 3000) was already bound by another process — for example a second Claude Desktop or Claude Code session running its own gmail-mcp instance — the unhandled `'error'` event from `app.listen(PORT)` would crash the whole Node process, taking down the working stdio transport with it. Users saw "Could not attach to MCP server gmail" and lost all functionality even though stdio would have worked fine.

The fix attaches an `'error'` handler to the HTTP server. On `EADDRINUSE` (or any other listen error), we log a friendly warning to stderr and continue. The stdio transport remains fully functional. Users who actually want the HTTP transport can pick a free port via `PORT=<other-port>`.
