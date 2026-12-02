# Proton Mail MCP

A local, read-only MCP server for Proton Mail Free on macOS and Linux. The app uses Proton's Go API library for sign-in and OpenPGP, and exposes three tools for listing headers, searching subjects, and reading message text. This is an unofficial client.

## Build and run

Install a patched Go release that satisfies the version in `go.mod`. Build from a commit you have reviewed.

```sh
go build -trimpath -o protonmail-free-mcp .
./protonmail-free-mcp start
```

Enter your Proton account email and password in the local terminal. If prompted for two-factor authentication, use a current six-digit authenticator code. Once signed in, the connector prints a socket path and goes into the background. You can close the terminal window. To stop it, run the `kill -TERM` command printed at startup.

Background sessions have no app timeout by default. For a timed session, set `-session` to a duration from `1m` to `8h`. The `serve` command runs in the foreground and defaults to one hour. Use `serve -session 0` for a foreground session without a timeout. Proton can still revoke a session, and restarting the process requires signing in again. To grant access to all mail, explicitly add `-folder all`.

Configure your MCP client to run the following command using the actual socket path printed by `serve`.

```sh
/path/to/protonmail-free-mcp connect /tmp/pm-mcp-EXAMPLE/mail.sock
```

For ChatGPT, configure [OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) to run that same command as a local stdio server. Associate the tunnel with the intended workspace and limit who can use it. Add it as a custom MCP server via the **Tunnel** connection method. Every new sign-in produces a new socket path. Update the tunnel profile before restarting its client. Only enable a tunnel in an OpenAI workspace you trust with the resulting mail.

## Security boundaries

- The app asks for your real Proton password at a local terminal. Proton's library uses Secure Remote Password authentication. The app keeps its session and unlocked address keys in memory and tries to revoke the Proton session when it exits normally. After an interrupted shutdown, review active sessions in your Proton account if you need to revoke it.
- The connector listens on an owner-only Unix socket. The same local OS user and administrators are inside the trust boundary. Forwarding the socket grants access to the enabled mailbox tools.
- The Proton transport permits only the HTTPS mail origin and the API calls needed for authentication, session management, and reading mail. It bypasses environment-configured HTTP proxies.
- The default scope is Inbox. Reads require a message ID returned by the same connection and check the folder again before decrypting. The connector returns subject lines, sender addresses, timestamps, unread status, and bounded plain text. Attachments and unsupported MIME bodies are excluded.
- Decrypted mail is provided in readable form to the connected MCP host. Email can contain social engineering and prompt injection even after HTML is converted to text. This project does not independently audit its dependencies or offer a guarantee against compromise.

## Verify

```sh
go test -race ./...
go vet ./...
```

The tests use synthetic mail. Use an account with non-sensitive messages for the first live sign-in test.
