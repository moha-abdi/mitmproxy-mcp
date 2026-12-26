# Changelog

## 0.2.0

Runs on current versions of mitmproxy (12.3) and the MCP SDK (2.x), and clients can connect at any time, whether or not mitmproxy is running.

### Upgrading from 0.1

1. **Update the packages.** Python 3.12 and mitmproxy 12.3 are the minimum now. Quit mitmproxy, and in your clone:

   ```bash
   git pull
   source .venv/bin/activate
   uv pip install -e .
   mitmproxy-mcp install-shims
   ```

   If your environment has an older Python, create it again first: `uv venv --clear --python 3.13`.

   Your `config.yaml` can stay as it is. You can delete `mcp_transport: sse` and `mcp_port: 9011`, which are the defaults now. A clone is no longer needed. If you [install without one](README.md#installation), replace its path in `config.yaml` with the one that `mitmproxy-mcp addon-path` prints.

2. **Let your client run `mitmproxy-mcp connect`** instead of `npx supergateway` or a URL. Remove the old entry first, also from the settings of your projects: `claude mcp remove mitmproxy`, or delete it from `opencode.json`. [The README](README.md#3-connect-your-ai-client) has the new configuration for each client. The old way still works, but the client reports a broken server whenever it starts before mitmproxy, or when `npx` is slow.

3. **`mcp_transport: tcp` is gone.** Use `http`, which is the default now. The default was `stdio`, so set that if an MCP client starts your mitmdump.

### Connecting

- Added `mitmproxy-mcp connect`, an MCP server on stdio that finds your mitmproxy by itself. It answers the client when mitmproxy isn't running yet, survives restarts, and works for any number of clients and mitmproxies at once. With more than one mitmproxy, the tools `list_instances` and `select_instance` choose between them.
- Added Streamable HTTP, the transport that current clients use, at `/mcp`. `/sse` still works.
- A second mitmproxy uses the next free MCP port. Before, it quit because port 9011 was taken.
- Fixed that mitmproxy quit when the script was reloaded, that the MCP server stopped when you pressed Ctrl+C in the console and then chose not to quit, and that the default transport took key presses away from the console.
- Added `mitmproxy-mcp status`, which shows the running mitmproxies, and `mitmproxy-mcp addon-path`. The installed package now contains the script to load.
- `install-shims` no longer deletes other commands with the same names. With `--force` it keeps them as backups.

### Reading traffic

- The tools use mitmproxy's own list of flows, so they see what you see, including flows that you loaded from a file. `mcp_max_flows` only matters for `mitmdump`.
- Added `get_flow_messages` for WebSocket, TCP and UDP. DNS flows and HTTP trailers are shown too.
- Long bodies can be read in parts, and as base64. Protobuf, gRPC and MessagePack are decoded, and text in other charsets than UTF-8 is readable. In a form with an upload, the size of the file is shown instead of its data.
- `search_flows` can search bodies, and says where it found the pattern. A pattern that takes too long is stopped after about 5 seconds instead of freezing the proxy.
- URLs show the host name instead of the IP address in transparent, WireGuard, local and SOCKS modes.
- Repeated headers, such as `Set-Cookie`, are lists. They used to be joined with commas, which broke cookies.
- Flows say whether they are complete, in progress, paused or failed, and why they failed. Durations are right, and times have a time zone.
- `export_flows` saves exports over 50 kB to a file and returns its path. Exports no longer lose binary bodies, cookies, and repeated parameters.
- `get_flows` and `search_flows` return 50 flows at a time by default. It was 100.
- Calls that fail, such as those with an unknown flow ID, are now reported to the client as errors.

### Sending requests

- Requests go through mitmproxy instead of a separate HTTP client. HTTP/2 and HTTP/3, upstream proxies, client certificates, your options and your other scripts now apply. Certificates of servers are checked, unless `ssl_insecure` is on.
- `modify_and_send` keeps everything that you don't change as it was captured, including the Host header, repeated headers, unusual paths and compressed bodies.
- `replay_request` waits for the whole response, and reports a failure as one. A request that timed out is no longer sent later.
- Requests from a browser's HAR file can be sent, also those that used HTTP/2.
- Added `timeout`, `body_limit` and `body_encoding`. A header can have a list of values, which repeats it.

### Intercepting

- Interception works in `mitmdump`. Before, the filter was accepted, but nothing was paused.
- `set_intercept_filter` says how mitmproxy understood the filter. It refuses filters that mitmproxy accepts but reads in another way, such as those with `and`, `or` or `&&`, which never match.
- `resume_flow` can change the paused request, response or message.
- `drop_flow` closes the client's connection, so that it no longer waits.
- `resume_flow` and `resume_all` report when a client has given up in the meantime.
- Paused flows are never forgotten. `clear_flows` leaves them alone, and also flows that are still in progress, so that you can see how they end.

### Safety

- `set_option` only changes options that are known to be harmless. Before, it changed everything except five options. `mcp_settable_options` adds to the list.
- The MCP server refuses requests from websites, and requests that come through the proxy.
- `mcp_redact` recognizes many more credentials, applies to every tool, and keeps JSON valid.
- A mistake in `mcp_redact_patterns` is reported with what is wrong.
