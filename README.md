# mitmproxy-mcp

[![CI](https://github.com/moha-abdi/mitmproxy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/moha-abdi/mitmproxy-mcp/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Lets any MCP client analyze, intercept, and replay the HTTP/HTTPS traffic in your running [mitmproxy](https://github.com/mitmproxy/mitmproxy).

## What is this

mitmproxy-mcp is a mitmproxy addon with an [MCP](https://modelcontextprotocol.io/) server inside. You use `mitmproxy`, `mitmweb` or `mitmdump` as usual, and your AI agent gets 25 tools to read the captured traffic, send requests again with changes, and pause live traffic to edit it. The agent sees the same flows as you do, and you see what it sends.

- **Open your agent in as many places as you like.** They can all use the same mitmproxy at once. Several mitmproxies side by side work too.
- **Start things in any order.** The agent connects even when mitmproxy isn't running, and doesn't notice when you restart it.
- **Not only HTTP.** WebSocket messages, DNS, TCP and UDP can be read as well, and protobuf, gRPC and MessagePack bodies are decoded.
- **Credentials can be hidden** from the agent. This is [off by default](#privacy).

## Installation

You need Python 3.12 or newer. mitmproxy 12.3 or a later 12.x has to be in the same Python environment as this addon, so the first step installs both.

### 1. Install both together

With [uv](https://docs.astral.sh/uv/):

```bash
uv tool install --python 3.13 --with-executables-from mitmproxy \
  "git+https://github.com/moha-abdi/mitmproxy-mcp"
```

Or with [pipx](https://pipx.pypa.io/):

```bash
pipx install mitmproxy
pipx inject --include-apps mitmproxy "git+https://github.com/moha-abdi/mitmproxy-mcp"
```

pipx uses your default Python. If that is older than 3.12, add `--python python3.13` to the first command.

You now have the commands `mitmproxy`, `mitmweb`, `mitmdump` and `mitmproxy-mcp`. If you already had a mitmproxy from Homebrew, your Linux distribution or mitmproxy.org, uninstall it or make sure that the new one comes first in your `PATH`. The old one can't load the addon, because it doesn't have the packages that the addon needs.

`pip install mitmproxy-mcp` gets you a different project with the same name.

### 2. Load the addon in mitmproxy

`mitmproxy-mcp addon-path` prints the path of the script to load. Put it in `~/.mitmproxy/config.yaml`. Create the folder and the file if they aren't there. If the file already has a `scripts` list, add the path to that:

```yaml
scripts:
  - /the/path/that/was/printed/addon.py
```

Then start `mitmproxy`, `mitmweb` or `mitmdump` as usual. `mitmproxy-mcp status` shows whether it worked:

```
mitmproxy (pid 4242, addon 0.2.0)
  MCP     http://127.0.0.1:9011/mcp
  Proxy   regular at *:8080
  Folder  /home/you/project
```

To try it without changing your config: `mitmproxy -s "$(mitmproxy-mcp addon-path)"`

### 3. Connect your AI client

Clients run `mitmproxy-mcp connect`, which finds your mitmproxy by itself.

<details>
<summary><b>OpenCode</b></summary>

```bash
opencode mcp add --global mitmproxy -- mitmproxy-mcp connect
```

Or in `~/.config/opencode/opencode.json`, or `opencode.json` in your project:

```json
{
  "mcp": {
    "servers": {
      "mitmproxy": {
        "type": "local",
        "command": ["mitmproxy-mcp", "connect"]
      }
    }
  }
}
```

In OpenCode 1.x, put `mitmproxy` directly in `mcp`, without `servers`.

</details>

<details>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add --scope user mitmproxy -- mitmproxy-mcp connect
```

</details>

<details>
<summary><b>Codex</b></summary>

```bash
codex mcp add mitmproxy -- mitmproxy-mcp connect
```

Or in `~/.codex/config.toml`:

```toml
[mcp_servers.mitmproxy]
command = "mitmproxy-mcp"
args = ["connect"]
```

</details>

<details>
<summary><b>Cursor</b></summary>

In `~/.cursor/mcp.json`, or `.cursor/mcp.json` in your project:

```json
{
  "mcpServers": {
    "mitmproxy": {
      "type": "stdio",
      "command": "mitmproxy-mcp",
      "args": ["connect"]
    }
  }
}
```

</details>

<details>
<summary><b>VS Code (Copilot)</b></summary>

In `.mcp.json` in your project:

```json
{
  "mcpServers": {
    "mitmproxy": {
      "type": "stdio",
      "command": "mitmproxy-mcp",
      "args": ["connect"]
    }
  }
}
```

For all projects, use `~/.copilot/mcp-config.json` instead, and add `"tools": ["*"]` after `args`.

</details>

<details>
<summary><b>Gemini CLI</b></summary>

```bash
gemini mcp add -s user mitmproxy mitmproxy-mcp connect
```

</details>

<details>
<summary><b>Devin Desktop (formerly Windsurf)</b></summary>

In `~/.config/devin/mcp_config.json`:

```json
{
  "mcpServers": {
    "mitmproxy": {
      "command": "mitmproxy-mcp",
      "args": ["connect"]
    }
  }
}
```

</details>

<details>
<summary><b>Claude Desktop</b></summary>

In `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS, or `%APPDATA%\Claude\claude_desktop_config.json` on Windows. Use the full path of the command, which `which mitmproxy-mcp` prints (`where mitmproxy-mcp` on Windows):

```json
{
  "mcpServers": {
    "mitmproxy": {
      "command": "/full/path/to/mitmproxy-mcp",
      "args": ["connect"]
    }
  }
}
```

Quit Claude Desktop completely and start it again.

</details>

<details>
<summary><b>Other clients, and connecting by URL</b></summary>

Any client that can start an MCP server on stdio can run `mitmproxy-mcp connect`.

Clients that connect to a URL can use `http://127.0.0.1:9011/mcp` (Streamable HTTP), or `http://127.0.0.1:9011/sse` if they only know the older SSE transport. A URL only works while mitmproxy is running, and only for the mitmproxy that has this port.

A client can also start a proxy of its own. Have it run this, with the path that `mitmproxy-mcp addon-path` prints and a port that is free:

```bash
mitmdump -q -p 8082 -s /the/path/that/was/printed/addon.py --set mcp_transport=stdio
```

</details>

## Several mitmproxies at once

Start the second one with another proxy port, such as `mitmproxy -p 8082`. A second `mitmweb` also needs another port for its web page: `mitmweb -p 8082 --web-port 8083`. Every mitmproxy gets an MCP port of its own: 9011, or the next free one. When more than one is running, the agent uses the one that was started in the same folder as the agent. If that doesn't settle it, the agent sees a list of them with `list_instances` and picks one with `select_instance`. Before its tools go on with another mitmproxy than before, the agent is told.

To tie a client to one mitmproxy, give that mitmproxy a fixed `mcp_port`, such as 9100, and have the client run `mitmproxy-mcp connect --port 9100`. It then uses no other one.

## Tools

### Flow tools (13)

| Tool | Description |
|------|-------------|
| `get_flows` | List captured flows, newest first, with pagination and filters |
| `get_flow_by_id` | Get everything about one flow |
| `search_flows` | Search URLs, headers and, if asked, bodies with a regex |
| `get_flow_request` | Get a request, or a part of a long request body |
| `get_flow_response` | Get a response, or a part of a long response body |
| `get_flow_messages` | Read the messages of a WebSocket, TCP or UDP flow |
| `mark_flow` | Mark a flow, as in mitmproxy's UI |
| `unmark_flow` | Remove the mark |
| `focus_flow` | Move the focus in the `mitmproxy` console to a flow |
| `focus_flow_index` | Move the focus to a position in the list |
| `clear_flows` | Clear all flows that are over. Paused ones and those in progress stay |
| `get_flow_count` | Count captured flows |
| `export_flows` | Export flows to HAR. Large exports are saved to a file |

### Replay tools (4)

| Tool | Description |
|------|-------------|
| `replay_request` | Send a captured request again. The new response replaces the captured one |
| `send_request` | Send a new request |
| `modify_and_send` | Send a copy of a captured request with changes |
| `duplicate_flow` | Copy a flow without sending it |

Requests go through mitmproxy itself, so its options, your other scripts, client certificates and upstream proxies apply to them.

### Intercept tools (5)

| Tool | Description |
|------|-------------|
| `set_intercept_filter` | Pause traffic that matches a [filter](https://docs.mitmproxy.org/stable/concepts/filters/), such as `~q & ~u example.com` |
| `get_intercepted_flows` | List paused flows |
| `resume_flow` | Let a paused flow continue, with changes if needed |
| `resume_all` | Let all paused flows continue |
| `drop_flow` | Drop a paused flow |

### Config tools (3)

| Tool | Description |
|------|-------------|
| `get_options` | Read mitmproxy options. Passwords are hidden |
| `set_option` | Change an option. Only harmless ones are allowed, see [Security](#security) |
| `get_status` | Version, listen addresses, number of flows, and more |

### Instance tools (2)

These come from `mitmproxy-mcp connect`, so clients that connect by URL don't have them.

| Tool | Description |
|------|-------------|
| `list_instances` | List the running mitmproxies |
| `select_instance` | Choose which one the other tools use |

## Options

Set these in `~/.mitmproxy/config.yaml`, or with `--set` on the command line, such as `--set mcp_port=9100`. If an option is in both, the file counts.

| Option | Default | Description |
|--------|---------|-------------|
| `mcp_transport` | `http` | `http`, or `stdio` when an MCP client starts mitmdump. `sse` is the old name for `http` |
| `mcp_port` | `9011` | Port of the MCP server. If it is taken, the next free port is used |
| `mcp_max_flows` | `1000` | How many flows `mitmdump` keeps for the tools (oldest are dropped first). `mitmproxy` and `mitmweb` keep all |
| `mcp_redact` | `false` | Hide credentials from the agent, see [Privacy](#privacy) |
| `mcp_redact_patterns` | _(empty)_ | More to hide, as a JSON array of regular expressions (requires `mcp_redact: true`) |
| `mcp_view_sync_actions` | `all` | Which actions of the agent change mitmproxy's flow list: `all`, `none`, `replay`, `clear`, or `replay,clear` |
| `mcp_settable_options` | _(empty)_ | A list of more mitmproxy options that the agent may change, such as `map_remote` |

Without `replay` in `mcp_view_sync_actions`, requests that the agent sends don't appear in mitmproxy's flow list, and `replay_request` keeps the original flow as it was. Without `clear`, `clear_flows` clears the flows for the agent only.

## Privacy

What the agent reads is sent to its model, which usually runs on somebody else's servers. By default that is the traffic as it was captured, with all cookies, tokens and passwords in it. To hide those:

```yaml
# ~/.mitmproxy/config.yaml
mcp_redact: true
```

This replaces the values of these with `[REDACTED]`, in URLs, headers, bodies, WebSocket messages and HAR exports:

- `Authorization` and `Cookie` headers
- Anything whose name says that it is a secret, such as `password`, `api_key`, `access_token` or `X-CSRF-Token`
- Bearer tokens, JWTs, private keys, and the tokens of well-known services such as GitHub, Stripe and OpenAI, whatever they are called

The agent can still use what it can't see: replayed requests are sent with the real values. It just can't edit a URL or a body that has a hidden value in it, because it would have to write all of it.

Redaction only covers credentials. It doesn't hide personal data like names, email addresses or messages, and it can't recognize a secret that is called `x` and looks like any other text. You can add patterns for those. When a pattern matches a name, the value is hidden too:

```yaml
mcp_redact_patterns: '["internal_id", "[\\w.]+@example\\.com"]'
```

mitmproxy-mcp itself keeps flows in memory only. HAR exports go to your temporary folder if they are large.

## Security

- The MCP server only accepts connections from your own machine. It refuses requests that come from websites or through the proxy. It has no password, so other programs and users on your machine can use it.
- Captured traffic can contain text that is written to trick an agent into doing something. That is why the agent can only change options that don't run code, touch files, redirect traffic or weaken a protection. `mcp_settable_options` adds to that list, so be careful with it.
- The agent can send requests to any address that your machine can reach. If your client can ask before it uses a tool, keep that on for `send_request`, `modify_and_send`, `replay_request` and `resume_flow`. Tools that only read are marked as such, so clients can allow those without asking.

## Troubleshooting

**The agent says that mitmproxy is not running.** Run `mitmproxy-mcp status`. If your mitmproxy isn't listed, it runs without the addon, or you have updated the addon since you started it. Restart it. If that doesn't help, check the path in `config.yaml`, and note that `-s` on the command line replaces the `scripts` in there.

**`mitmproxy-mcp can't start: No module named ...`** You are running a mitmproxy from another Python environment, such as Homebrew's. `which mitmproxy` shows which one. See [Installation](#installation).

**`An addon called 'mcpaddon' already exists`, or `Duplicate script`.** `scripts` in `config.yaml` lists the script twice, for example from a clone and from the installed package. Keep one of them.

**`No such script`.** The script has moved. Its path contains the Python version, so it changes when you install the addon again with another Python. `mitmproxy-mcp addon-path` prints the current one.

**The client can't find `mitmproxy-mcp`.** Apps that you don't start from a terminal often have a different `PATH`. Use the full path, which `which mitmproxy-mcp` prints.

**`Executables already exist` when installing with uv.** Remove the mitmproxy that is in the way first: `uv tool uninstall mitmproxy`, or delete the files that `mitmproxy-mcp install-shims` made.

**`The MCP server can't be used through the proxy`.** Your client connects by URL, and its `HTTP_PROXY` setting points to mitmproxy. Set `NO_PROXY=127.0.0.1,localhost`, or use `mitmproxy-mcp connect`, which ignores proxy settings.

## Agent Skill (optional)

This repo also ships a skill definition in `SKILL.md` for the `npx skills` ecosystem. It tells coding agents how to use these tools well:

```bash
npx skills add moha-abdi/mitmproxy-mcp
```

## Upgrading

```bash
uv tool upgrade mitmproxy-mcp                  # if you installed it with uv
pipx upgrade --include-injected mitmproxy      # if you installed it with pipx
```

Then restart mitmproxy and your AI client.

[CHANGELOG.md](CHANGELOG.md) lists what changed, and what to do when you come from 0.1.

## Development

```bash
git clone https://github.com/moha-abdi/mitmproxy-mcp.git
cd mitmproxy-mcp
uv venv --python 3.13
source .venv/bin/activate
uv pip install -e ".[dev]"

pytest          # tests
ruff check .    # lint
mypy            # types
```

`mitmproxy -s addon.py` loads the addon from the clone. To use the clone as your normal mitmproxy, run `mitmproxy-mcp install-shims`. It puts commands in `~/.local/bin` that run this environment's `mitmproxy`, `mitmweb`, `mitmdump` and `mitmproxy-mcp`.

[AGENTS.md](AGENTS.md) explains how the code is organized.

## License

MIT
