# mitmproxy-mcp Development Guide for AI Agents

> **Project**: MCP Server for mitmproxy -- HTTP traffic analysis via Model Context Protocol
>
> **Status**: v0.2.0, not on PyPI (the name `mitmproxy-mcp` belongs to another project there)
>
> **Stack**: Python 3.12+, mitmproxy 12.3+, MCP SDK 2.x
>
> **Repo**: [moha-abdi/mitmproxy-mcp](https://github.com/moha-abdi/mitmproxy-mcp)

---

## Architecture

```
MCP client (one or many)
  mitmproxy-mcp connect       started by the client, MCP on stdio
    bridge.py                 finds mitmproxy when a tool is called, forwards the call
      |
      |  Streamable HTTP, http://127.0.0.1:9011/mcp
      v
mitmproxy / mitmweb / mitmdump
  script/addon.py             what mitmproxy loads
    addon.py: MCPAddon        options, lifecycle
      transport.py            HTTP server in mitmproxy's event loop
      server.py               MCP server, checks arguments, reports errors
        definitions.py        25 tools in 4 categories, as clients see them
        tools/                the code behind them
```

The addon runs inside mitmproxy, in its event loop. There is no separate process or thread for it. The tools read flows from mitmproxy's own view, so the agent and the user see the same thing. Only `mitmdump` has no view, and there `storage.py` keeps the last `mcp_max_flows` flows.

`connect` exists because a client can't rely on a URL. mitmproxy may start later than the client, restart, or get another port. The bridge always answers the client, and looks for a mitmproxy with every tool call. Running instances write a small file to `~/.mitmproxy/mcp-instances/` (`registry.py`), and the bridge confirms them through `/health`.

The bridge doesn't import mitmproxy, because every client waits for it to start. That is why the tool definitions are in a file of their own.

---

## Dependency Management

Always use `uv`, never `pip`:

```bash
uv venv --python 3.13
source .venv/bin/activate
uv pip install -e ".[dev]"
```

- Python 3.12 is the minimum, because mitmproxy 12.3 requires it.
- `mitmproxy` is capped below 13, because `replay.py` and `serialize.py` use parts that are not a public API.
- `mcp` is capped below 3. The 1.x and 2.x APIs differ completely.
- Declare everything that is imported. 0.1 broke when `mcp` stopped depending on `httpx`.

`mitmproxy-mcp install-shims` makes commands in `~/.local/bin` that run this environment.

---

## Project Structure

```
mitmproxy-mcp/
  addon.py                  loads the addon from a clone
  mitmproxy_mcp/
    __main__.py             CLI: connect, status, addon-path, install-shims
    addon.py                mitmproxy addon: options, start and stop
    bridge.py               `connect`: stdio server that forwards to mitmproxy
    registry.py             records of running instances
    transport.py            HTTP (/mcp, /sse, /health) and stdio
    server.py               builds the MCP server, ToolError, tool results
    definitions.py          names, descriptions and arguments of the tools
    storage.py              finds flows in mitmproxy's view, or stores them
    view_sync.py            access to the view, mcp_view_sync_actions
    serialize.py            flows to JSON, bodies to text
    search.py               regex search with a time limit
    edit.py                 builds and changes requests and responses
    replay.py               sends requests through mitmproxy's proxy engine
    har.py                  HAR export
    privacy.py              redaction engine
    script/addon.py         the file that mitmproxy loads
    tools/
      common.py             helpers for the tool modules
      flows.py              13 flow tools
      replay.py             4 replay tools
      intercept.py          5 interception tools
      config.py             3 configuration tools
  tests/
    conftest.py             fixtures: proxy, start_proxy, origin, mitmdump
    support.py              a real mitmproxy and a real web server for tests
    test_*.py
  README.md                 user docs with client setup guides
  CHANGELOG.md
  SKILL.md                  agent skill definition (agentskills.io format)
  .github/workflows/ci.yml  CI: pytest, ruff, mypy, build
```

---

## Running the Server

`~/.mitmproxy/config.yaml`:

```yaml
scripts:
  - /absolute/path/to/mitmproxy-mcp/addon.py
```

Then run `mitmproxy`, `mitmweb` or `mitmdump`. Or for one run:

```bash
mitmdump -s addon.py --set mcp_port=9100
mitmproxy-mcp status
```

---

## Options

| Option | Default | Description |
|--------|---------|-------------|
| `mcp_transport` | `http` | `http`, or `stdio` when an MCP client starts mitmdump. `sse` is the old name for `http` |
| `mcp_port` | `9011` | MCP port. If it is taken, the next free one is used |
| `mcp_max_flows` | `1000` | How many flows `mitmdump` keeps (oldest evicted first) |
| `mcp_redact` | `false` | Redact credentials before they reach the AI |
| `mcp_redact_patterns` | _(empty)_ | Additional patterns as JSON array (requires `mcp_redact: true`) |
| `mcp_view_sync_actions` | `all` | Which MCP actions sync to mitmproxy's view: `all`, `none`, `replay`, `clear`, or `replay,clear` |
| `mcp_settable_options` | _(empty)_ | More options that `set_option` may change |

---

## Tools

### Flow tools (13): `tools/flows.py`
get_flows, get_flow_by_id, search_flows, get_flow_request, get_flow_response, get_flow_messages, mark_flow, unmark_flow, focus_flow, focus_flow_index, clear_flows, get_flow_count, export_flows

### Replay tools (4): `tools/replay.py`
replay_request, send_request, modify_and_send, duplicate_flow

### Intercept tools (5): `tools/intercept.py`
set_intercept_filter, get_intercepted_flows, resume_flow, resume_all, drop_flow

### Config tools (3): `tools/config.py`
get_options, set_option, get_status

### Bridge tools (2): `bridge.py`
list_instances, select_instance. Only `mitmproxy-mcp connect` has these, and not with `--port`.

---

## Coding Conventions

### MCP Tool Pattern

A tool is a `types.Tool` in one of the lists in `definitions.py`, and a branch in the handler of the tool module, which returns a dict:

```python
# definitions.py
FLOW_TOOLS = [
    types.Tool(name="...", description="...", input_schema={...}, annotations=READ_ONLY)
]


# tools/flows.py
async def handle_flow_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "my_tool":
        return {"count": 1}
    raise ToolError(f"Unknown tool: {name}")
```

- `server.py` checks the arguments against `input_schema` before the handler runs. Set `"additionalProperties": False`, so that a misspelled argument is an error.
- Raise `ToolError` for anything the model should know. Its message becomes the result, with `is_error` set.
- Redaction and JSON encoding happen in `server.tool_result`. If a tool cuts a text, it has to redact it first, because a secret can't be recognized without the name in front of it. `describe_body` does this.
- Give every tool the right annotations, such as `READ_ONLY`. Clients use them to decide what needs approval.

### Adding a New Tool

1. Add `types.Tool(...)` to the appropriate list in `definitions.py`
2. Add handler logic in the `handle_*_tool()` function of the matching module in `tools/`
3. Write tests
4. Add it to README.md, SKILL.md and this file
5. Run `pytest && ruff check . && mypy`

### Don't block the event loop

All traffic goes through the same loop as the tools. A slow tool stops the user's browser.

- Do slow work in `asyncio.to_thread`. Flows may only be read in the event loop, so take what you need from them first.
- Regexes from the model run with a time limit (`search.py`).
- Our own regexes see hostile traffic, so they have to run in linear time (`privacy.py`).

### mitmproxy Flow Structure

```python
flow.id  # str: unique ID
flow.request.method  # str: "GET", "POST", etc.
flow.request.pretty_url  # str: full URL with the host name, also in transparent mode
flow.request.headers  # Headers: use .items(multi=True), as names can repeat
flow.request.raw_content  # bytes as sent, or None if mitmproxy streamed the body
flow.response  # None if there is no response yet
flow.error  # optional, can be there together with a response
flow.intercepted  # paused, or was when it was saved. Use serialize.is_paused()
flow.live  # still in progress
```

Bytes that are not UTF-8 are lone surrogates in mitmproxy's strings. `server.clean` makes them printable.

---

## Testing

```bash
pytest                              # everything, a few minutes
pytest tests/test_flow_tools.py     # one file
pytest --cov=mitmproxy_mcp          # with coverage
ruff check .
mypy
```

The tests run a real mitmproxy and a real web server, and check what arrives on the wire. Avoid mocks of mitmproxy: the bugs in 0.1 were in what mocks left out.

```python
async def test_something(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/data"] = answer(b"hello", "Content-Type: text/plain")
    flow_id = await proxy.capture(origin.url("/data"))
    result = await proxy.call("get_flow_by_id", flow_id=flow_id)
    assert result["response"]["body"] == "hello"
```

- `proxy` runs each test in mitmdump and in mitmweb, because only one of them has a view. `start_proxy(option=value)` starts one with other options.
- `proxy.call` fails the test if the tool reports an error, and `proxy.refused` if it doesn't.
- `mitmdump` starts a separate process, for tests of startup, reloading and quitting.
- Any log message of level ERROR fails the test, because mitmproxy shows those to the user.

---

## Privacy / Redaction

Off by default. With `mcp_redact: true`, `privacy.py` hides the values of headers, parameters, cookies, form fields and JSON keys whose names say that they are secret, and values that are recognizable as secrets, such as JWTs. `tests/test_privacy.py` puts every kind of secret in every kind of place, such as a header, a link or a JSON string inside a JSON string. Add to `SECRETS` or `PLACES` there when you change a pattern. `tests/test_redaction.py` plants secrets and reads them through every tool. Add a new tool there if it returns captured data.

---

## Known Gotchas

### Errors at startup end mitmproxy

mitmproxy exits if anything logs an ERROR while it starts. Log problems that it can live with as warnings.

### Hooks that must not be async

mitmproxy calls `load`, `configure`, `running` and `done` from synchronous code when it reloads a script. `done` has to free the port before it returns, because the new script opens it right after.

### The script has its own folder

mitmproxy adds the folder of a script to `sys.path`. If `script/addon.py` were next to our modules, other scripts could import those by accident. The folder has no `__init__.py`.

### mitmproxy keeps all log messages

Its event log stores them at every level, and mitmweb sends them to the browser. The addon therefore limits the MCP SDK's loggers to warnings, as they log whole tool results.

### stdout belongs to the MCP client

In `connect`, and with `mcp_transport: stdio`, anything that is printed to stdout breaks the protocol.

### One mitmproxy per process

`mitmproxy.ctx` is global. Tests that need two mitmproxies at once have to use processes.

### opencode's probe

Clients of the current protocol first send `server/discover`. If opencode gets no answer within 5 seconds, it sends the older `initialize` on the same pipe. `serve_stdio` keeps both possible. `tests/test_bridge.py` has the exact sequence.

---

## CI

GitHub Actions (`.github/workflows/ci.yml`): pytest on Python 3.12 to 3.14 and with the oldest supported dependencies, ruff, mypy, and a check that the built package loads in mitmproxy.

---

## SKILL.md

The project includes a `SKILL.md` for the [agentskills.io](https://agentskills.io) / `npx skills` ecosystem:

```yaml
---
name: mitmproxy-mcp       # required, must match repo/directory name
description: ...           # required, max 1024 chars
---
# Markdown body with agent instructions (<500 lines)
```

Install with: `npx skills add moha-abdi/mitmproxy-mcp`

---

## Resources

- **GitHub**: https://github.com/moha-abdi/mitmproxy-mcp
- **mitmproxy docs**: https://docs.mitmproxy.org/
- **MCP spec**: https://modelcontextprotocol.io/
- **Skills spec**: https://agentskills.io/
