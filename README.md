# Wireshark MCP

**English** | [Русский](README.ru.md)

An MCP server that gives AI assistants access to Wireshark: read captures, search packets, compute statistics, follow connections, and record and edit network traffic. It is built for any client that supports MCP: Claude, Cursor, VS Code, Codex, Gemini CLI, LM Studio and others. Tested on Windows with Wireshark 4.6.

## Installation

You need [Wireshark](https://www.wireshark.org/download.html) (with TShark, which is included by default) and Python 3.11 or newer.

1. Download the project to the place where it will stay, for example `C:\wireshark-mcp`. If you move the folder later, run the installer again.

   ```
   git clone https://github.com/magbum/wireshark-mcp C:\wireshark-mcp
   cd C:\wireshark-mcp
   ```

2. Run the installer:

   ```
   python install.py
   ```

3. The installer checks Wireshark and prints ready-made settings. Copy the block for your client and restart the client. Its messages are in English, or in Russian on a Russian system; `--lang en` or `--lang ru` chooses the language.

The server finds Wireshark by itself, even if it is not installed on drive C.

## What you can ask

- "Open `D:\dumps\site.pcapng` and explain why the site is slow."
- "Who was scanning ports in this capture?"
- "Record 30 seconds of Wi-Fi traffic and tell me who connected where."
- "Extract all files that were downloaded over HTTP."
- "Which passwords were sent in clear text in this capture?"

## Tools

| Group | Tools |
|---|---|
| Files and packets | `capture_info`, `list_capture_files`, `list_packets`, `get_packet`, `get_packet_bytes`, `extract_fields`, `count_packets`, `find_in_packets` |
| Statistics | `protocol_hierarchy`, `conversations`, `endpoints`, `traffic_over_time`, `expert_info`, `response_times`, `packet_lengths`, `list_statistics`, `run_statistic` |
| Connections | `list_streams`, `follow_stream`, `tcp_health` |
| Security | `security_scan`, `http_requests`, `dns_queries`, `tls_sessions`, `find_credentials`, `extract_indicators` |
| Live capture | `list_interfaces`, `validate_capture_filter`, `capture_packets`, `start_capture`, `capture_status`, `stop_capture` |
| Editing captures | `filter_capture`, `slice_capture`, `merge_captures`, `split_capture`, `remove_duplicates`, `convert_capture`, `shift_time`, `add_packet_comment`, `export_objects`, `import_hex`, `embed_tls_keys` |
| Reference | `wireshark_status`, `search_fields`, `list_protocols`, `validate_display_filter`, `list_decode_as` |

There are also ready-made prompts, `analyze_capture`, `find_network_problems`, `security_review` and `capture_and_explain`, and a display filter cheat sheet at `wireshark://filters/cheatsheet`.

## Settings

All settings are optional. Set them as environment variables in the `env` block of your client's configuration.

| Variable | What it does | Default |
|---|---|---|
| `WIRESHARK_DIR` | Wireshark folder, if the server did not find it | found automatically |
| `WIRESHARK_MCP_WORK_DIR` | Where captures and results are saved | `wireshark-mcp` in the temporary folder |
| `WIRESHARK_MCP_ALLOWED_DIRS` | Allow only files in these folders (separated by `;` on Windows, `:` on Linux and macOS) | any |
| `WIRESHARK_MCP_ALLOW_CAPTURE` | `0` turns live capture off | `1` |
| `WIRESHARK_MCP_MAX_CAPTURE_SECONDS` | Longest capture, in seconds | `3600` |
| `WIRESHARK_MCP_TIMEOUT` | How many seconds one command may take | `120` |
| `WIRESHARK_MCP_MAX_OUTPUT_MB` | How much output to read from one command | `64` |
| `WIRESHARK_MCP_MAX_EXPORT_MB` | How much data one `export_objects` call may extract | `512` |
| `WIRESHARK_MCP_TOOLS` | Which tool groups to offer, for example `files,packets,stats`. Useful if your client accepts no more than 40 tools. Groups: `reference`, `files`, `packets`, `stats`, `streams`, `security`, `capture`, `edit` | all |
| `WIRESHARK_MCP_MAX_PROCESSES` | How many commands may run at once | `4` |

The default work folder is temporary, and the system may clean it up. Save important captures to a folder of your own.

### Clients that connect by URL

```
.venv\Scripts\python.exe -m wireshark_mcp --transport http --port 8765
```

The address for the client is `http://127.0.0.1:8765/mcp`. The server accepts connections only from the same computer, because this mode has no password.

## Security and privacy

- The AI sees the contents of the packets it asks for. If the model runs in the cloud, that data goes to its provider.
- Passwords that are found are masked until you explicitly ask to see them (`reveal`). In the packets themselves (`follow_stream`, `get_packet`) they are visible as they are.
- Capture only traffic that you have the right to capture.
- Original captures are never changed: results always go to a new file, and an existing file is replaced only with `overwrite`.
- The server opens only captures, not keys, documents or configuration files. It writes only capture files, and puts extracted files into a new or empty folder. Writing into Wireshark's own folders is blocked.
- Network paths such as `\\server\folder` are blocked until you add them to `WIRESHARK_MCP_ALLOWED_DIRS`.
- To limit the server to one folder, set `WIRESHARK_MCP_ALLOWED_DIRS`.
- Files from `export_objects` came from the network and may be malicious. The server never opens them, and you should not open them unchecked either.

## Troubleshooting

- **"tshark was not found"**: install Wireshark with the TShark component, or set `WIRESHARK_DIR`.
- **Check the server:** `.venv\Scripts\python.exe -m wireshark_mcp --check`.
- **No interfaces are listed:** Windows needs Npcap (it is installed together with Wireshark). On Linux, add yourself to the `wireshark` group.
- **Slow answers on a large capture:** cut out the part you need first with `filter_capture` or `slice_capture`.
- **`pip` or Python hangs on Windows:** usually the WMI service is not responding, and a restart helps. The server and `install.py` do not depend on it.

## Development

```
pip install -e ".[dev]"
pytest -n 4
```

The code is in `src/wireshark_mcp`: `runner.py` runs the Wireshark programs, `paths.py` checks paths, and the tools are in `tools/`. The tests create their own traffic, and live capture is tested only on the loopback interface.

## License

[MIT](LICENSE)
