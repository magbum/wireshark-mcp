"""Installs the server into .venv next to this file, checks it and prints client settings.

Usage:  python install.py [--lang ru|en]

Messages are in Russian on a Russian system and in English everywhere else.
"""

from __future__ import annotations

import argparse
import ast
import ctypes
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
WINDOWS = sys.platform == "win32"
PYTHON = VENV / ("Scripts/python.exe" if WINDOWS else "bin/python")

# pip and venv ask the WMI service for the Windows version, and hang if it does not answer.
# This sitecustomize file turns that off in every Python process started from here.
NO_WMI = 'import sys\nif sys.platform == "win32":\n    sys.modules.setdefault("_wmi", None)\n'


def system_is_russian() -> bool:
    if WINDOWS:  # the language of the Windows menus, not of the number formats
        return ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x19
    names = (os.environ.get(name) for name in ("LC_ALL", "LC_MESSAGES", "LANG"))
    return next(filter(None, names), "").lower().startswith("ru")


russian = system_is_russian()


def tr(ru: str, en: str) -> str:
    return ru if russian else en


def step(text: str) -> None:
    print(f"\n==> {text}", flush=True)


def fail(text: str) -> None:
    sys.exit(f"\n{tr('ОШИБКА', 'ERROR')}: {text}")


def install(env: dict[str, str]) -> None:
    import tomllib  # new in 3.11; imported here so that main() can explain an older Python

    deps = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["dependencies"]
    step(tr("Создаю окружение .venv", "Creating the .venv environment"))
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(VENV)], env=env, check=True)
    step(tr("Ставлю библиотеки: ", "Installing libraries: ") + ", ".join(deps))
    subprocess.run(
        [sys.executable, "-m", "pip", "--python", str(PYTHON), "install",
         "--disable-pip-version-check", "--prefer-binary", "--upgrade", *deps],
        env=env, check=True,
    )
    site = subprocess.run(
        [str(PYTHON), "-c", "import sysconfig; print(ascii(sysconfig.get_path('purelib')))"],
        env=env, check=True, capture_output=True, text=True,
    ).stdout.strip()
    # The code stays in src, so changes there work at once, without installing again.
    # Before 3.13 Python reads .pth files in the system encoding, which matters for non-ASCII paths.
    encoding = "utf-8" if sys.version_info >= (3, 13) else "locale"
    pth = Path(ast.literal_eval(site)) / "wireshark_mcp.pth"
    pth.write_text(f"{ROOT / 'src'}\n", encoding)


def show_configs() -> None:
    server = {"command": str(PYTHON), "args": ["-m", "wireshark_mcp"]}
    dump = lambda value: json.dumps(value, ensure_ascii=False, indent=2)  # noqa: E731
    print("\n" + "=" * 70)
    print("Claude Desktop, Cursor, Windsurf, Cline, LM Studio, Gemini CLI "
          + tr("(раздел mcpServers):\n", "(section mcpServers):\n"))
    print(dump({"mcpServers": {"wireshark": server}}))
    print(tr("\nVS Code (файл .vscode/mcp.json):\n", "\nVS Code (file .vscode/mcp.json):\n"))
    print(dump({"servers": {"wireshark": {"type": "stdio", **server}}}))
    print(tr("\nCodex (файл ~/.codex/config.toml):\n", "\nCodex (file ~/.codex/config.toml):\n"))
    print(f"[mcp_servers.wireshark]\ncommand = '{PYTHON}'\nargs = [\"-m\", \"wireshark_mcp\"]")
    print(tr("\nClaude Code (команда):\n", "\nClaude Code (command):\n"))
    print(f'claude mcp add --scope user wireshark -- "{PYTHON}" -m wireshark_mcp')
    print(tr("\nПосле изменения настроек перезапустите клиент.",
             "\nRestart the client after changing its settings."))


def main() -> None:
    global russian
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="Installs the Wireshark MCP server.")
    parser.add_argument("--lang", choices=("ru", "en"), help="language of the messages")
    if lang := parser.parse_args().lang:
        russian = lang == "ru"
    if sys.version_info < (3, 11):
        version = sys.version.split()[0]
        fail(tr(f"нужен Python 3.11 или новее, а это {version}.",
                f"Python 3.11 or newer is needed, this is {version}."))
    if WINDOWS and len(str(ROOT)) > 120:
        fail(tr("путь к папке слишком длинный для Windows. Перенесите её, например, в C:\\wireshark-mcp.",
                "the folder path is too long for Windows. Move it, for example, to C:\\wireshark-mcp."))
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "sitecustomize.py").write_text(NO_WMI, "utf-8")
        env = {**os.environ, "PYTHONPATH": folder}
        try:
            install(env)
        except subprocess.CalledProcessError as error:
            fail(tr(f"команда завершилась с кодом {error.returncode}. Подробности выше.",
                    f"a command ended with code {error.returncode}. See the details above."))
    step(tr("Проверяю сервер и Wireshark", "Checking the server and Wireshark"))
    if subprocess.run([str(PYTHON), "-m", "wireshark_mcp", "--check"]).returncode:
        fail(tr("сервер установлен, но работать пока не может. Причина выше.",
                "the server is installed but cannot work yet. See the reason above."))
    show_configs()


if __name__ == "__main__":
    main()
