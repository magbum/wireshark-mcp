"""Ставит сервер в папку .venv рядом с этим файлом, проверяет его и печатает настройки для клиентов.

Запуск:  python install.py
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
WINDOWS = sys.platform == "win32"
PYTHON = VENV / ("Scripts/python.exe" if WINDOWS else "bin/python")

# pip и venv спрашивают версию Windows у службы WMI и зависают, если она не отвечает.
# Файл sitecustomize отключает этот запрос во всех запущенных отсюда процессах Python.
NO_WMI = 'import sys\nif sys.platform == "win32":\n    sys.modules.setdefault("_wmi", None)\n'


def step(text: str) -> None:
    print(f"\n==> {text}", flush=True)


def fail(text: str) -> None:
    sys.exit(f"\nОШИБКА: {text}")


def install(env: dict[str, str]) -> None:
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["dependencies"]
    step("Создаю окружение .venv")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(VENV)], env=env, check=True)
    step(f"Ставлю библиотеки: {', '.join(deps)}")
    subprocess.run(
        [sys.executable, "-m", "pip", "--python", str(PYTHON), "install",
         "--disable-pip-version-check", "--prefer-binary", "--upgrade", *deps],
        env=env, check=True,
    )
    site = subprocess.run(
        [str(PYTHON), "-c", "import sysconfig; print(ascii(sysconfig.get_path('purelib')))"],
        env=env, check=True, capture_output=True, text=True,
    ).stdout.strip()
    # Код остаётся в папке src: правки в нём действуют сразу, без повторной установки.
    # До версии 3.13 Python читает файлы .pth в кодировке системы, это важно для кириллицы в пути.
    encoding = "utf-8" if sys.version_info >= (3, 13) else "locale"
    pth = Path(ast.literal_eval(site)) / "wireshark_mcp.pth"
    pth.write_text(f"{ROOT / 'src'}\n", encoding)


def show_configs() -> None:
    server = {"command": str(PYTHON), "args": ["-m", "wireshark_mcp"]}
    dump = lambda value: json.dumps(value, ensure_ascii=False, indent=2)  # noqa: E731
    print("\n" + "=" * 70)
    print("Claude Desktop, Cursor, Windsurf, Cline, LM Studio, Gemini CLI (раздел mcpServers):\n")
    print(dump({"mcpServers": {"wireshark": server}}))
    print("\nVS Code (файл .vscode/mcp.json):\n")
    print(dump({"servers": {"wireshark": {"type": "stdio", **server}}}))
    print("\nCodex (файл ~/.codex/config.toml):\n")
    print(f"[mcp_servers.wireshark]\ncommand = '{PYTHON}'\nargs = [\"-m\", \"wireshark_mcp\"]")
    print("\nClaude Code (команда):\n")
    print(f'claude mcp add --scope user wireshark -- "{PYTHON}" -m wireshark_mcp')
    print("\nПосле изменения настроек перезапустите клиент.")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    if sys.version_info < (3, 11):
        fail(f"нужен Python 3.11 или новее, а это {sys.version.split()[0]}.")
    if WINDOWS and len(str(ROOT)) > 120:
        fail("путь к папке слишком длинный для Windows. Перенесите её, например, в C:\\wireshark-mcp.")
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "sitecustomize.py").write_text(NO_WMI, "utf-8")
        env = {**os.environ, "PYTHONPATH": folder}
        try:
            install(env)
        except subprocess.CalledProcessError as error:
            fail(f"команда завершилась с кодом {error.returncode}. Подробности выше.")
    step("Проверяю сервер и Wireshark")
    if subprocess.run([str(PYTHON), "-m", "wireshark_mcp", "--check"]).returncode:
        fail("сервер установлен, но работать пока не может. Причина выше.")
    show_configs()


if __name__ == "__main__":
    main()
