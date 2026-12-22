# Wireshark MCP

[English](README.md) | **Русский**

MCP-сервер, который даёт нейросети доступ к Wireshark: читать дампы, искать, считать статистику, разбирать соединения, записывать и править трафик. Рассчитан на любой клиент с поддержкой MCP: Claude, Cursor, VS Code, Codex, Gemini CLI, LM Studio и другие. Проверен в Windows с Wireshark 4.6.

## Установка

Нужны [Wireshark](https://www.wireshark.org/download.html) (вместе с TShark, он включён по умолчанию) и Python 3.11 или новее.

1. Скачайте проект туда, где он останется, например в `C:\wireshark-mcp`. Если потом перенесёте папку, запустите установку ещё раз.

   ```
   git clone https://github.com/magbum/wireshark-mcp C:\wireshark-mcp
   cd C:\wireshark-mcp
   ```

2. Запустите установку:

   ```
   python install.py
   ```

3. Установщик проверит Wireshark и напечатает готовые настройки. Скопируйте блок для своего клиента и перезапустите клиент. На русской системе сообщения будут на русском, на остальных на английском; выбрать язык можно через `--lang ru` или `--lang en`.

Wireshark сервер находит сам, даже если он стоит не на диске C.

## Что можно попросить

- «Открой `D:\dumps\site.pcapng` и объясни, почему сайт тормозит».
- «Кто сканировал порты в этом дампе?»
- «Запиши 30 секунд трафика с Wi-Fi и расскажи, кто куда ходил».
- «Достань все файлы, которые скачали по HTTP».
- «Какие пароли в этом дампе ушли открытым текстом?»

## Инструменты

| Группа | Инструменты |
|---|---|
| Файлы и пакеты | `capture_info`, `list_capture_files`, `list_packets`, `get_packet`, `get_packet_bytes`, `extract_fields`, `count_packets`, `find_in_packets` |
| Статистика | `protocol_hierarchy`, `conversations`, `endpoints`, `traffic_over_time`, `expert_info`, `response_times`, `packet_lengths`, `list_statistics`, `run_statistic` |
| Соединения | `list_streams`, `follow_stream`, `tcp_health` |
| Безопасность | `security_scan`, `http_requests`, `dns_queries`, `tls_sessions`, `find_credentials`, `extract_indicators` |
| Запись трафика | `list_interfaces`, `validate_capture_filter`, `capture_packets`, `start_capture`, `capture_status`, `stop_capture` |
| Правка дампов | `filter_capture`, `slice_capture`, `merge_captures`, `split_capture`, `remove_duplicates`, `convert_capture`, `shift_time`, `add_packet_comment`, `export_objects`, `import_hex`, `embed_tls_keys` |
| Справочник | `wireshark_status`, `search_fields`, `list_protocols`, `validate_display_filter`, `list_decode_as` |

Есть и готовые сценарии (prompts): `analyze_capture`, `find_network_problems`, `security_review`, `capture_and_explain`, а также шпаргалка по фильтрам `wireshark://filters/cheatsheet`.

## Настройки

Все необязательны. Задаются как переменные окружения в блоке `env` настроек клиента.

| Переменная | Что делает | По умолчанию |
|---|---|---|
| `WIRESHARK_DIR` | Папка Wireshark, если сервер её не нашёл | ищет сам |
| `WIRESHARK_MCP_WORK_DIR` | Куда складывать записи и результаты | `wireshark-mcp` во временной папке |
| `WIRESHARK_MCP_ALLOWED_DIRS` | Разрешить файлы только из этих папок (в Windows через `;`, в Linux и macOS через `:`) | любые |
| `WIRESHARK_MCP_ALLOW_CAPTURE` | `0` запрещает запись трафика | `1` |
| `WIRESHARK_MCP_MAX_CAPTURE_SECONDS` | Самая долгая запись, в секундах | `3600` |
| `WIRESHARK_MCP_TIMEOUT` | Сколько секунд ждать одну команду | `120` |
| `WIRESHARK_MCP_MAX_OUTPUT_MB` | Сколько данных читать от одной команды | `64` |
| `WIRESHARK_MCP_MAX_EXPORT_MB` | Сколько данных может извлечь один `export_objects` | `512` |
| `WIRESHARK_MCP_TOOLS` | Какие группы инструментов включить, например `files,packets,stats`. Полезно, если клиент принимает не больше 40 инструментов. Группы: `reference`, `files`, `packets`, `stats`, `streams`, `security`, `capture`, `edit` | все |
| `WIRESHARK_MCP_MAX_PROCESSES` | Сколько команд выполнять сразу | `4` |

Рабочая папка по умолчанию временная, система может её очистить. Важные записи сохраняйте в свою папку.

### Клиенты, которым нужен адрес

```
.venv\Scripts\python.exe -m wireshark_mcp --transport http --port 8765
```

Адрес для клиента: `http://127.0.0.1:8765/mcp`. Сервер принимает подключения только с этого же компьютера, потому что пароля у этого режима нет.

## Безопасность и приватность

- Нейросеть видит содержимое пакетов, которые запрашивает. Если модель облачная, эти данные уходят её владельцу.
- Найденные пароли скрыты звёздочками, пока вы явно не попросите показать их (`reveal`). Но в самих пакетах (`follow_stream`, `get_packet`) они видны как есть.
- Записывайте только трафик, на который у вас есть право.
- Исходные дампы не меняются: результат всегда пишется в новый файл, а существующий заменяется только с `overwrite`.
- Сервер открывает только дампы: ключи, документы и конфиги он не прочитает. Писать может только файлы дампов, а извлечённые файлы кладёт в новую или пустую папку. В папки самого Wireshark запись закрыта.
- Сетевые пути вида `\\сервер\папка` закрыты, пока вы не добавите их в `WIRESHARK_MCP_ALLOWED_DIRS`.
- Чтобы ограничить сервер одной папкой, задайте `WIRESHARK_MCP_ALLOWED_DIRS`.
- Файлы из `export_objects` пришли из сети и могут быть вредоносными. Сервер их не открывает, и вам не стоит без проверки.

## Если что-то не так

- **«tshark was not found»**: установите Wireshark с компонентом TShark или задайте `WIRESHARK_DIR`.
- **Проверить сервер:** `.venv\Scripts\python.exe -m wireshark_mcp --check`.
- **Не видно интерфейсов:** в Windows нужен Npcap (ставится вместе с Wireshark). В Linux добавьте себя в группу `wireshark`.
- **Долго отвечает на большом дампе:** сначала вырежьте нужное через `filter_capture` или `slice_capture`.
- **`pip` или Python зависает в Windows:** обычно не отвечает служба WMI, помогает перезагрузка. Сам сервер и `install.py` от неё не зависят.

## Для разработчиков

```
pip install -e ".[dev]"
pytest -n 4
```

Код в `src/wireshark_mcp`: `runner.py` запускает программы Wireshark, `paths.py` проверяет пути, инструменты лежат в `tools/`. Тесты сами создают себе трафик, живая запись проверяется только на loopback.

## Лицензия

[MIT](LICENSE)
