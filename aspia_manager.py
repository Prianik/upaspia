#!/usr/bin/env python3
"""
Aspia Manager: Скрипт для автоматизированного скачивания инсталляторов Aspia,
очистки устаревших файлов, генерации релизных манифестов и управления каналами обновлений.
Настройки загружаются из файла .vars в директории скрипта.

Подписи выполняются внешним бинарником aspia_signer: схема 2 (ML-DSA-87 + Ed25519),
файлы <name>.signatures рядом с каждым JSON.
"""

import os
import sys
import re
import json
import hashlib
import subprocess
import urllib.request
import urllib.error

# ==============================================================================
# ИНИЦИАЛИЗАЦИЯ И КОНСТАНТЫ
# ==============================================================================
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
VARS_FILE = os.path.join(SCRIPT_DIR, ".vars")

# Глобальная переменная для конфигурации, будет заполнена в main() после проверки
CONFIG = None

DEFAULT_CONFIG = {
    "TARGET_ROOT_DIR": "/var/www/aspia-updates/",
    "TARGET_STORAGE_DIR": "/var/www/aspia-updates/storage/",
    "UPDATE_BASE_URL": "https://aspia.example.com/update/storage/",
    "ASPIA_SIGNER_PATH": "./aspia_signer",
    "PRIVATE_KEY_PATH": "./keys/private.key",
    "DOWNLOAD_MAP": {
        "client": {
            "arm64": ["apk"],
            "universal": ["pkg"],
            "x86_64": ["msi", "deb", "rpm"]
        },
        "host": {
            "arm64": ["apk"],
            "universal": ["pkg"],
            "x86": ["msi"],
            "x86_64": ["msi", "deb", "rpm"]
        },
        "router": {
            "x86_64": ["msi", "deb", "rpm"]
        },
        "relay": {
            "x86_64": ["msi", "deb", "rpm"]
        }
    },
    "ALLOWED_CHANNELS": ["stable", "beta", "alpha"]
}

# Допустимые значения по спецификации Aspia (source/base/update/README.md)
DEFAULT_COMPONENTS = ("host", "client", "router", "relay")
ALLOWED_OS = ("windows", "linux", "macosx", "android")
ALLOWED_ARCH = ("x86", "x86_64", "arm", "arm64")
ALLOWED_PACKAGE_FORMATS = ("msi", "deb", "rpm", "pkg", "apk")

# Схема подписи 2 (ML-DSA-87 + Ed25519), файл <name>.signatures
SIGNATURE_SCHEME = 2
MAX_SIGNATURES = 8


def version_sort_key(value):
    """
    Ключ сортировки версий. Извлекает числовые части, поэтому корректно
    упорядочивает 3.9.0 < 3.10.0 и не падает на нестандартных значениях
    (например, '@latest' или '3.1.2-beta').
    """
    parts = re.findall(r"\d+", str(value if value is not None else ""))
    return tuple(int(p) for p in parts) if parts else (-1,)


def load_config():
    """
    Проверяет наличие и корректность файла .vars.
    Возвращает кортеж: (config_dict или None, сообщение об ошибке или None)
    """
    if not os.path.exists(VARS_FILE):
        return None, "Файл конфигурации '.vars' не найден в директории скрипта."

    try:
        with open(VARS_FILE, 'r', encoding='utf-8') as f:
            config = json.load(f)

        required_keys = ["TARGET_ROOT_DIR", "TARGET_STORAGE_DIR", "UPDATE_BASE_URL",
                         "ASPIA_SIGNER_PATH", "PRIVATE_KEY_PATH",
                         "DOWNLOAD_MAP", "ALLOWED_CHANNELS"]
        for key in required_keys:
            if key not in config:
                return None, f"В файле '.vars' отсутствует обязательный параметр: '{key}'."

        # Проверка типов: без неё, например, ALLOWED_CHANNELS строкой
        # превращает проверку канала в поиск подстроки.
        for key in ("TARGET_ROOT_DIR", "TARGET_STORAGE_DIR", "UPDATE_BASE_URL",
                    "ASPIA_SIGNER_PATH", "PRIVATE_KEY_PATH"):
            if not isinstance(config[key], str) or not config[key].strip():
                return None, f"Параметр '{key}' в '.vars' должен быть непустой строкой."

        if not isinstance(config["DOWNLOAD_MAP"], dict) or not config["DOWNLOAD_MAP"]:
            return None, "Параметр 'DOWNLOAD_MAP' в '.vars' должен быть непустым объектом."

        channels = config["ALLOWED_CHANNELS"]
        if not isinstance(channels, list) or not channels:
            return None, "Параметр 'ALLOWED_CHANNELS' в '.vars' должен быть непустым массивом."
        if not all(isinstance(ch, str) and ch for ch in channels):
            return None, "Все значения 'ALLOWED_CHANNELS' в '.vars' должны быть непустыми строками."

        return config, None
    except json.JSONDecodeError as e:
        return None, f"Некорректный формат JSON в файле '.vars'.\nПодробности: {e}"
    except Exception as e:
        return None, f"Неожиданная ошибка при чтении файла '.vars': {e}"


def ask_confirmation(prompt):
    """
    Запрашивает подтверждение у пользователя.
    Возвращает True только при ответе 'y'.
    В неинтерактивном режиме (cron, перенаправленный stdin) не падает,
    а считает ответ отрицательным.
    """
    try:
        response = input(prompt).strip().lower()
    except EOFError:
        print()
        print("   ℹ️  Ввод недоступен (неинтерактивный запуск), считаем ответ 'N'.")
        return False
    return response == 'y'


def handle_create_vars():
    """Создает файл .vars с настройками по умолчанию."""
    if os.path.exists(VARS_FILE):
        print(f"⚠️  Файл '{VARS_FILE}' уже существует.")
        if not ask_confirmation("Перезаписать его настройками по умолчанию? (y/N): "):
            print("   ⏭️  Операция отменена.")
            return False

    try:
        with open(VARS_FILE, 'w', encoding='utf-8') as f:
            json.dump(DEFAULT_CONFIG, f, indent=4, ensure_ascii=False)
        print(f"✅ Файл '{VARS_FILE}' успешно создан с настройками по умолчанию!")
        print("💡 Вы можете отредактировать его перед запуском других команд.")
        return True
    except PermissionError:
        print(f"❌ Ошибка: Нет прав на запись в директорию '{SCRIPT_DIR}'.")
        print("   Запустите скрипт с правами root или измените права на директорию.")
        return False
    except Exception as e:
        print(f"❌ Ошибка при создании файла конфигурации: {e}")
        return False


def get_script_name():
    """Возвращает текущее имя файла скрипта для использования в справке."""
    return os.path.basename(__file__)


def get_root_dir():
    """Возвращает абсолютный путь к корневой директории сервера обновлений."""
    return CONFIG["TARGET_ROOT_DIR"]


def get_storage_dir():
    """Возвращает абсолютный путь к директории хранения инсталляторов."""
    return CONFIG["TARGET_STORAGE_DIR"]


def get_versions_dir():
    """Возвращает абсолютный путь к директории JSON-манифестов версий (всегда внутри ROOT)."""
    return os.path.join(CONFIG["TARGET_ROOT_DIR"], "versions")


def resolve_path(path):
    """
    Разрешает относительный путь относительно директории скрипта.
    Абсолютные пути возвращаются без изменений.
    """
    if os.path.isabs(path):
        return path
    return os.path.normpath(os.path.join(SCRIPT_DIR, path))


def get_signer_path():
    """
    Возвращает путь к бинарнику aspia_signer и проверяет его пригодность.
    Возвращает (path, error_message или None).
    """
    signer_path = resolve_path(CONFIG["ASPIA_SIGNER_PATH"])
    if not os.path.isfile(signer_path):
        return None, f"утилита не найдена: {signer_path}"
    if not os.access(signer_path, os.X_OK):
        return None, (
            f"файл не исполняемый: {signer_path}\n"
            f"       💡 Выполните: chmod +x {signer_path}"
        )
    return signer_path, None


def format_signature_names(filepath):
    """Возвращает имя файла подписи схемы 2 (для вывода)."""
    sig_path = filepath + ".signatures"
    return os.path.basename(sig_path) if os.path.isfile(sig_path) else "нет файла подписи"


def validate_signatures_file(filepath):
    """
    Проверяет файл подписи <file>.signatures по требованиям README Aspia:
      - JSON-объект с "format": 1;
      - "signatures" — массив от 1 до 8 элементов (больше 8 — файл считается отсутствующим);
      - каждая подпись содержит scheme, ed25519, mldsa87 и key;
      - key — SHA-256 публичного ключа в hex (64 символа).

    Возвращает (ok: bool, message: str).
    """
    sig_path = filepath + ".signatures"
    if not os.path.isfile(sig_path):
        return False, "файл .signatures отсутствует"

    try:
        with open(sig_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        return False, f".signatures не является корректным JSON: {e}"

    if not isinstance(data, dict):
        return False, ".signatures должен быть JSON-объектом"
    if data.get("format") != 1:
        return False, f".signatures: неверный format {data.get('format')!r} (ожидается 1)"

    signatures = data.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return False, ".signatures: отсутствует непустой массив signatures"
    if len(signatures) > MAX_SIGNATURES:
        return False, (
            f".signatures: {len(signatures)} подписей, "
            f"допустимо не более {MAX_SIGNATURES} (файл считается отсутствующим)"
        )

    has_scheme2 = False
    for index, entry in enumerate(signatures):
        if not isinstance(entry, dict):
            return False, f".signatures[{index}]: элемент не является объектом"
        scheme = entry.get("scheme")
        if scheme != SIGNATURE_SCHEME:
            continue
        has_scheme2 = True
        for field in ("ed25519", "mldsa87"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                return False, f".signatures[{index}]: отсутствует поле '{field}' (схема 2)"
        key = entry.get("key")
        if not isinstance(key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key):
            return False, f".signatures[{index}]: поле 'key' не является SHA-256 в hex"

    if not has_scheme2:
        return False, (
            f".signatures: нет подписи схемы {SIGNATURE_SCHEME} "
            f"(нужны ML-DSA-87 и Ed25519)"
        )
    return True, "структура .signatures корректна (схема 2)"


def validate_manifest(manifest):
    """
    Проверяет манифест версии по требованиям README Aspia.
    Возвращает список найденных нарушений (пустой список — всё в порядке).
    """
    problems = []
    if not isinstance(manifest, dict):
        return ["манифест не является JSON-объектом"]

    if manifest.get("format") != 1:
        problems.append(f"format должен быть 1, получено {manifest.get('format')!r}")

    version = manifest.get("version")
    if not isinstance(version, str) or not validate_version(version):
        problems.append(f"version должен быть версией вида '3.a.b', получено {version!r}")

    description = manifest.get("description")
    if not isinstance(description, str) or not description.strip():
        problems.append("description не должен быть пустым")
    else:
        if "\n" in description or "\r" in description:
            problems.append("description должен быть одной строкой")
        if len(description) > 4096:
            problems.append(f"description длиннее 4096 символов ({len(description)})")

    path = manifest.get("path")
    if not isinstance(path, str) or not path.strip():
        problems.append("path не должен быть пустым")
    elif path.endswith("/"):
        problems.append("path не должен оканчиваться на '/'")

    packages = manifest.get("packages")
    if not isinstance(packages, dict):
        return problems + ["packages должен быть объектом"]

    for component, os_dict in packages.items():
        if component not in DEFAULT_COMPONENTS:
            problems.append(f"packages: недопустимый компонент '{component}'")
        if not isinstance(os_dict, dict):
            problems.append(f"packages.{component} должен быть объектом")
            continue
        for os_name, arch_dict in os_dict.items():
            if os_name not in ALLOWED_OS:
                problems.append(f"packages.{component}: недопустимая ОС '{os_name}'")
            if not isinstance(arch_dict, dict):
                problems.append(f"packages.{component}.{os_name} должен быть объектом")
                continue
            for arch, pkg_list in arch_dict.items():
                if arch not in ALLOWED_ARCH:
                    problems.append(f"packages.{component}.{os_name}: недопустимая архитектура '{arch}'")
                if not isinstance(pkg_list, list):
                    problems.append(f"packages.{component}.{os_name}.{arch} должен быть массивом")
                    continue
                for pkg in pkg_list:
                    if not isinstance(pkg, dict):
                        problems.append(f"packages.{component}.{os_name}.{arch}: элемент не объект")
                        continue
                    filename = pkg.get("file")
                    pkg_format = pkg.get("format")
                    sha256 = pkg.get("sha256")

                    if not isinstance(filename, str) or not filename.strip():
                        problems.append(f"packages.{component}.{os_name}.{arch}: пустое поле 'file'")
                        continue
                    if "/" in filename or "\\" in filename:
                        problems.append(
                            f"packages.{component}.{os_name}.{arch}: 'file' должно быть именем "
                            f"файла, а не адресом: {filename!r}"
                        )

                    if pkg_format not in ALLOWED_PACKAGE_FORMATS:
                        problems.append(
                            f"{filename}: недопустимый format {pkg_format!r} "
                            f"(разрешены: {', '.join(ALLOWED_PACKAGE_FORMATS)})"
                        )

                    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
                        problems.append(
                            f"{filename}: sha256 должен быть 64 символами нижнего регистра hex"
                        )

                    if isinstance(path, str) and path.strip() and filename.strip():
                        combined = f"{path.rstrip('/')}/{filename}"
                        if not (10 <= len(combined) <= 256):
                            problems.append(
                                f"{filename}: длина 'path/file' вне диапазона 10..256 "
                                f"({len(combined)})"
                            )

    return problems


def filter_signer_stderr(stderr_text):
    """
    Отфильтровывает служебные строки лога aspia_signer ('"INFO"', '[INFO]',
    'INFO ...' и т.п.), оставляя только содержательные сообщения об ошибках.
    """
    if not stderr_text:
        return ""
    lines = []
    for line in stderr_text.strip().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # Пропускаем строки лога вида: "INFO" "2026/12/07 ...", [INFO] ..., INFO ...
        if re.match(r'^[\["(]?\s*(INFO|WARNING|DEBUG|TRACE)\b', stripped, re.IGNORECASE):
            continue
        lines.append(stripped)
    return "\n".join(lines)


def sign_json_file(filepath):
    """
    Подписывает JSON файл с помощью внешнего бинарника aspia_signer.
    Ключ схемы 2 создаёт рядом <file>.signatures (ML-DSA-87 + Ed25519).

    Возвращает True при успешной подписи, False при ошибке или пропуске.
    """
    signer_path, err = get_signer_path()
    if err:
        print(f"   ⚠️  Пропуск подписи: {err}")
        return False

    key_path = resolve_path(CONFIG["PRIVATE_KEY_PATH"])
    if not os.path.isfile(key_path):
        print(f"   ⚠️  Пропуск подписи: приватный ключ не найден: {key_path}")
        return False

    # Запоминаем mtime до подписи, чтобы понять, обновился ли файл подписи
    try:
        mtime_before = os.path.getmtime(filepath)
    except OSError:
        mtime_before = 0

    try:
        result = subprocess.run(
            [signer_path, "sign", key_path, filepath],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60
        )
        if result.returncode == 0:
            sig_path = filepath + ".signatures"
            created = []
            if os.path.isfile(sig_path):
                try:
                    if os.path.getmtime(sig_path) >= mtime_before - 1:
                        created.append(os.path.basename(sig_path))
                except OSError:
                    pass
            if created:
                print(f"   🔏 Файл успешно подписан: {', '.join(created)}")
            else:
                # Код возврата 0, но файла подписи рядом нет — успех не подтверждён.
                print(f"   ⚠️  Утилита завершилась успешно, но файл подписи рядом с "
                      f"{os.path.basename(filepath)} не найден.")
            return True
        else:
            print(f"   ❌ Ошибка подписи файла {os.path.basename(filepath)}:")
            details = filter_signer_stderr(result.stderr)
            if details:
                for line in details.splitlines():
                    print(f"      {line}")
            return False
    except subprocess.TimeoutExpired:
        print(f"   ❌ Таймаут при подписи файла {os.path.basename(filepath)}")
        return False
    except Exception as e:
        print(f"   ❌ Ошибка при вызове утилиты подписи: {e}")
        return False


def verify_json_file(filepath):
    """
    Проверяет подпись JSON файла с помощью внешнего бинарника aspia_signer.
    Для ключа схемы 2 используется <file>.signatures.

    Возвращает кортеж: (status: True/False/None, message: str)
      - True  : подпись валидна
      - False : подпись невалидна или ошибка проверки
      - None  : проверка пропущена (утилита или ключ отсутствуют)
    """
    signer_path, err = get_signer_path()
    if err:
        return None, err

    key_path = resolve_path(CONFIG["PRIVATE_KEY_PATH"])
    if not os.path.isfile(key_path):
        return None, f"приватный ключ не найден: {key_path}"

    try:
        result = subprocess.run(
            [signer_path, "verify", key_path, filepath],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60
        )
        if result.returncode == 0:
            return True, "подпись валидна"
        else:
            details = filter_signer_stderr(result.stderr)
            return False, details if details else "невалидная подпись"
    except subprocess.TimeoutExpired:
        return False, "таймаут проверки"
    except Exception as e:
        return False, f"ошибка вызова утилиты: {e}"


def handle_resign():
    """
    Восстанавливает подписи всех JSON файлов в корневой директории репозитория.
    Использует команду signdir внешнего бинарника aspia_signer, которая
    рекурсивно подписывает все JSON файлы в указанной директории.

    ВАЖНО: ML-DSA-87 (схема 2) недетерминирован — каждый запуск signdir
    создаёт новые <file>.signatures, даже если JSON не менялся. Это нормально
    и соответствует README Aspia.
    """
    print("\n" + "="*80)
    print("🔐 ВОССТАНОВЛЕНИЕ ПОДПИСЕЙ JSON ФАЙЛОВ")
    print("="*80)

    signer_path, err = get_signer_path()
    if err:
        print(f"   ❌ Утилита подписи недоступна: {err}")
        return False

    key_path = resolve_path(CONFIG["PRIVATE_KEY_PATH"])
    if not os.path.isfile(key_path):
        print(f"   ❌ Приватный ключ не найден: {key_path}")
        return False

    root_dir = get_root_dir()
    if not os.path.isdir(root_dir):
        print(f"   ❌ Корневая директория репозитория не найдена: {root_dir}")
        print("   💡 Сначала создайте каналы командой 'channel create <канал>'")
        return False

    # Подсчет количества JSON файлов перед подписанием
    json_files_count = 0
    for dirpath, _, filenames in os.walk(root_dir):
        for filename in filenames:
            if filename.endswith(".json"):
                json_files_count += 1

    if json_files_count == 0:
        print(f"   ⚠️  В директории '{root_dir}' не найдено ни одного JSON файла.")
        print("   💡 Сначала создайте каналы и манифесты версий.")
        return False

    print(f"   📁 Директория для подписи : {root_dir}")
    print(f"   🔑 Приватный ключ         : {key_path}")
    print(f"   🛠️  Утилита подписи        : {signer_path}")
    print(f"   📄 Найдено JSON файлов    : {json_files_count}")
    print()
    print("   ℹ️  Схема 2 (ML-DSA-87) недетерминирована:")
    print("       каждый запуск создаёт новые <file>.signatures, даже если JSON не менялся.")
    print()
    print("   🔄 Выполняется массовая подпись (signdir)...")
    print("-" * 80)

    try:
        result = subprocess.run(
            [signer_path, "signdir", key_path, root_dir],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=300
        )

        # Выводим содержательный stdout утилиты
        if result.stdout:
            for line in result.stdout.strip().splitlines():
                print(f"   {line}")

        if result.returncode == 0:
            print("-" * 80)
            print(f"   ✅ Подписи успешно восстановлены для всех JSON файлов в '{root_dir}'")
            return True
        else:
            print("-" * 80)
            print(f"   ❌ Ошибка при массовом подписании (код возврата: {result.returncode})")
            details = filter_signer_stderr(result.stderr)
            if details:
                print("   Подробности:")
                for line in details.splitlines():
                    print(f"      {line}")
            return False
    except subprocess.TimeoutExpired:
        print("-" * 80)
        print("   ❌ Таймаут при выполнении mass signing (5 минут)")
        return False
    except Exception as e:
        print("-" * 80)
        print(f"   ❌ Ошибка при вызове утилиты подписи: {e}")
        return False
# -------------------------------------------------------------------------------------------------------

def handle_sig_auto():
    """
    Скачивает официальный stable.json (и, если опубликованы, файлы подписи)
    с сайта Aspia и сохраняет их в корневую директорию репозитория
    (TARGET_ROOT_DIR). Запись выполняется атомарно, через временный файл.
    """
    print("\n" + "="*80)
    print("📥 ЗАГРУЗКА ОФИЦИАЛЬНОГО stable.json")
    print("="*80)

    official_base = "https://aspia.org/updates/stable.json"
    root_dir = get_root_dir()
    dest_path = os.path.join(root_dir, "stable.json")

    # Проверка и создание корневой директории
    if not os.path.isdir(root_dir):
        print(f"   ⚠️  Корневая директория не найдена: {root_dir}")
        try:
            os.makedirs(root_dir, exist_ok=True)
            print(f"   ✅ Директория создана: {root_dir}")
        except PermissionError:
            print(f"   ❌ Ошибка: Нет прав на создание директории '{root_dir}'.")
            print("   💡 Запустите скрипт с правами root или проверьте права на директорию.")
            return False
        except Exception as e:
            print(f"   ❌ Ошибка при создании директории: {e}")
            return False

    print(f"   🌐 Источник  : {official_base}")
    print(f"   📁 Назначение: {dest_path}")
    print()

    # Скачиваем основной JSON
    main_tmp = dest_path + ".tmp"
    try:
        req = urllib.request.Request(
            official_base,
            headers={'User-Agent': 'Mozilla/5.0 (Aspia Manager)'}
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            data = response.read()

        # Проверяем, что это валидный JSON перед записью
        try:
            parsed = json.loads(data.decode('utf-8'))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            print(f"   ❌ Полученные данные не являются валидным JSON: {e}")
            return False

        with open(main_tmp, 'wb') as f:
            f.write(data)

        os.replace(main_tmp, dest_path)

        print(f"   ✅ stable.json загружен ({len(data)} байт)")
        latest = parsed.get("targets", {}).get("latest")
        if latest:
            print(f"   ℹ️  latest в официальном stable.json: {latest}")
    except urllib.error.HTTPError as e:
        print(f"   ❌ Ошибка HTTP {e.code} при загрузке stable.json: {e.reason}")
        return False
    except urllib.error.URLError as e:
        print(f"   ❌ Ошибка сети: {e.reason}")
        return False
    except Exception as e:
        print(f"   ❌ Ошибка при загрузке stable.json: {e}")
        return False
    finally:
        if os.path.exists(main_tmp):
            try:
                os.remove(main_tmp)
            except Exception:
                pass

    # Скачиваем файл подписи схемы 2: отсутствие (404) не критично — предупреждаем
    print("\n   🔐 Файл подписи:")
    got_signature = False
    suffix = ".signatures"
    sig_url = official_base + suffix
    sig_dest = dest_path + suffix
    sig_tmp = sig_dest + ".tmp"
    try:
        req = urllib.request.Request(
            sig_url,
            headers={'User-Agent': 'Mozilla/5.0 (Aspia Manager)'}
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            sig_data = response.read()
        with open(sig_tmp, 'wb') as f:
            f.write(sig_data)
        os.replace(sig_tmp, sig_dest)
        print(f"      ✅ {os.path.basename(sig_dest)} ({len(sig_data)} байт)")
        got_signature = True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print(f"      ⏭️  {os.path.basename(sig_dest)} не опубликован (404)")
        else:
            print(f"      ⚠️  {os.path.basename(sig_dest)}: ошибка HTTP {e.code}")
    except urllib.error.URLError as e:
        print(f"      ⚠️  {os.path.basename(sig_dest)}: ошибка сети ({e.reason})")
    except Exception as e:
        print(f"      ⚠️  {os.path.basename(sig_dest)}: {e}")
    finally:
        if os.path.exists(sig_tmp):
            try:
                os.remove(sig_tmp)
            except Exception:
                pass

    if not got_signature:
        print("      ⚠️  Файл подписи не загружен.")
        print("      💡 Проверьте подписи командой 'check' или восстановите их командой 'resign'.")

    print("="*80 + "\n")
    return True

# ---------------------------------------------------------------------------------------------

def parse_installer_filename(filename):
    """
    Разбирает имя вида aspia-<component>-<version>-<arch>.<ext>.
    Возвращает dict: {component, version, arch, ext, os, format} или None.
    Пример: aspia-host-3.1.2-x86_64.msi
            -> {component: 'host', version: '3.1.2', arch: 'x86_64',
                ext: 'msi', os: 'windows', format: 'msi'}
    """
    m = re.match(
        r"^aspia-(host|client|router|relay)-(3\.\d+\.\d+)-([A-Za-z0-9_]+)\.([A-Za-z0-9]+)$",
        filename
    )
    if not m:
        return None
    component, version, arch, ext = m.groups()
    os_name = get_os_from_ext(ext)
    if os_name == "unknown":
        return None
    # Нормализация архитектуры: i386/i686 -> x86
    arch_norm = {"i386": "x86", "i686": "x86", "amd64": "x86_64"}.get(arch, arch)
    return {
        "component": component,
        "version": version,
        "arch": arch_norm,
        "ext": ext,
        "os": os_name,
        "format": ext,
    }


def handle_sha256_version(version):
    """
    Пересчитывает SHA256 для всех инсталляторов в TARGET_STORAGE_DIR/<version>,
    создаёт/обновляет <file>.sha256 и создаёт/дополняет манифест
    versions/<version>.json согласно спецификации Aspia.
    """
    print("\n" + "="*80)
    print(f"🔢 ПЕРЕСЧЁТ SHA256 И МАНИФЕСТ ДЛЯ ВЕРСИИ {version}")
    print("="*80)

    if not validate_version(version):
        print(f"❌ Ошибка: Неверный формат версии '{version}'. Ожидается '3.a.b'.")
        return False

    storage_dir = get_storage_dir()
    versions_dir = get_versions_dir()
    version_storage_dir = os.path.join(storage_dir, version)
    manifest_path = os.path.join(versions_dir, f"{version}.json")

    # 1. Проверка директории версии
    if not os.path.isdir(version_storage_dir):
        print(f"❌ Ошибка: Директория версии не найдена: {version_storage_dir}")
        print("   💡 Создайте её и положите туда инсталляторы.")
        return False

    # 2. Сбор файлов (исключая *.sha256, *.json, *.sig, *.signatures, скрытые)
    all_files = []
    skipped = []
    for name in sorted(os.listdir(version_storage_dir)):
        full = os.path.join(version_storage_dir, name)
        if not os.path.isfile(full):
            continue
        lower = name.lower()
        if lower.endswith(".sha256") or lower.endswith(".json") \
                or lower.endswith(".sig") or lower.endswith(".signatures"):
            skipped.append((name, "служебный файл"))
            continue
        if name.startswith("."):
            skipped.append((name, "скрытый файл"))
            continue
        all_files.append(name)

    if not all_files:
        print(f"❌ Ошибка: В директории '{version_storage_dir}' нет файлов для обработки.")
        return False

    print(f"   📁 Директория : {version_storage_dir}")
    print(f"   📄 Найдено файлов инсталляторов: {len(all_files)}")
    if skipped:
        print(f"   ⏭️  Пропущено служебных/скрытых: {len(skipped)}")

    # 3. Подсчёт SHA256, создание .sha256, сбор записей для манифеста
    packages_accum = {}   # component -> os -> arch -> list of {format, file, sha256}
    problems = []
    ok_count = 0

    for filename in all_files:
        filepath = os.path.join(version_storage_dir, filename)

        # Парсим имя
        info = parse_installer_filename(filename)
        if not info:
            problems.append((filename, "не распознано имя (ожидается aspia-<comp>-<ver>-<arch>.<ext>)"))
            print(f"\n   ⚠️  {filename}")
            print("       ⚠️  Не распознано имя, пропуск.")
            continue

        if info["version"] != version:
            problems.append((filename, f"версия в имени '{info['version']}' != '{version}'"))
            print(f"\n   ⚠️  {filename}")
            print(f"       ⚠️  Версия в имени файла '{info['version']}' не совпадает с '{version}', пропуск.")
            continue

        print(f"\n   📦 {filename}")
        print(f"       ├─ Компонент  : {info['component']}")
        print(f"       ├─ ОС         : {info['os']}")
        print(f"       ├─ Архитектура: {info['arch']}")
        print(f"       ├─ Формат     : {info['format']}")

        # SHA256
        try:
            sha256_hash = calculate_sha256(filepath)
            print(f"       ├─ SHA256     : {sha256_hash}")
        except Exception as e:
            problems.append((filename, f"ошибка чтения: {e}"))
            print(f"       ├─ ❌ Ошибка вычисления SHA256: {e}")
            continue

        # .sha256-файл
        sha256_path = filepath + ".sha256"
        try:
            with open(sha256_path, "w", encoding="utf-8") as f:
                f.write(f"{sha256_hash}  {filename}\n")
            print(f"       └─ Сохранён {os.path.basename(sha256_path)}")
        except Exception as e:
            problems.append((filename, f"ошибка записи .sha256: {e}"))
            print(f"       └─ ❌ Ошибка записи .sha256: {e}")
            continue

        # Аккумуляция в packages
        comp = info["component"]
        os_name = info["os"]
        # Для macOS pkg — файл universal, кладём под x86_64 и arm64 (как в примере README)
        if info["ext"] == "pkg" and info["arch"] == "universal":
            arch_keys = ["x86_64", "arm64"]
        else:
            arch_keys = [info["arch"]]

        packages_accum.setdefault(comp, {})
        packages_accum[comp].setdefault(os_name, {})
        for ak in arch_keys:
            packages_accum[comp][os_name].setdefault(ak, [])
            packages_accum[comp][os_name][ak].append({
                "format": info["format"],
                "file": filename,
                "sha256": sha256_hash,
            })
        ok_count += 1

    if ok_count == 0:
        print("\n❌ Ни одного файла не удалось обработать. Манифест не создан.")
        return False

    # 4. Загрузка существующего манифеста (merge) или создание нового.
    # Битый манифест нельзя молча заменять новым: иначе теряются записи,
    # которые нельзя восстановить по файлам в директории версии.
    try:
        existing = load_json_file(manifest_path, strict=True) or {}
    except ValueError as e:
        print(f"\n❌ Ошибка: существующий манифест {manifest_path} {e}")
        print("   💡 Исправьте или удалите файл манифеста вручную, затем повторите.")
        return False
    if not isinstance(existing, dict):
        print(f"\n❌ Ошибка: манифест {manifest_path} имеет неверную структуру (ожидался объект).")
        return False

    base_url = CONFIG["UPDATE_BASE_URL"].rstrip('/')

    manifest = {
        "format": 1,
        "version": version,
        "description": existing.get(
            "description",
            f"Aspia {version} release"
        ),
        "path": f"{base_url}/{version}",
        "packages": {
            "host": {}, "client": {}, "router": {}, "relay": {}
        },
    }

    # Переносим старые записи (если были) — чтобы не потерять ранее добавленное,
    # но только те, чьи файлы реально существуют в директории версии.
    # Иначе удалённый инсталлятор навсегда останется в манифесте и сделает
    # невозможной проверку целостности версии.
    stale_removed = 0
    old_packages = existing.get("packages", {}) or {}
    for comp, os_dict in old_packages.items():
        if comp not in manifest["packages"]:
            manifest["packages"][comp] = {}
        for os_name, arch_dict in (os_dict or {}).items():
            manifest["packages"][comp].setdefault(os_name, {})
            for arch, pkg_list in (arch_dict or {}).items():
                manifest["packages"][comp][os_name].setdefault(arch, [])
                for pkg in (pkg_list or []):
                    filename = pkg.get("file") if isinstance(pkg, dict) else None
                    if not filename:
                        continue
                    if not os.path.isfile(os.path.join(version_storage_dir, filename)):
                        stale_removed += 1
                        print(f"   🗑️  Удалена устаревшая запись из манифеста: {filename}")
                        continue
                    manifest["packages"][comp][os_name][arch].append(pkg)

    # Мержим новые записи: обновляем по (component, os, arch, file)
    added = 0
    updated = 0
    for comp, os_dict in packages_accum.items():
        manifest["packages"].setdefault(comp, {})
        for os_name, arch_dict in os_dict.items():
            manifest["packages"][comp].setdefault(os_name, {})
            for arch, pkg_list in arch_dict.items():
                manifest["packages"][comp][os_name].setdefault(arch, [])
                existing_list = manifest["packages"][comp][os_name][arch]
                for new_pkg in pkg_list:
                    # Ищем по имени файла
                    idx = next(
                        (i for i, p in enumerate(existing_list) if p.get("file") == new_pkg["file"]),
                        None
                    )
                    if idx is None:
                        existing_list.append(new_pkg)
                        added += 1
                    else:
                        if existing_list[idx].get("sha256") != new_pkg["sha256"]:
                            existing_list[idx]["sha256"] = new_pkg["sha256"]
                            updated += 1

    # Удаляем пустые ветки
    for comp in list(manifest["packages"].keys()):
        if not manifest["packages"][comp]:
            del manifest["packages"][comp]
        else:
            for os_name in list(manifest["packages"][comp].keys()):
                if not manifest["packages"][comp][os_name]:
                    del manifest["packages"][comp][os_name]
                else:
                    for arch in list(manifest["packages"][comp][os_name].keys()):
                        if not manifest["packages"][comp][os_name][arch]:
                            del manifest["packages"][comp][os_name][arch]

    # 5. Запись манифеста
    os.makedirs(versions_dir, exist_ok=True)
    if not save_json_file(manifest_path, manifest):
        print(f"\n❌ Не удалось сохранить манифест: {manifest_path}")
        return False

    print("\n" + "="*80)
    print("📄 МАНИФЕСТ")
    print("="*80)
    print(f"   📄 Путь               : {manifest_path}")
    print(f"   ➕ Добавлено записей  : {added}")
    print(f"   🔄 Обновлено (sha256) : {updated}")
    if stale_removed:
        print(f"   🗑️  Удалено устаревших : {stale_removed}")

    # 6. Подпись манифеста
    print("\n" + "-"*80)
    sign_json_file(manifest_path)

    # 7. Итог
    print("\n" + "="*80)
    print("📊 ИТОГ")
    print("="*80)
    print(f"   ✅ Обработано файлов : {ok_count}")
    if problems:
        print(f"   ⚠️  Проблем           : {len(problems)}")
        for fn, reason in problems:
            print(f"      - {fn}: {reason}")
    print("="*80 + "\n")
    return True


def print_manual():
    script_name = get_script_name()
    manual = f"""
================================================================================
  Aspia Manager
================================================================================
Использование:
  ./{script_name}                                     # Показать это сообщение
  ./{script_name} createvars                          # Создать файл .vars с настройками по умолчанию

  [Управление релизами]
  ./{script_name} download <версия>                   # Скачать файлы, очистить лишнее и создать манифест
  ./{script_name} sha256 <версия>                     # Пересчитать SHA256 и дополнить манифест вручную

  [Управление каналами обновлений]
  ./{script_name} channel create <канал>              # Создать или сбросить канал (stable, beta, alpha)
  ./{script_name} channel <канал> latest <версия>     # Установить последнюю версию для канала
  ./{script_name} channel <канал> add <источник> <цель> # Добавить правило обновления (напр. 3.0.37 @latest)
  ./{script_name} channel <канал> remove <источник>   # Удалить правило обновления для версии-источника
  ./{script_name} channel <канал> list                # Показать текущую конфигурацию канала

  [Проверка и восстановление целостности]
  ./{script_name} check                               # Проверить целостность всей конфигурации репозитория
  ./{script_name} resign                              # Восстановить подписи всех JSON файлов в репозитории
  ./{script_name} sigauto                             # Скачать официальный stable.json (+ подписи) в TARGET_ROOT_DIR

Параметры:
  <канал>   - Имя канала: только "stable", "beta" или "alpha"
  <версия>  - Версия Aspia в формате "3.a.b" (например: 3.1.2)
  <источник>- Версия, с которой выполняется обновление (например: 3.0.37)
  <цель>    - Версия назначения или метка "@latest"

Подписи (схема 2: ML-DSA-87 + Ed25519, для Aspia 3.7.0+):
  Используется внешний бинарник aspia_signer (путь задаётся в ASPIA_SIGNER_PATH).
  Рядом с каждым JSON создаётся один файл подписи:
    <file>.signatures  - JSON: format 1, массив signatures, схема 2
  Приватный ключ схемы 2 = seed ML-DSA-87 (32 байта) + приватный Ed25519 (32 байта) = 64 байта.
  Публичный ключ схемы 2 = публичный ML-DSA-87 (2592 байта) + публичный Ed25519 (32 байта) = 2624 байта.
  Создать ключ:  aspia_signer genkey <private-key>
  Подписать:     aspia_signer sign <private-key> <file>
  Проверить:     aspia_signer verify <public-key> <file>

Настройка:
  Все настройки хранятся в файле '.vars' в той же директории, что и скрипт.
  Файл имеет формат JSON. Список параметров:
  - TARGET_ROOT_DIR     : Корневая директория сервера обновлений.
  - TARGET_STORAGE_DIR  : Абсолютный путь к директории хранения инсталляторов.
  - UPDATE_BASE_URL     : Публичный URL-путь к директории storage.
  - ASPIA_SIGNER_PATH   : Путь к БИНАРНИКУ aspia_signer (допускается относительный).
  - PRIVATE_KEY_PATH    : Путь к приватному ключу (используется и для подписи, и для проверки).
  - DOWNLOAD_MAP        : Словарь, определяющий необходимые компоненты, платформы и расширения.
================================================================================
"""
    print(manual)


def validate_version(version):
    """Проверяет, что версия строго соответствует формату 3.a.b"""
    pattern = r"^3\.\d+\.\d+$"
    return bool(re.match(pattern, version))


def validate_channel(channel):
    """Проверяет, что имя канала разрешено"""
    return channel in CONFIG["ALLOWED_CHANNELS"]


def calculate_sha256(file_path):
    """Вычисляет SHA256 хэш файла"""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def get_os_from_ext(ext):
    """Сопоставляет расширение файла с именем ОС согласно документации Aspia"""
    if ext == "apk": return "android"
    elif ext == "msi": return "windows"
    elif ext in ("deb", "rpm"): return "linux"
    elif ext == "pkg": return "macosx"
    return "unknown"


def download_file(url, dest_path):
    """
    Скачивает файл по URL и сохраняет его в dest_path атомарно:
    данные пишутся во временный файл и подменяют цель только после успешной
    загрузки, поэтому оборванное соединение не оставит «битый» инсталлятор.
    Дополнительно сверяется фактический размер с Content-Length: urllib не
    считает ошибкой преждевременно закрытое соединение.
    """
    tmp_path = dest_path + ".part"
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=30) as response:
            expected_len = response.headers.get("Content-Length")
            written = 0
            with open(tmp_path, 'wb') as out_file:
                while True:
                    chunk = response.read(1024 * 256)
                    if not chunk:
                        break
                    out_file.write(chunk)
                    written += len(chunk)

        if expected_len is not None:
            try:
                expected_len_int = int(expected_len)
            except ValueError:
                expected_len_int = None
            if expected_len_int is not None and written != expected_len_int:
                return False, (
                    f"Загрузка неполная: получено {written} из {expected_len_int} байт"
                )

        if written == 0:
            return False, "Получен пустой файл"

        os.replace(tmp_path, dest_path)
        return True, "Успешно сохранено"
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False, "Не найдено (404) - возможно, сборка не выпущена"
        else:
            return False, f"Ошибка HTTP {e.code}"
    except Exception as e:
        return False, f"Ошибка: {e}"
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def load_json_file(filepath, strict=False):
    """
    Безопасно загружает JSON файл.

    strict=False : при ошибке чтения печатает сообщение и возвращает None
                   (отсутствие файла и битый файл не различаются).
    strict=True  : битый/нечитаемый файл приводит к исключению ValueError,
                   чтобы вызывающий код не затёр повреждённые данные
                   новым содержимым. Отсутствие файла по-прежнему даёт None.
    """
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        if strict:
            raise ValueError(f"файл повреждён и не может быть прочитан: {e}") from e
        print(f"   ❌ Ошибка чтения JSON {filepath}: {e}")
        return None


def save_json_file(filepath, data):
    """Безопасно сохраняет JSON файл (атомарно, через временный файл)"""
    tmp_path = filepath + ".tmp"
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, filepath)
        return True
    except Exception as e:
        print(f"   ❌ Ошибка записи JSON {filepath}: {e}")
        return False
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def get_expected_files_from_manifest(manifest):
    """Извлекает список всех имен файлов из манифеста версии"""
    files = []
    if not isinstance(manifest, dict):
        return files
    packages = manifest.get("packages")
    if not isinstance(packages, dict):
        return files
    for component, os_dict in packages.items():
        if not isinstance(os_dict, dict):
            continue
        for os_name, arch_dict in os_dict.items():
            if not isinstance(arch_dict, dict):
                continue
            for arch, pkg_list in arch_dict.items():
                if not isinstance(pkg_list, list):
                    continue
                for pkg in pkg_list:
                    if isinstance(pkg, dict) and pkg.get("file"):
                        files.append(pkg["file"])
    return files


def validate_version_integrity(version, check_hashes=False):
    """
    Комплексная проверка целостности версии:
    1. Наличие манифеста в директории versions/.
    2. Наличие директории версии в TARGET_STORAGE_DIR.
    3. Наличие всех файлов инсталляторов, перечисленных в манифесте.
    4. При check_hashes=True — совпадение SHA256 файлов с указанными в манифесте.
    Возвращает кортеж: (is_valid: bool, message: str)
    """
    versions_dir = get_versions_dir()
    storage_dir = get_storage_dir()

    manifest_path = os.path.join(versions_dir, f"{version}.json")
    manifest = load_json_file(manifest_path)
    if not manifest:
        return False, f"Манифест версии не найден: {manifest_path}"
    if not isinstance(manifest, dict):
        return False, f"Манифест версии имеет неверную структуру: {manifest_path}"

    version_storage_dir = os.path.join(storage_dir, version)
    if not os.path.isdir(version_storage_dir):
        return False, f"Директория версии не найдена: {version_storage_dir}"

    expected_files = get_expected_files_from_manifest(manifest)
    missing_files = []
    for filename in expected_files:
        file_path = os.path.join(version_storage_dir, filename)
        if not os.path.isfile(file_path):
            missing_files.append(filename)

    if missing_files:
        return False, f"Отсутствуют файлы инсталляторов ({len(missing_files)} шт.): {', '.join(missing_files[:3])}..."

    if check_hashes:
        bad_hashes = []
        packages = manifest.get("packages") or {}
        for os_dict in packages.values():
            if not isinstance(os_dict, dict):
                continue
            for arch_dict in os_dict.values():
                if not isinstance(arch_dict, dict):
                    continue
                for pkg_list in arch_dict.values():
                    if not isinstance(pkg_list, list):
                        continue
                    for pkg in pkg_list:
                        if not isinstance(pkg, dict):
                            continue
                        filename = pkg.get("file")
                        expected = pkg.get("sha256")
                        if not filename or not expected:
                            continue
                        try:
                            actual = calculate_sha256(os.path.join(version_storage_dir, filename))
                        except Exception as e:
                            bad_hashes.append(f"{filename} (ошибка чтения: {e})")
                            continue
                        if actual != expected:
                            bad_hashes.append(filename)
        if bad_hashes:
            return False, (
                f"SHA256 не совпадает для {len(bad_hashes)} файл(ов): "
                f"{', '.join(bad_hashes[:3])}..."
            )

    return True, "OK"


def handle_channel_create(channel):
    """Создает или сбрасывает файл канала"""
    if not validate_channel(channel):
        print(f"❌ Ошибка: Неверное имя канала '{channel}'. Разрешены только: {', '.join(CONFIG['ALLOWED_CHANNELS'])}")
        return False

    root_dir = get_root_dir()
    try:
        os.makedirs(root_dir, exist_ok=True)
    except PermissionError:
        print(f"   ❌ Ошибка: Нет прав на создание директории '{root_dir}'.")
        print("   💡 Запустите скрипт с правами root или проверьте права на директорию.")
        return False
    except Exception as e:
        print(f"   ❌ Ошибка при создании директории '{root_dir}': {e}")
        return False

    filepath = os.path.join(root_dir, f"{channel}.json")

    if os.path.exists(filepath):
        print(f"⚠️  Файл канала '{channel}.json' уже существует.")
        print("⚠️  ВНИМАНИЕ: Перезапись удалит ВСЕ текущие правила и настройки этого канала!")
        if not ask_confirmation("Продолжить и перезаписать файл? (y/N): "):
            print("   ⏭️  Операция отменена пользователем.")
            return False

    initial_data = {
        "format": 1,
        "targets": {},
        "updates": []
    }

    if save_json_file(filepath, initial_data):
        print(f"   ✅ Канал '{channel}' успешно создан/сброшен: {filepath}")
        sign_json_file(filepath)
        return True
    return False


def handle_channel_latest(channel, version):
    """Устанавливает последнюю версию для канала с полной проверкой целостности"""
    if not validate_channel(channel):
        print(f"❌ Ошибка: Неверное имя канала '{channel}'.")
        return False
    if not validate_version(version):
        print(f"❌ Ошибка: Неверный формат версии '{version}'. Ожидается формат '3.a.b'.")
        return False

    is_valid, msg = validate_version_integrity(version)
    if not is_valid:
        print(f"❌ Ошибка: Версия '{version}' не прошла проверку целостности.")
        print(f"   Причина: {msg}")
        print("   💡 Сначала скачайте и подготовьте версию командой 'download'")
        return False

    root_dir = get_root_dir()
    filepath = os.path.join(root_dir, f"{channel}.json")

    channel_data = load_json_file(filepath)
    if not channel_data:
        print(f"   ❌ Файл канала не найден. Сначала создайте его: ./{get_script_name()} channel create {channel}")
        return False

    # Файл канала мог быть отредактирован вручную: не рассчитываем на наличие ключей
    if not isinstance(channel_data.get("targets"), dict):
        channel_data["targets"] = {}
    channel_data["targets"]["latest"] = version

    if save_json_file(filepath, channel_data):
        print(f"   ✅ Версия '{version}' успешно установлена как 'latest' для канала '{channel}'")
        sign_json_file(filepath)
        return True
    return False


def handle_channel_add(channel, source, target):
    """Добавляет правило обновления в канал с проверкой целостности целевой версии"""
    if not validate_channel(channel):
        print(f"❌ Ошибка: Неверное имя канала '{channel}'.")
        return False
    if not validate_version(source):
        print(f"❌ Ошибка: Неверный формат версии-источника '{source}'.")
        return False

    if target != "@latest" and not validate_version(target):
        print(f"❌ Ошибка: Неверный формат цели '{target}'. Ожидается версия '3.a.b' или '@latest'.")
        return False

    # Определяем, какую версию нужно проверять на целостность
    version_to_validate = target
    if target == "@latest":
        root_dir = get_root_dir()
        filepath = os.path.join(root_dir, f"{channel}.json")
        channel_data = load_json_file(filepath)

        if channel_data and "latest" in channel_data.get("targets", {}):
            version_to_validate = channel_data["targets"]["latest"]
        else:
            print(f"❌ Ошибка: Невозможно добавить правило с целью '@latest', так как метка 'latest' еще не установлена для канала '{channel}'.")
            print(f"   Сначала установите актуальную версию: ./{get_script_name()} channel {channel} latest <версия>")
            return False

    # Строгая проверка целостности целевой версии
    is_valid, msg = validate_version_integrity(version_to_validate)
    if not is_valid:
        print(f"❌ Ошибка: Целевая версия '{version_to_validate}' не прошла проверку целостности.")
        print(f"   Причина: {msg}")
        print("   💡 Нельзя добавить правило на версию, которая не имеет манифеста, директории или файлов.")
        print("   💡 Сначала скачайте и подготовьте версию командой 'download'")
        return False

    # Если проверка пройдена, добавляем правило
    root_dir = get_root_dir()
    filepath = os.path.join(root_dir, f"{channel}.json")
    channel_data = load_json_file(filepath)

    if not channel_data:
        print(f"   ❌ Файл канала не найден. Сначала создайте его: ./{get_script_name()} channel create {channel}")
        return False

    # Удаляем существующее правило для этого источника (должен быть только один entry per released version)
    updates_list = channel_data.get("updates")
    if not isinstance(updates_list, list):
        updates_list = []
    original_len = len(updates_list)
    channel_data["updates"] = [u for u in updates_list if u.get("source") != source]
    replaced = original_len > len(channel_data["updates"])

    # Добавляем новое правило
    channel_data["updates"].append({"source": source, "target": target})

    if save_json_file(filepath, channel_data):
        if replaced:
            print(f"   ⚠️  Предыдущее правило для источника '{source}' было заменено.")
        print(f"   ✅ Добавлено правило обновления: {source} -> {target} в канале '{channel}'")
        print(f"   ℹ️  Целевая версия '{version_to_validate}' успешно прошла проверку целостности.")
        sign_json_file(filepath)
        return True
    return False


def handle_channel_remove(channel, source):
    """Удаляет правило обновления из канала"""
    if not validate_channel(channel):
        print(f"❌ Ошибка: Неверное имя канала '{channel}'.")
        return False
    if not validate_version(source):
        print(f"❌ Ошибка: Неверный формат версии-источника '{source}'.")
        return False

    root_dir = get_root_dir()
    filepath = os.path.join(root_dir, f"{channel}.json")
    channel_data = load_json_file(filepath)

    if not channel_data:
        print("   ❌ Файл канала не найден.")
        return False

    original_len = len(channel_data.get("updates", []))
    channel_data["updates"] = [u for u in channel_data.get("updates", []) if u.get("source") != source]

    if len(channel_data["updates"]) == original_len:
        print(f"   ⚠️  Правило для источника '{source}' не найдено в канале '{channel}'.")
        return False

    if save_json_file(filepath, channel_data):
        print(f"   ✅ Правило обновления для источника '{source}' удалено из канала '{channel}'")
        sign_json_file(filepath)
        return True
    return False


def handle_channel_list(channel):
    """Выводит текущую конфигурацию канала с проверкой подписей"""
    if not validate_channel(channel):
        print(f"❌ Ошибка: Неверное имя канала '{channel}'.")
        return False

    root_dir = get_root_dir()
    versions_dir = get_versions_dir()
    filepath = os.path.join(root_dir, f"{channel}.json")
    channel_data = load_json_file(filepath)

    if not channel_data:
        print(f"   ❌ Файл канала '{channel}.json' не найден.")
        return False
    if not isinstance(channel_data, dict):
        print(f"   ❌ Файл канала '{channel}.json' имеет неверную структуру (ожидался объект).")
        return False

    print(f"\n📊 Конфигурация канала: {channel.upper()}")
    print("-" * 50)

    targets = channel_data.get("targets")
    if not isinstance(targets, dict):
        targets = {}
    print("🎯 Цели (targets):")
    if not targets:
        print("   (пусто)")
    else:
        for key, value in targets.items():
            print(f"   - {key}: {value}")

    updates = channel_data.get("updates")
    if not isinstance(updates, list):
        updates = []
    print("\n🔄 Правила обновлений (updates):")
    if not updates:
        print("   (пусто)")
    else:
        # Сортировка правил по полю source в числовом (версионном) порядке
        sorted_updates = sorted(
            updates,
            key=lambda x: version_sort_key(x.get("source") if isinstance(x, dict) else "")
        )
        for rule in sorted_updates:
            if not isinstance(rule, dict):
                continue
            print(f"   - {rule.get('source')} -> {rule.get('target')}")
    print("-" * 50)

    # ==========================================================================
    # ПРОВЕРКА ПОДПИСЕЙ
    # ==========================================================================
    print("\n🔐 Проверка подписей:")

    # 1. Проверка подписи JSON канала
    status, msg = verify_json_file(filepath)
    sig_names = format_signature_names(filepath)
    if status is True:
        print(f"   ✅ {channel}.json          : {msg} [{sig_names}]")
    elif status is False:
        print(f"   ❌ {channel}.json          : {msg} [{sig_names}]")
    else:
        print(f"   ⚠️  {channel}.json          : пропуск ({msg})")

    # 2. Сбор всех целевых версий для проверки их манифестов
    versions_to_verify = set()
    if "latest" in targets:
        versions_to_verify.add(targets["latest"])
    for rule in updates:
        if not isinstance(rule, dict):
            continue
        target = rule.get("target")
        if target and target != "@latest" and validate_version(target):
            versions_to_verify.add(target)

    if not versions_to_verify:
        print("   ℹ️  Целевые версии не заданы, нечего проверять.")
    else:
        for ver in sorted(versions_to_verify, key=version_sort_key, reverse=True):
            manifest_path = os.path.join(versions_dir, f"{ver}.json")
            if not os.path.isfile(manifest_path):
                print(f"   ⚠️  {ver}.json        : манифест отсутствует")
                continue

            status, msg = verify_json_file(manifest_path)
            sig_names = format_signature_names(manifest_path)
            if status is True:
                print(f"   ✅ {ver}.json        : {msg} [{sig_names}]")
            elif status is False:
                print(f"   ❌ {ver}.json        : {msg} [{sig_names}]")
            else:
                print(f"   ⚠️  {ver}.json        : пропуск ({msg})")

    print("-" * 50 + "\n")
    return True


def handle_repo_check():
    """Комплексная проверка целостности всей конфигурации репозитория"""
    print("\n" + "="*80)
    print("🔍 ПРОВЕРКА КОНФИГУРАЦИИ РЕПОЗИТОРИЯ")
    print("="*80)

    root_dir = get_root_dir()
    versions_dir = get_versions_dir()

    issues = []

    # 1. Проверка наличия всех трех файлов каналов
    print("\n📂 1. Проверка файлов каналов:")
    for ch in CONFIG["ALLOWED_CHANNELS"]:
        ch_file = os.path.join(root_dir, f"{ch}.json")
        if os.path.isfile(ch_file):
            print(f"   ✅ {ch}.json найден")
        else:
            print(f"   ❌ {ch}.json ОТСУТСТВУЕТ")
            issues.append(f"Отсутствует файл канала: {ch}.json")

    # 2. Сбор всех целевых версий из конфигурации каналов
    versions_to_check = set()
    print("\n📂 2. Анализ правил каналов:")
    for ch in CONFIG["ALLOWED_CHANNELS"]:
        ch_file = os.path.join(root_dir, f"{ch}.json")
        if not os.path.isfile(ch_file):
            continue

        ch_data = load_json_file(ch_file)
        if not ch_data or not isinstance(ch_data, dict):
            if os.path.isfile(ch_file):
                issues.append(f"Файл канала не читается как JSON-объект: {ch}.json")
            continue

        # Проверка targets.latest
        ch_targets = ch_data.get("targets")
        if not isinstance(ch_targets, dict):
            ch_targets = {}
        if "latest" in ch_targets:
            ver = ch_targets["latest"]
            versions_to_check.add(ver)
            print(f"   ℹ️  Канал '{ch}': latest -> {ver}")

        # Сортируем правила для красивого вывода при проверке
        updates = ch_data.get("updates")
        if not isinstance(updates, list):
            updates = []
        sorted_updates = sorted(
            updates,
            key=lambda x: version_sort_key(x.get("source") if isinstance(x, dict) else "")
        )

        for rule in sorted_updates:
            if not isinstance(rule, dict):
                continue
            target = rule.get("target")
            if target and target != "@latest" and validate_version(target):
                versions_to_check.add(target)
                print(f"   ℹ️  Канал '{ch}': правило {rule.get('source')} -> {target}")
            elif target == "@latest":
                print(f"   ℹ️  Канал '{ch}': правило {rule.get('source')} -> @latest (проверяется через latest)")

    # 3. Проверка целостности каждой уникальной целевой версии
    print("\n📦 3. Проверка целостности целевых версий:")
    if not versions_to_check:
        print("   ⚠️  Целевые версии не найдены в конфигурации каналов.")
    else:
        for ver in sorted(versions_to_check, key=version_sort_key, reverse=True):
            print(f"\n   🔹 Версия: {ver}")
            is_valid, msg = validate_version_integrity(ver)
            if is_valid:
                print("      ✅ Целостность подтверждена (манифест, директория и все файлы на месте)")
            else:
                print(f"      ❌ ОШИБКА: {msg}")
                issues.append(f"Версия {ver}: {msg}")

            # Соответствие манифеста требованиям README Aspia
            manifest_path = os.path.join(versions_dir, f"{ver}.json")
            manifest = load_json_file(manifest_path)
            if manifest:
                problems = validate_manifest(manifest)
                if problems:
                    print(f"      ❌ Манифест не соответствует требованиям ({len(problems)}):")
                    for problem in problems:
                        print(f"         - {problem}")
                    issues.append(
                        f"Манифест {ver}.json не соответствует требованиям: {problems[0]}"
                    )
                else:
                    print("      ✅ Манифест соответствует требованиям README")
            else:
                issues.append(f"Манифест {ver}.json не читается")

    # ==========================================================================
    # 4. ПРОВЕРКА НАЛИЧИЯ ФАЙЛОВ ПОДПИСИ
    # ==========================================================================

    print("\n🔐 4. Проверка наличия файлов подписи:")
    json_files_to_check = []

    # JSON каналов
    for ch in CONFIG["ALLOWED_CHANNELS"]:
        ch_file = os.path.join(root_dir, f"{ch}.json")
        if os.path.isfile(ch_file):
            json_files_to_check.append(ch_file)

    # Манифесты целевых версий
    for ver in versions_to_check:
        manifest_path = os.path.join(versions_dir, f"{ver}.json")
        if os.path.isfile(manifest_path):
            json_files_to_check.append(manifest_path)

    if not json_files_to_check:
        print("   ℹ️  Нет JSON файлов для проверки подписей.")
    else:
        for json_file in json_files_to_check:
            base = os.path.basename(json_file)
            sig_ok, sig_msg = validate_signatures_file(json_file)

            if sig_ok:
                print(f"   ✅ {base:20s} : .signatures (схема 2)")
            elif not os.path.isfile(json_file + ".signatures"):
                print(f"   ❌ {base:20s} : НЕТ ФАЙЛА ПОДПИСИ")
                issues.append(f"Нет файла .signatures: {base}")
            else:
                print(f"   ❌ {base:20s} : .signatures некорректен")
                print(f"      ❌ {sig_msg}")
                issues.append(f"Некорректный .signatures: {base} ({sig_msg})")

    # ==========================================================================
    # 5. ПРОВЕРКА ПОДПИСЕЙ ВСЕХ JSON ФАЙЛОВ
    # ==========================================================================
    print("\n🔐 5. Проверка подписей JSON файлов:")
    for json_file in json_files_to_check:
        base = os.path.basename(json_file)
        status, msg = verify_json_file(json_file)
        sig_names = format_signature_names(json_file)
        if status is True:
            print(f"   ✅ {base:20s} : {msg} [{sig_names}]")
        elif status is False:
            print(f"   ❌ {base:20s} : {msg} [{sig_names}]")
            issues.append(f"Невалидная подпись: {base} ({msg})")
        else:
            print(f"   ⚠️  {base:20s} : пропуск ({msg})")

    # Итоговый отчет
    print("\n" + "="*80)
    print("📊 ИТОГОВЫЙ ОТЧЕТ")
    print("="*80)
    if not issues:
        print("   ✅ Все проверки пройдены успешно. Репозиторий настроен корректно.")
    else:
        print(f"   ❌ Обнаружено проблем: {len(issues)}")
        for issue in issues:
            print(f"      - {issue}")
        print("\n   💡 Используйте команду 'download <версия>' для исправления отсутствующих файлов.")
        print("   💡 Если проблемы только с подписями, используйте команду 'resign' для их восстановления.")
    print("="*80 + "\n")

    return not issues


def setup_console_output():
    """
    Делает вывод устойчивым к не-UTF8 консолям и перенаправлению в файл.
    Без этого print() с эмодзи падает с UnicodeEncodeError при запуске из cron
    или при перенаправлении вывода в файл с кодировкой, отличной от UTF-8.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main():
    global CONFIG

    setup_console_output()

    if len(sys.argv) < 2:
        print_manual()
        sys.exit(0)

    command = sys.argv[1]

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ CREATEVARS (без проверки конфигурации)
    # ==========================================================================
    if command == "createvars":
        success = handle_create_vars()
        sys.exit(0 if success else 1)

    # ==========================================================================
    # ПРОВЕРКА КОНФИГУРАЦИИ ДЛЯ ВСЕХ ОСТАЛЬНЫХ КОМАНД
    # ==========================================================================
    config, error = load_config()
    if error:
        print(f"❌ Ошибка конфигурации: {error}")
        print("\n💡 Для создания файла с настройками по умолчанию выполните команду:")
        print(f"   ./{get_script_name()} createvars\n")
        sys.exit(1)

    CONFIG = config

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ CHECK
    # ==========================================================================
    if command == "check":
        success = handle_repo_check()
        sys.exit(0 if success else 1)

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ RESIGN (восстановление подписей)
    # ==========================================================================
    if command == "resign":
        success = handle_resign()
        sys.exit(0 if success else 1)

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ SIGAUTO (загрузка официального stable.json + подписей)
    # ==========================================================================
    if command == "sigauto":
        success = handle_sig_auto()
        sys.exit(0 if success else 1)

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ SHA256 (пересчёт хэшей и манифест вручную)
    # ==========================================================================
    if command == "sha256":
        if len(sys.argv) < 3:
            print("❌ Ошибка: Не указана версия.")
            print(f"   Использование: ./{get_script_name()} sha256 <версия>")
            sys.exit(1)
        success = handle_sha256_version(sys.argv[2])
        sys.exit(0 if success else 1)

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ CHANNEL
    # ==========================================================================
    if command == "channel":
        if len(sys.argv) < 3:
            print("❌ Ошибка: Не указано действие или имя канала.")
            print_manual()
            sys.exit(1)

        subcommand = sys.argv[2]
        channel_success = True

        if subcommand == "create":
            if len(sys.argv) < 4:
                print("❌ Ошибка: Не указано имя канала.")
                print(f"   Использование: ./{get_script_name()} channel create <канал>")
                sys.exit(1)
            channel_success = handle_channel_create(sys.argv[3])

        elif subcommand in CONFIG["ALLOWED_CHANNELS"]:
            channel = subcommand
            if len(sys.argv) < 4:
                print(f"❌ Ошибка: Не указано действие для канала '{channel}'.")
                print("   Доступные действия: latest, add, remove, list")
                sys.exit(1)

            action = sys.argv[3]

            if action == "latest":
                if len(sys.argv) < 5:
                    print("❌ Ошибка: Не указана версия.")
                    print(f"   Использование: ./{get_script_name()} channel {channel} latest <версия>")
                    sys.exit(1)
                channel_success = handle_channel_latest(channel, sys.argv[4])

            elif action == "add":
                if len(sys.argv) < 6:
                    print("❌ Ошибка: Не указаны источник и цель.")
                    print(f"   Использование: ./{get_script_name()} channel {channel} add <источник> <цель>")
                    sys.exit(1)
                channel_success = handle_channel_add(channel, sys.argv[4], sys.argv[5])

            elif action == "remove":
                if len(sys.argv) < 5:
                    print("❌ Ошибка: Не указан источник.")
                    print(f"   Использование: ./{get_script_name()} channel {channel} remove <источник>")
                    sys.exit(1)
                channel_success = handle_channel_remove(channel, sys.argv[4])

            elif action == "list":
                channel_success = handle_channel_list(channel)

            else:
                print(f"❌ Неизвестное действие '{action}' для канала.")
                print("   Доступные действия: latest, add, remove, list")
                sys.exit(1)

        else:
            print(f"❌ Неизвестная подкоманда или неверное имя канала: '{subcommand}'")
            print(f"   Разрешенные каналы: {', '.join(CONFIG['ALLOWED_CHANNELS'])}")
            print("   Используйте 'create' для создания нового канала.")
            sys.exit(1)

        sys.exit(0 if channel_success else 1)

    # ==========================================================================
    # ОБРАБОТКА КОМАНДЫ DOWNLOAD
    # ==========================================================================
    if command != "download":
        print(f"❌ Неизвестная команда: '{command}'")
        print_manual()
        sys.exit(1)

    if len(sys.argv) < 3:
        print("❌ Ошибка: Не указана версия.")
        print_manual()
        sys.exit(1)

    version = sys.argv[2]

    if not validate_version(version):
        print(f"❌ Ошибка: Неверный формат версии '{version}'.")
        print("   Версия должна соответствовать формату '3.a.b' (например, 3.1.2).")
        sys.exit(1)

    storage_dir = get_storage_dir()
    versions_dir = get_versions_dir()
    version_storage_dir = os.path.join(storage_dir, version)

    # Создаем необходимые директории
    for d in [version_storage_dir, versions_dir]:
        try:
            os.makedirs(d, exist_ok=True)
        except PermissionError:
            print(f"❌ Ошибка: Нет прав для создания директории '{d}'. Запустите от имени root или проверьте права.")
            sys.exit(1)

    print(f"📁 Директория хранения  : {version_storage_dir}")
    print(f"📁 Директория манифестов: {versions_dir}")

    # ЭТАП 1: СКАЧИВАНИЕ И ВЫЧИСЛЕНИЕ ХЭШЕЙ
    print("\n" + "="*80)
    print("🚀 ЭТАП 1: Скачивание и обработка файлов")
    print("="*80)

    download_map = CONFIG["DOWNLOAD_MAP"]
    base_github_url = "https://github.com/dchapyshev/aspia/releases/download"

    manifest = {
        "format": 1,
        "version": version,
        "description": f"Aspia {version} release",
        "path": CONFIG["UPDATE_BASE_URL"].rstrip('/') + "/" + version,
        "packages": {}
    }

    # Манифест наполняется только успешно обработанными файлами: записи с
    # пустым sha256 сделали бы манифест невалидным для клиентов Aspia.
    success_count = 0
    fail_count = 0

    for component, platforms in download_map.items():
        if component not in DEFAULT_COMPONENTS:
            print(f"   ⚠️  Компонент '{component}' отсутствует в спецификации Aspia, пропуск.")
            continue
        for platform, extensions in platforms.items():
            for ext in extensions:
                filename = f"aspia-{component}-{version}-{platform}.{ext}"
                url = f"{base_github_url}/v{version}/{filename}"
                dest_path = os.path.join(version_storage_dir, filename)
                sha256_file_path = dest_path + ".sha256"

                print(f"\n📦 Файл: {filename}")

                file_exists = os.path.exists(dest_path)
                if file_exists:
                    print("   ├─ Статус : Уже существует (пропуск скачивания)")
                    download_success = True
                else:
                    print("   ├─ Статус : Загрузка...")
                    download_success, msg = download_file(url, dest_path)
                    if download_success:
                        print("   ├─ Статус : Успешно скачано")
                    else:
                        print(f"   ├─ Статус : ❌ Ошибка ({msg})")
                        fail_count += 1
                        continue

                print("   ├─ SHA256 : Вычисление хэша...")
                try:
                    sha256_hash = calculate_sha256(dest_path)
                    print(f"   │           {sha256_hash}")
                except Exception as e:
                    print(f"   │           ❌ Ошибка вычисления хэша: {e}")
                    fail_count += 1
                    continue

                try:
                    with open(sha256_file_path, "w", encoding="utf-8") as f:
                        f.write(f"{sha256_hash}  {filename}\n")
                    print(f"   └─ Файл   : Сохранен {os.path.basename(sha256_file_path)}")
                except Exception as e:
                    print(f"   └─ Файл   : ❌ Ошибка сохранения .sha256 ({e})")
                    fail_count += 1
                    continue

                os_name = get_os_from_ext(ext)
                if os_name == "unknown":
                    print(f"   ├─ Статус : ⚠️  Неизвестное расширение '{ext}', пропуск")
                    continue

                manifest["packages"].setdefault(component, {})
                manifest["packages"][component].setdefault(os_name, {})
                manifest["packages"][component][os_name].setdefault(platform, [])
                manifest["packages"][component][os_name][platform].append({
                    "format": ext,
                    "file": filename,
                    "sha256": sha256_hash
                })

                success_count += 1

    # Удаляем пустые ветки, чтобы в манифесте не оставались пустые объекты
    for comp in list(manifest["packages"].keys()):
        if not manifest["packages"][comp]:
            del manifest["packages"][comp]
            continue
        for os_name in list(manifest["packages"][comp].keys()):
            if not manifest["packages"][comp][os_name]:
                del manifest["packages"][comp][os_name]
                continue
            for arch in list(manifest["packages"][comp][os_name].keys()):
                if not manifest["packages"][comp][os_name][arch]:
                    del manifest["packages"][comp][os_name][arch]

    if success_count == 0:
        print("\n❌ Ни одного файла не удалось скачать. Манифест не будет создан.")
        print("   💡 Проверьте доступность релиза на GitHub и повторите запуск.")
        print("="*80 + "\n")
        return False

    # ЭТАП 2: ОЧИСТКА УСТАРЕВШИХ ФАЙЛОВ
    # Выполняется только после успешной обработки файлов, чтобы неудачный
    # запуск не уничтожил ранее подготовленную версию.
    print("\n" + "="*80)
    print("🧹 ЭТАП 2: Проверка и очистка устаревших файлов")
    print("="*80)

    expected_files = set()
    for component, platforms in download_map.items():
        for platform, extensions in platforms.items():
            for ext in extensions:
                filename = f"aspia-{component}-{version}-{platform}.{ext}"
                expected_files.add(filename)
                expected_files.add(filename + ".sha256")
                # Файлы подписи инсталляторов не должны удаляться очисткой
                expected_files.add(filename + ".signatures")

    cleaned_count = 0
    if os.path.isdir(version_storage_dir):
        for item in os.listdir(version_storage_dir):
            item_path = os.path.join(version_storage_dir, item)
            # Не трогаем каталоги и симлинки: удаляем только обычные файлы
            if os.path.islink(item_path) or not os.path.isfile(item_path):
                continue
            if item in expected_files:
                continue
            try:
                os.remove(item_path)
                print(f"   🗑️  Удален устаревший файл: {item}")
                cleaned_count += 1
            except Exception as e:
                print(f"   ⚠️  Не удалось удалить {item}: {e}")

    if cleaned_count == 0:
        print("   ✅ Устаревшие файлы не найдены, директория чиста.")
    else:
        print(f"   ✅ Очистка завершена. Удалено файлов: {cleaned_count}")

    # ЭТАП 3: ГЕНЕРАЦИЯ JSON МАНИФЕСТА
    print("\n" + "="*80)
    print("📄 ЭТАП 3: Генерация JSON манифеста")
    print("="*80)

    json_filename = f"{version}.json"
    json_filepath = os.path.join(versions_dir, json_filename)

    if save_json_file(json_filepath, manifest):
        print(f"   ✅ Манифест успешно сохранен: {json_filepath}")
        sign_json_file(json_filepath)
    else:
        fail_count += 1

    # ИТОГОВЫЙ ОТЧЕТ
    print("\n" + "="*80)
    print("📊 ЗАВЕРШЕНИЕ РАБОТЫ")
    print("="*80)
    print(f"   ✅ Успешно обработано файлов : {success_count}")
    print(f"   ❌ Ошибки или пропуски       : {fail_count}")
    print(f"   🗑️  Удалено устаревших файлов: {cleaned_count}")
    print(f"   📁 Директория хранения       : {version_storage_dir}")
    print(f"   📄 Путь к манифесту версии   : {json_filepath}")
    print("="*80 + "\n")

    return fail_count == 0


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)


