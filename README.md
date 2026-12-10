# Aspia Update Manager

[![Python](https://img.shields.io/badge/Python-3.x-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-GPL--3.0-green.svg)](LICENSE)

**Aspia Update Manager** — это удобный конфигуратор сервера обновлений для **Aspia 3.x.x**. 
Инструмент поддерживает(должен)  версии > Aspia 3.7.1
("Это форк с канала https://github.com/lumian/aspia-update-manager)
сильно переписал для себя, чтобы работал ТОЛЬКО с подписью версии 2

Бинарник aspia_signer взял у https://github.com/dchapyshev
Все писал не сам. ИИ.

```
Требования для сервера обновлений взял здесь "https://github.com/dchapyshev/aspia/blob/master/source/base/update/README.md"
```

---

---

## ⚙️ Требования

Для корректной работы инструмента необходимо:
- **Python 3.x**
- **Модуль `cryptography`**: **Обязателен** 
  - В системах на базе Debian/Ubuntu установите системный пакет:  
    ```bash
    sudo apt install python3-cryptography
    ```
  - Либо установите через Python-менеджер пакетов:  
    ```bash
    pip install cryptography
    ```

---

## 💻 Использование

Запустите скрипт без аргументов для вывода справки:
```bash
./aspia_manager.py
```

### Управление релизами
```bash
./aspia_manager.py download <версия>   # Скачать файлы, удалить лишнее и создать манифест версии
./aspia_manager.py sha256 <версия>                     # Пересчитать SHA256 и дополнить манифест вручную. Можно самому созать папку с обновлениями  <версия>, посчитать файлам sha256, поправить манифес,подписать.
```

### Управление каналами обновлений
```bash
./aspia_manager.py channel create <канал>              # Создать или сбросить канал (stable, beta, alpha)
./aspia_manager.py channel <канал> latest <версия>     # Установить последнюю версию для канала
./aspia_manager.py channel <канал> add <источник> <цель> # Добавить правило обновления (напр., 3.0.37 @latest)
./aspia_manager.py channel <канал> remove <источник>   # Удалить правило обновления для версии-источника
./aspia_manager.py channel <канал> list                # Показать текущую конфигурацию канала
./aspia_manager.py sigauto                             # Скачать официальный stable.json в TARGET_ROOT_DIR

```

### Проверка и восстановление целостности
```bash
./aspia_manager.py check    # Проверить целостность всей конфигурации репозитория и подписи
./aspia_manager.py resign   # Переподписать все JSON-манифесты в репозитории одной командой
./aspia_manager.py sigauto  # Скачать официальный stable.json в TARGET_ROOT_DIR
```

---

## 📖 Параметры команд

| Параметр | Описание | Пример |
|----------|----------|--------|
| `<канал>` | Имя канала обновлений. Допустимые значения: `stable`, `beta`, `alpha`. | `stable` |
| `<версия>` | Версия Aspia в формате `3.a.b`. | `3.1.2` |
| `<источник>` | Версия, с которой выполняется обновление. | `3.0.37` |
| `<цель>` | Целевая версия назначения или специальная метка `@latest`. | `@latest` или `3.1.2` |

### Примеры использования
```bash
./aspia_manager.py createvars
./aspia_manager.py download 3.7.1
./aspia_manager.py channel create stable
./aspia_manager.py channel stable latest 3.7.1
./aspia_manager.py channel stable add 3.0.37 @latest
./aspia_manager.py channel stable list
./aspia_manager.py check
./aspia_manager.py resign
```

```bash
./aspia_manager.py download 3.7.1
./aspia_manager.py sigauto                             # Скачать официальный stable.json в TARGET_ROOT_DIR
./aspia_manager.py resign
./aspia_manager.py check
```

---

## ⚙️ Настройка

Все основные параметры хранятся в файле `.vars` в формате JSON, который находится в той же директории, что и скрипт. Если файл отсутствует, скрипт предложит создать его автоматически.

**Основные параметры `.vars`:**

| Параметр | Описание |
|----------|----------|
| `TARGET_ROOT_DIR` | Корневая директория сервера обновлений. |
| `TARGET_STORAGE_DIR` | Абсолютный путь к директории хранения инсталляторов. |
| `UPDATE_BASE_URL` | Публичный URL-путь к директории `storage`. |
| `ASPIA_SIGNER_PATH` | Путь к утилите `aspia_signer.py` (допускается относительный путь). |
| `PRIVATE_KEY_PATH` | Путь к приватному ключу для подписи манифестов (допускается относительный путь). |
| `DOWNLOAD_MAP` | Словарь, определяющий необходимые компоненты, платформы и расширения файлов для загрузки. |

---

## 🔑 Автономная подпись файлов (`aspia_signer`)

В комплект входит автономный Python-скрипт `aspia_signer`, не привязанный к основной кодовой базе Aspia. Он полностью совместим с командами официального `aspia_signer` и позволяет:
- Генерировать приватный ключ в формате PEM.
- Отображать публичный ключ при создании приватного ключа.
- Подписывать JSON-файлы манифестов в соответствии со стандартами Aspia.

> **Важно:** Для работы `aspia_signer.py` критически необходимо наличие установленного модуля `cryptography` (см. раздел [Требования](#-требования)).

---

## 📄 Лицензия

Этот проект распространяется под лицензией [GPL-3.0](LICENSE).

*Примечание: весь код написан с помощью ИИ под чутким присмотром [@lumian](https://github.com/lumian)*
