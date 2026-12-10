---
tags:
  - aspia
  - nginx
---

ставлю нужные пакеты
```
apt update  && apt install git python3-cryptography
```

качаю с проекта aspia_manager.py и aspia_signer
распаковываю
```
mkdir aspia-update-manager
cd aspia-update-manager
wget https://github.com/Prianik/upaspia/raw/refs/heads/main/aspia_signer.tar.xz
tar -xJvf aspia_signer.tar.xz
rm aspia_signer.tar.xz
wget https://github.com/Prianik/upaspia/raw/refs/heads/main/aspia_manager.py
chmod 777 *.py
```


генерую приватный и публичные ключи для подписи и кладу их в  keys
```
mkdir keys
./aspia_signer genkey keys/private.key > keys/pub.key
```

Создаю файл с переменными
```
./aspia_manager.py createvars
```

Правлю его. Оставляю только нужное.
```
nano  .vars
```

```
{
    "TARGET_ROOT_DIR": "/var/www/html/aspia/",
    "TARGET_STORAGE_DIR": "/var/www/html/aspia/updates/storage/",
    "UPDATE_BASE_URL": "https://upaspia.test.ru/updates/",
    "ASPIA_SIGNER_PATH": "./aspia_signer.py",
    "PRIVATE_KEY_PATH": "./keys/private.key",
    "DOWNLOAD_MAP": {
        "host": {
            "x86": [
                "msi"
            ],
            "x86_64": [
                "msi"
            ]
        },
        "router": {
            "x86_64": [
                "deb"
            ]
        },
        "relay": {
            "x86_64": [
                "deb"
            ]
        }
    },
    "ALLOWED_CHANNELS": [
        "stable"
    ]
}
```

Смотрю какие версии мне нужно скачать на оригинальном сайте
[[https://aspia.org/updates/stable.json]]
качаю файлы
```
./aspia_manager.py download 3.7.1
```

создаю канал  stable
```
./aspia_manager.py channel create stable
```

качаю с оригинального сайта stable.json (чтобы самому не делать)
```
./aspia_manager.py sigauto
```

подписываю скаченный фал 
```
./aspia_manager.py resign
```

проверяю
```
./aspia_manager.py channel stable list
./aspia_manager.py check
```


создаю файл конфигурации для NGINX
```
nano /etc/nginx/sites-available/upaspia.test.ru
```

```
server {
    listen 80;
    server_name upaspia.test.ru;

    root /var/www/html/aspia;
    index index.html index.htm;

    location / {
        try_files $uri $uri/ =404;
    }
}
```

создаю симлинк фала /etc/nginx/sites-available/upaspia.test.ru в /etc/nginx/sites-enabled
```
sudo ln -s /etc/nginx/sites-available/upaspia.test.ru /etc/nginx/sites-enabled/
```

```
sudo nginx -t
sudo systemctl restart nginx
```

у меня сайт за реверсивным прокси. Сертификат выпускаю на нем 



