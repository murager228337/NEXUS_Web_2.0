# NEXUS IT Support System — v2.0

Веб-система управления IT-заявками на **Flask, SQLite, HTML и CSS** с нормализованной базой данных (3НФ), расширенным набором паттернов GoF и комплексной защитой (DevSecOps).

## Запуск на Windows

1. Откройте папку с проектом (`NEXUS_Web_2.0`) в VS Code или PyCharm.
2. В терминале выполните:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\activate
   python -m pip install -r requirements.txt
   python app.py
   ```
3. Откройте в браузере [http://127.0.0.1:5000](http://127.0.0.1:5000)

Если активация окружения запрещена PowerShell, можно запускать команды напрямую:
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

## Учётные записи

Захардкоженные демонстрационные пароли удалены в целях безопасности. При первом запуске на пустой базе создаётся файл `support.db` и автоматически генерируются начальные аккаунты со случайными паролями.

## Важно

Для размещения в интернете рекомендуется использовать постоянный `SECRET_KEY` через переменные окружения, HTTPS и production WSGI-сервер (например, Waitress или Gunicorn). Не публикуйте локальную базу `support.db` и файлы с учётными данными в открытых репозиториях.


## Ссылка на видео:
https://github.com/murager228337/NEXUS_Web_2.0/releases/tag/v2.0

## Ссылка на видео защиты проекта:
https://github.com/murager228337/NEXUS_Web_2.0/releases/tag/v2.0.0
