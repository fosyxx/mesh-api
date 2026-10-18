# mesh-parser — сбор данных МЭШ (school.mos.ru) без автологина

Клиент и демон для получения расписания, домашних заданий и оценок из
[МЭШ](https://school.mos.ru/) через библиотеку
[MOSDiary](https://github.com/vra000/MOSDiary).

Автоматический ввод логина/пароля не используется — только уже выданная
сессия (`aupd_token`) или вход по QR-коду Mos ID.

```
mesh_client.py   — библиотека + CLI: расписание, ДЗ, оценки, профиль
mesh_daemon.py   — демон: сам обновляет кэш по расписанию и отдаёт его по HTTP
mesh_doctor.py   — диагностика окружения и доступа к API (запускать на сервере)
```

## Требования

* **Python 3.11+** (mosdiary использует `StrEnum`; на 3.10 и ниже он не ставится)
* `mosdiary >= 0.3.2` — начиная с этой версии есть `aupd_refresh_token`
  (на более старых версиях клиент падает с `TypeError`)

## Установка

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -r requirements.txt
```

Проверить, что всё встало правильно:

```bash
python3 mesh_doctor.py --skip-network
```

## Получение токена

Токен — это cookie `aupd_token` из браузера. Варианты:

1. **QR-вход (рекомендуется).** Откроется ссылка, подтвердите вход в приложении Mos ID:

   ```bash
   python3 mesh_client.py qr-login
   ```

   Токены сохранятся в `~/.mesh_session.json`.

2. **Из браузера.** Войдите на `school.mos.ru` → DevTools → Application → Cookies →
   скопируйте `aupd_token` (и `aupd_refresh_token`, если есть) и положите в `.env`:

   ```ini
   MESH_AUPD_TOKEN=...
   MESH_AUPD_REFRESH_TOKEN=...
   ```

## Использование

```bash
python3 mesh_client.py students        # список детей
python3 mesh_client.py homework --days 14
python3 mesh_client.py lessons --days 7
python3 mesh_client.py marks
python3 mesh_client.py all --pretty --out all.json
python3 mesh_client.py refresh         # обновить токены
```

Демон (кэш + HTTP API на `:8000`):

```bash
cp .env.example .env      # заполнить токен
python3 mesh_daemon.py
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/homework
```

**Порядок работы демона:**

1. поднимается HTTP API (клиент сразу может читать кэш);
2. выполняется **стартовая синхронизация** — демон ВСЕГДА забирает ДЗ,
   расписание и оценки, независимо от того, есть ли уже кэш на диске;
3. только после этого включается работа по расписанию (ДЗ — каждый час,
   расписание и оценки — раз в сутки).

Разовый запуск (забрать данные и выйти — удобно для cron или проверки):

```bash
MESH_ONCE=1 python3 mesh_daemon.py
```

Эндпоинты: `/health`, `/status`, `/homework`, `/lessons`, `/marks`,
`/date-marks`, `/all`.

---

## Диагностика: «скрипт не работает, а curl — работает»

Это самая частая ситуация. Важно понимать: `curl` из вашего скриншота ходил на
**`www.mos.ru`** (главная страница сайта), а скрипт ходит на
**`school.mos.ru/api/...`** (другой хост, другой защитный контур, JSON вместо HTML).
Поэтому «curl работает» ничего не говорит о работоспособности API.

### Шаг 1. Проверить именно API одной командой

```bash
curl -sS -o /tmp/ans.txt -w 'HTTP %{http_code}\n' \
  -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36" \
  -H 'Accept: application/json, text/plain, */*' \
  -H 'X-mes-subsystem: familyweb' \
  https://school.mos.ru/api/family/web/v1/profile
head -c 300 /tmp/ans.txt
```

Интерпретация:

| Ответ | Значит | Что делать |
|---|---|---|
| `401` | сеть и TLS в порядке, API живой, нет/невалиден токен | обновить токен (`qr-login` / `refresh`) |
| `200` + JSON | всё работает | проблема в Python-окружении, переходите к шагу 2 |
| `403` | IP заблокирован антиботом (Raptor) или нет прав | см. «Блокировка по IP» ниже |
| `429` | лимит запросов | снизить частоту опроса |
| HTML вместо JSON | антибот-заглушка | см. «Блокировка по IP» |
| `000` / таймаут | нет сети до `school.mos.ru` | см. «Сеть» |

### Шаг 2. Запустить встроенную диагностику

```bash
python3 mesh_doctor.py
```

Скрипт проверяет Python и версии библиотек, наличие токена, DNS, TCP, TLS и
сертификаты, делает запрос к API тремя способами (urllib / curl / aiohttp),
сверяет часы сервера с часами МЭШ и печатает конкретную причину с командой
для исправления. Если задан `MESH_PROXY`, доктор **сначала** проверяет прокси:
доступен ли он, принимает ли логин/пароль и доходит ли через него запрос до МЭШ
(тем же способом, что и демон, и через curl). Тогда недоступность школы
«напрямую» показывается как справочная, а не как ошибка.

Только локальные проверки (без сети): `--skip-network`.
Машиночитаемый вывод (на stdout только JSON): `--json`.

**Отчёт можно публиковать:** токены, логины/пароли прокси и тела ответов
(там могут быть личные данные) не выводятся. Токен показывается только как длина
и короткий sha256-хеш, прокси — как `http://***:***@host:port`. Маскируется любой
вывод, в том числе тексты ошибок и трассировки.

### Типовые причины и решения

| Симптом | Причина | Решение |
|---|---|---|
| `TypeError: MOSDiaryClient.__init__() got an unexpected keyword argument 'aupd_refresh_token'` | установлен `mosdiary < 0.3.2` | `pip install -U 'mosdiary>=0.3.2'` |
| `ModuleNotFoundError: No module named 'mosdiary'` | пакет не установлен (часто из-за Python < 3.11) | поставить Python 3.11+, `pip install -r requirements.txt` |
| `МЭШ вернул HTTP 401` | истёк `aupd_token` | `python3 mesh_client.py refresh` или `qr-login` |
| `МЭШ вернул HTTP 403` / `Ответ API не является корректным JSON` | антибот (Raptor) по IP вашего VPS | см. «Блокировка по IP» |
| `Не удалось соединиться с МЭШ` | сеть/TLS до `school.mos.ru` | `python3 mesh_doctor.py`, проверить firewall/провайдера |
| `certificate verify failed` | в Python и в curl разные CA-хранилища | `export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` и `apt install -y ca-certificates` |
| Прокси в `HTTPS_PROXY` не работает | `aiohttp` по умолчанию игнорирует `*_PROXY` | задать `MESH_PROXY=http://user:pass@host:port` (или `MESH_TRUST_ENV=1`) |
| `Прокси отклонил авторизацию (407 Proxy Authentication Required)` | прокси не принимает логин/пароль или ждёт IP сервера в белом списке | `python3 mesh_doctor.py` → «Проверка через прокси»; сверить логин/пароль, закодировать спецсимволы (`@` → `%40`), добавить IP сервера в белый список в кабинете провайдера |
| `Адрес прокси в MESH_PROXY разобран неверно` | в логине/пароле есть `/ # ? %` без кодирования | закодировать: `@`→`%40` `:`→`%3A` `/`→`%2F` `#`→`%23` `?`→`%3F` `%`→`%25` |
| Прокси из `.env` игнорировался: демон ходил напрямую | `MESH_PROXY` читался до загрузки `.env` | обновить код (`git pull`) — исправлено, теперь `.env` читают и демон, и `mesh_client.py`, и доктор |
| Демон стартует, но кэш не наполняется | демон молчал при старте | смотреть `mesh.log`, запустить `python3 mesh_doctor.py` |
| API на порту не отвечает | `PORT` из окружения перебивал `MESH_PORT` | задать `MESH_PORT` (исправлено в коде) |

### Блокировка по IP (антибот на зарубежных VPS)

`school.mos.ru` и `login.mos.ru` стоят за защитой Raptor/Qrator, у которой
более жёсткие правила, чем у `www.mos.ru`. Типичный симптом: главная страница
отдаётся, а API отвечает `403` или HTML-заглушкой («Доступ ограничен»,
`raptor`, `captcha`, `jschl`).

Что можно сделать:

1. **Проверить, виноват ли IP.** Выполните команду из шага 1 и посмотрите на код
   ответа; если `403`/HTML — дело точно в защите, а не в коде.
2. **Пустить трафик через российский IP** (свой VPS в РФ, резидентный прокси и т. п.):

   ```ini
   MESH_PROXY=http://user:pass@host:port
   ```

   или `MESH_TRUST_ENV=1`, если прокси уже прописан в `HTTPS_PROXY`.
3. **Собирать данные на сервере в РФ**, а на зарубежном только раздавать кэш.
4. **Проверить репутацию IP.** Часть адресов в дата-центрах заблокирована
   заранее; смена IP или провайдера помогает.

### Сеть, DNS и сертификаты

* `school.mos.ru` и `login.mos.ru` резолвятся в `94.79.51.x`, `www.mos.ru` — в `212.11.155.x`.
  Это **разные подсети**: блокировка часто действует только на одну из них, поэтому
  работающий `www.mos.ru` не означает, что доступен `school.mos.ru`.
* Синхронизация времени обязательна: при расхождении больше минуты ломается
  TLS и проверка токена. `timedatectl set-ntp true`.
* Если провайдер режет TLS: `curl -v https://school.mos.ru/` покажет, на чём именно.

#### Проверка по слоям (когда «не удалось соединиться»)

```bash
# 1) DNS: куда вообще смотрим
getent ahostsv4 school.mos.ru | awk '{print $1}' | sort -u
getent ahostsv4 www.mos.ru      | awk '{print $1}' | sort -u
dig +short school.mos.ru @77.88.8.8        # другой резолвер для сравнения

# 2) TCP до каждого адреса отдельно
for ip in $(getent ahostsv4 school.mos.ru | awk '{print $1}' | sort -u); do
  timeout 5 bash -c "cat < /dev/null > /dev/tcp/$ip/443" 2>/dev/null \
    && echo "$ip TCP OK" || echo "$ip TCP FAIL"
done

# 3) TLS с явным SNI
openssl s_client -connect 94.79.51.184:443 -servername school.mos.ru -brief </dev/null
curl -sS -v --max-time 10 https://school.mos.ru/ -o /dev/null

# 4) маршрут до подсети МЭШ
mtr -T -P 443 -rwzc 10 94.79.51.184
```

| Где сломалось | Признак | Решение |
|---|---|---|
| DNS | резолвится не в `94.79.51.x`, а в мусор/заглушку | сменить резолвер: `nameserver 77.88.8.8` в `/etc/resolv.conf` + `systemctl restart systemd-resolved`; либо закрепить адрес в `/etc/hosts` |
| TCP | `TCP FAIL` на всех адресах, соединение висит | пакеты дропаются: блокировка хостера/маршрута. Проверить `mtr`; решения — смена IP или провайдера, WireGuard/AmneziaWG до РФ, прокси |
| TLS | TCP есть, но `SSL_ERROR_SYSCALL` / `closed (EOF)` | фильтрация SNI на стороне хостера либо сервер отбрасывает IP. Помогает российский IP: `MESH_PROXY` или VPN |
| HTTP | TLS прошёл, но `403`/HTML | антибот (см. «Блокировка по IP») |
| Токен | `401` | истёк `aupd_token` → `refresh` / `qr-login` |

Практический итог: если до `school.mos.ru` не доходит TCP или рвётся TLS —
помогает **российский IP** (прокси или собственный VPS в РФ), а не настройка
Python-кода. Для прокси достаточно одной переменной в `.env`:

```ini
MESH_PROXY=http://user:pass@host:port
```

или `MESH_TRUST_ENV=1`, если прокси уже описан в `HTTPS_PROXY`. Файл `.env`
читают демон, `mesh_client.py` и `mesh_doctor.py`; уже заданные переменные
окружения (например, из systemd-юнита) имеют приоритет над `.env`.
Одна `HTTPS_PROXY` без `MESH_TRUST_ENV=1` клиентом **игнорируется** — доктор
предупредит об этом.

Поддерживаемые схемы: `http://`, `https://` (CONNECT) и `socks5://`
(для socks нужен `pip install aiohttp-socks`).

#### Спецсимволы в логине и пароле прокси

Логин и пароль — часть URL, поэтому спецсимволы нужно кодировать:

| Символ | Запись | Символ | Запись |
|---|---|---|---|
| `@` | `%40` | `#` | `%23` |
| `:` | `%3A` | `?` | `%3F` |
| `/` | `%2F` | `%` | `%25` |

Пример: пароль `p@ss:w/rd` → `MESH_PROXY=http://user:p%40ss%3Aw%2Frd@host:3000`.
Сырой `@` aiohttp ещё принимает, а curl — нет (`Unsupported proxy syntax`);
`/`, `#` и `?` ломают разбор адреса везде.

#### Проверка прокси

```bash
python3 mesh_doctor.py          # раздел «Проверка через прокси»
```

Доктор делает запрос к API через прокси двумя способами — как демон (aiohttp)
и через curl — и по ответу говорит, что не так:

| Ответ через прокси | Что значит |
|---|---|
| `200` / `401` | прокси работает и МЭШ отвечает (`401` — токен не задан или отклонён) |
| `407 Proxy Authentication Required` | прокси не принял логин/пароль (или ждёт IP вашего сервера в белом списке) |
| `403` / HTML-заглушка | IP самого прокси тоже блокируется антиботом МЭШ — нужен «чистый» российский IP |
| `502` / `504` и т. п. от прокси | прокси не достаёт до `school.mos.ru:443` или не пускает CONNECT на 443 |
| таймаут | прокси принял соединение, но до МЭШ не достучался (не из РФ либо тоже заблокирован) |

При `407` и при неразбираемом адресе демон **не повторяет** запросы (серия
неверных логинов у провайдера прокси может закончиться блокировкой аккаунта) —
он один раз пишет в лог причину с подсказкой.

> **Секреты в логах.** Токены, пароль прокси и тексты ошибок, в которых они могут
> оказаться (aiohttp пишет URL прокси вместе с паролем), вырезаются из
> `mesh.log`, консоли и сообщений CLI.

> **Важно про `.env`:** строка `MESH_AUPD_TOKEN=` (с пустым значением) считается
> «токен не задан». Либо впишите токен, либо удалите строку — тогда демон возьмёт
> токен из `~/.mesh_session.json`.

### Проверка токена без скрипта

```bash
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' \
  -H "Authorization: Bearer $MESH_AUPD_TOKEN" \
  -H "Cookie: aupd_token=$MESH_AUPD_TOKEN" \
  -H 'X-mes-subsystem: familyweb' \
  https://school.mos.ru/api/family/web/v1/profile
```

`200` — токен живой, `401` — истёк.

---

## Переменные окружения демона

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `MESH_AUPD_TOKEN` | — | токен (обязателен, если нет файла сессии) |
| `MESH_AUPD_REFRESH_TOKEN` | — | refresh-токен |
| `MESH_SESSION_FILE` | `~/.mesh_session.json` | файл сессии |
| `MESH_STUDENT_ID` | — | ID ученика (определяется автоматически) |
| `MESH_CACHE_DIR` | `./mesh_cache` | каталог кэша |
| `MESH_LOG_FILE` | `./mesh.log` | лог |
| `MESH_PORT` | `8000` | порт HTTP API (имеет приоритет над `PORT`) |
| `MESH_BIND_HOST` | `0.0.0.0` | адрес прослушивания |
| `MESH_TZ` | `Europe/Moscow` | часовой пояс расписания |
| `MESH_HOMEWORK_INTERVAL_MIN` | `60` | интервал обновления ДЗ, мин |
| `MESH_LESSONS_HOUR` / `MESH_MARKS_HOUR` | `6` / `18` | часы обновления расписания и оценок |
| `MESH_ACTIVE_START` / `MESH_ACTIVE_END` | `7` / `22` | активные часы для ДЗ |
| `MESH_HOMEWORK_DAYS` / `MESH_LESSONS_DAYS` / `MESH_MARKS_DAYS` | `14` / `7` / `30` | глубина выборки |
| `MESH_RETRY_DELAY_SEC` | `60` | пауза между повторами задачи |
| `MESH_ONCE` | — | `1` — забрать данные один раз и выйти (для cron) |
| `MESH_STARTUP_CHECK` | `1` | `0` — не проверять связь при старте |
| `MESH_PROXY` | — | прокси для запросов к МЭШ |
| `MESH_TRUST_ENV` | — | `1` — учитывать `HTTPS_PROXY`/`NO_PROXY` |
| `MESH_STARTUP_CHECK` | `1` | `0` — отключить проверку связи при старте |

## systemd

```ini
# /etc/systemd/system/mesh.service
[Unit]
Description=МЭШ daemon
After=network-online.target

[Service]
Type=simple
User=botuser
WorkingDirectory=/home/botuser/apps/mybot
EnvironmentFile=/home/botuser/apps/mybot/.env
ExecStart=/home/botuser/apps/mybot/.venv/bin/python /home/botuser/apps/mybot/mesh_daemon.py
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now mesh
journalctl -u mesh -f
```

## Лицензия

Код в этом репозитории — GPL-3.0 (как у MOSDiary).
