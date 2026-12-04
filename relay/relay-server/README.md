# noCensorSpeak Self-Hosted Relay Server (D4)

Единый сервер релея для noCensorSpeak, совмещающий:
- **UDP `blind-relay` (`hyperdht@6.36.0`)** с предварительной авторизацией (`nocensorspeak-relay-auth/1`) и проверкой лимитов **до** активации UDX-потоков;
- **TCP/TLS 1.3 на порту 443** (`ALPN nocensorspeak-relay/1`) с независимым вычислением `rendezvousId`, Ed25519-подтверждением владельца комнаты, компактными однокомнатными билетами гостей (`guestTicket <= 96B`) и TTL-очередью отправки (`voiceMaxLatencyMs`).

## Важно
- Релей передаёт только непрозрачные зашифрованные QUIC-пакеты. Сквозной TLS 1.3 (`nocensorspeak-voice/1`), `joinSecret` и содержимое голоса/игрового потока релею недоступны.
- Сервер необязателен: noCensorSpeak работает без внешних релеев (`externalRelays: []`), а этот контейнер поднимается только при желании владельца хоста/сообщества.
- Для подключения используйте клиент и релей из релиза noCensorSpeak. Для UDP-авторизации и TCP/TLS используются идентификаторы протоколов noCensorSpeak.

## Запуск своего релея в Docker

1. В каталоге `relay/relay-server` поместите PEM-файлы TLS `fullchain.pem` и `privkey.pem` в папку `certs`. Сертификат должен соответствовать имени в `publicEndpoint`.
2. Если `relay.json` ещё отсутствует, создайте его из `config.example.json`. Укажите доступный клиентам `publicEndpoint` и замените `REPLACE_WITH_LONG_RANDOM_TOKEN` в `authTokens`. Для запуска с токеном из окружения задайте `RELAY_AUTH_TOKEN` в `relay/relay-server/.env`.
3. Из корня проекта выполните следующие команды.

```bash
cd relay/relay-server
docker compose config --quiet
docker compose up -d --build
```

## Изоляция секретов при сборке образа и поведение после перезапуска

- `relay/.dockerignore` исключает конфигурацию и секреты из контекста сборки. Dockerfile копирует перечисленные исходники, а Compose монтирует `relay.json` и `certs` в режиме чтения. `.env` используется для подстановки переменных при запуске Compose.
- Постоянный ключ UDP-релея (`/data/udp-identity.key`, права `0600`) и ключ подписи гостевых TCP-билетов (`/data/tcp-ticket.key`, права `0600`) автоматически сохраняются в Docker volume `relay-data`, а счётчики использований активных билетов — в `/data/tcp-ticket-uses.json`.
- При запуске без Docker задайте пути к ключам и файлам состояния в `relay/relay-server/state/`. Git и Docker исключают этот каталог.
- При старте релей пропускает истёкшие записи с корректной структурой. Повреждённая запись останавливает запуск и выводит ошибку загрузки журнала.
- **Поведение после перезапуска релея:**
  1. `publicKey` UDP-релея не меняется — клиентские конфиги не требуют обновления.
  2. Выданные до перезапуска приглашения `PV5` с `guestTicket` **остаются действительными** сразу после того, как `TcpRelayHostClient` хоста автоматически восстановит пул standby-соединений (счётчик `maxUses` также сохраняется и не обнуляется перезапуском).
  3. Если `RELAY_TICKET_SECRET_FILE` не задан (эфемерный режим), ключ подписи генерируется заново при каждом запуске, и старые `guestTicket` отклоняются с `ERR_RELAY_AUTH` — хосту нужно пересоздать приглашение.

## Открываемые порты
- `443/tcp` — TCP/TLS 1.3 туннель (`nocensorspeak-relay/1`).
- `31001/udp` — UDP `blind-relay` / HyperDHT.
- `127.0.0.1:9101/tcp` — локальная диагностика `/stats` (внутри контейнера слушает `0.0.0.0:9101`, наружу на хосте проброшен только `127.0.0.1:9101`; возвращает только счётчики трафика и отказов, без токенов и ключей).

## Переменные окружения
| Переменная | Назначение | По умолчанию |
|---|---|---|
| `RELAY_CONFIG` | Путь к JSON-конфигу | — |
| `RELAY_AUTH_TOKEN` / `RELAY_AUTH_TOKENS` | Токен(ы) авторизации (через запятую) | из конфига |
| `RELAY_IDENTITY_KEY_FILE` | Путь к 32-байтному seed-файлу для постоянного `publicKey` UDP-релея | `/data/udp-identity.key` в Compose |
| `RELAY_TICKET_SECRET_FILE` | Путь к 32-байтному ключу подписи `guestTicket` (переживает перезапуск) | `/data/tcp-ticket.key` в Compose |
| `RELAY_TICKET_STATE_FILE` | Путь к JSON-файлу счётчиков `maxUses` активных `guestTicket` | `/data/tcp-ticket-uses.json` в Compose |
| `RELAY_PUBLIC_ENDPOINT` | Внешний `host:port` для проверки подписи хоста и билетов | `127.0.0.1:443` |
| `RELAY_TLS_CERT` / `RELAY_TLS_KEY` | Пути к PEM-файлам TLS-сертификата и ключа | из конфига |
| `RELAY_UDP_PORT` / `RELAY_TCP_PORT` | Порты UDP и TCP/TLS | `31001` / `443` |
| `RELAY_MAX_PAIRS` / `RELAY_MAX_ROOMS` | Глобальные лимиты пар и комнат | `256` / `256` |
| `RELAY_MAX_SESSIONS_PER_IP` | Лимит одновременных соединений с одного IP | `32` |
| `RELAY_MAX_BPS_PER_SESSION` | Ограничение полосы на сессию (байт/с) | `2097152` |
| `RELAY_VOICE_MAX_LATENCY_MS` | Порог TTL-очереди отправки (мс) | `150` |
| `RELAY_STATS_PORT` / `RELAY_STATS_HOST` | Порт и адрес `/stats` (`0` = выкл.) | `0` / `127.0.0.1` |

## Проверка после запуска
```bash
curl -s http://127.0.0.1:9101/stats
```
В ответе будут только числовые счётчики (`udp.pairsActivated`, `udp.bytesRelayed`, `tcp.pairsActivated`, `tcp.bytesRelayed`, `tcp.controlFramesRelayed`, `tcp.controlOverloadCloses`, `authRejected`, `limitRejected`). Секреты в логах и `/stats` отсутствуют.
