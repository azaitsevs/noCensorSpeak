<h1 align="center">noCensorSpeak</h1>

<p align="center"><strong>Зашифрованный голосовой P2P-чат и игры по локальной сети через интернет</strong></p>

<p align="center">
  <img src="./docs/images/hero-banner.png" alt="noCensorSpeak — 3D Synthwave Banner" width="100%" />
</p>

<p align="center">
  <a href="./README.md">English</a> &nbsp;·&nbsp; <strong>Русский</strong> &nbsp;·&nbsp; <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="./docs/images/icon.png" alt="noCensorSpeak icon" width="76" />
</p>

<p align="center">Одного приглашения хватит, чтобы созвониться и зайти на игровой сервер друга. Если игра поддерживает прямое подключение по одному порту, noCensorSpeak можно использовать вместо Hamachi или Radmin VPN. Каждый гость вводит локальный адрес в самой игре. Устанавливать виртуальный сетевой адаптер не нужно.</p>

<p align="center">
  <a href="https://github.com/azaitsevs/noCensorSpeak/releases/latest">
    <img src="https://img.shields.io/badge/%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C-noCensorSpeak.exe-db2777?style=for-the-badge&logo=windows&logoColor=ffffff&labelColor=281748" alt="Download noCensorSpeak.exe" />
  </a>
  <img src="https://img.shields.io/badge/Windows-x64%20%C2%B7%20Single%20EXE-0284c7?style=for-the-badge&labelColor=281748" alt="Windows x64 · Single EXE" />
  <img src="https://img.shields.io/badge/Version-0.3.2-7c3aed?style=for-the-badge&labelColor=281748" alt="Version 0.3.2" />
  <img src="https://img.shields.io/badge/Room-Up%20to%208%20People-db2777?style=for-the-badge&labelColor=281748" alt="Room Up to 8 People" />
  <img src="https://img.shields.io/badge/Stack-Rust%20%C2%B7%20QUIC%20%C2%B7%20Opus-9333ea?style=for-the-badge&logo=rust&logoColor=ffffff&labelColor=281748" alt="Stack Rust · QUIC · Opus" />
  <img src="https://img.shields.io/badge/License-Source--Available-10b981?style=for-the-badge&labelColor=281748" alt="License Source-Available" />
</p>

<p align="center">
  <a href="https://github.com/azaitsevs/noCensorSpeak/actions/workflows/windows-build.yml">Сборки Windows и журналы</a> &nbsp;·&nbsp; <a href="#verify-windows">Проверить скачанный EXE</a>
</p>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/ru/section-about.svg" alt="О проекте" width="100%" />
</p>

<p align="center">
  <img src="./docs/images/social-preview.png" alt="noCensorSpeak for Windows with a two-person voice room open." width="100%" />
</p>

noCensorSpeak 0.3.2 — голосовые комнаты для небольших компаний на Windows x64 в одном файле noCensorSpeak.exe. Аккаунт не нужен: один человек создаёт комнату и отправляет ключ, по которому до 7 гостей (всего 8 участников) подключаются напрямую по QUIC/TLS 1.3 с голосом Opus. Если хост запустил совместимый игровой сервер на своём ПК, он открывает к нему доступ тем же участникам без установки виртуального сетевого адаптера.

При запуске в Windows приложение запрашивает версию последнего стабильного релиза у GitHub. GitHub видит IP подключения. Имя пользователя, ключ и сообщения в запрос не попадают. Если доступна новая версия, сверху появится кнопка **Установить обновление**. Проверку можно повторить в **Настройки → Профиль**. Загрузка идёт в фоне. После выхода из комнаты приложение сверит SHA-256 с данными релиза на GitHub, сохранит предыдущий EXE в UpdateBackup и перезапустится. С версии 0.3.0 и более ранних нужно один раз обновиться вручную.

В **0.3.2** при автоматическом подключении комната открывается сразу после запуска локального голосового сервера. Пока готовится приглашение, можно писать в чат и настраивать звук. Дождитесь кнопки **«Копировать ключ»**, чтобы пригласить друзей. Если релей обязателен, комната откроется после регистрации на нём. Сетевые файлы подготавливаются один раз за запуск. Обновления сохраняют локальное оформление профиля.

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>Для кого это приложение</h4>
      <ul>
        <li>Небольшие компании игроков на Windows (до 8 человек), которым нужен быстрый голосовой чат без регистрации и аккаунтов.</li>
        <li>Друзья, которые хотят подключиться к игровому серверу на ПК хоста напрямую — без виртуальных LAN-адаптеров и отдельного приглашения.</li>
        <li>Владельцы собственного VPS/сервера, желающие подключить опциональный ретранслятор (UDP или запасной TCP/TLS 443) при строгом NAT.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>Почему это удобнее аналогов</h4>
      <ul>
        <li>Один файл noCensorSpeak.exe (Windows x64) на Rust + egui/eframe — без аккаунтов; встроенный сетевой модуль HyperDHT подготавливается автоматически.</li>
        <li>Голос Opus (16–32 кбит/с) и игровой прокси-трафик шифруются по QUIC/TLS 1.3 между каждым гостем и хостом со сверкой отпечатка сертификата.</li>
        <li>Совместная игра «Share a game…» в один клик: каждому гостю выдаётся свой локальный IPv4-адрес для прямого подключения.</li>
        <li>11 языков интерфейса, автонастройка звука Set up automatically, проверка микрофона и работа в трее Windows.</li>
      </ul>
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/ru/section-features.svg" alt="Возможности и интерфейс" width="100%" />
</p>

### `01` &nbsp; Быстрый старт звонка (Create room / Invite key)

Откройте noCensorSpeak.exe и введите отображаемое имя. При необходимости нажмите Set up automatically, чтобы программа сама подобрала микрофон, наушники и автонастройку подключения.

- Создатель комнаты нажимает Create room, копирует ключ (Copy key) и отправляет его другу лично.
- Гость вставляет ключ в поле Invite key и нажимает Join — приложение показывает этап поиска комнаты и подключения, позволяет отменить попытку или переподключиться при временном обрыве.
- Формат ключа выбирается автоматически с учётом доступных маршрутов; при смене маршрута хосту предлагается заново скопировать приглашение.

<p align="center">
  <a href="./docs/images/home-en.png"><img src="./docs/images/home-en.png" alt="Стартовый экран: имя, Create room и Invite key" width="400" /></a>
  <br />
  <sub><em>Создайте комнату кнопкой Create room или подключитесь к другу, вставив ключ в Invite key.</em></sub>
</p>

---

### `02` &nbsp; Внутри голосовой комнаты (до 8 человек)

Комната вмещает 8 человек, включая создателя. В списке участников видны хост, ваше имя с отметкой, занятые места (2 / 8), индикатор речи, выключенные микрофоны и задержка у гостя.

- Индивидуальная громкость собеседника (0–400 %) и локальное отключение звука у себя — не влияет на то, как его слышат остальные.
- Откройте **Чат** и отправьте до 256 символов по Enter или кнопкой **Отправить**. Хост видит сообщения и передаёт их по зашифрованным соединениям. С версии 0.3.1 на обеих сторонах при входе приходят до 100 последних сообщений от клиентов с поддержкой истории, в том числе от уже вышедших участников. История хранится в памяти. При выходе очищается локальная копия. При закрытии комнаты хост очищает историю, а гости — свои копии, как только получают уведомление или обнаруживают разрыв связи. Участники могут сохранить копию самостоятельно.
- Звуки отмечают вход, выход, переключения микрофона и наушников и новые входящие сообщения. История загружается без звука.
- Закрытие окна крестиком на Windows сворачивает звонок в системный трей и оставляет связь активной.
- Нажатие Close room завершает комнату для всех гостей (со звуковым сигналом и уведомлением) и делает старый ключ недействительным.

<p align="center">
  <a href="./docs/images/room-en.png"><img src="./docs/images/room-en.png" alt="Внутри голосовой комнаты (2 / 8 участников)" width="400" /></a>
  <br />
  <sub><em>Alex — создатель комнаты, у Riley выключен микрофон. Крестик сворачивает звонок в трей Windows, а Close room завершает комнату для всех.</em></sub>
</p>

---

### `03` &nbsp; Доступ к игровому серверу через ту же комнату (Share a game…)

Запустите игру или выделенный сервер на своём ПК, узнайте порт и в голосовой комнате выберите Share a game… → укажите порт → Share game. Отдельное приглашение и виртуальный сетевой адаптер не нужны.

- У каждого гостя появляется собственный локальный IPv4-адрес — достаточно нажать Copy address и вставить его в меню прямого подключения игры.
- Кнопка Stop sharing game закрывает игровой доступ для гостей, пока голосовой разговор продолжает работать.
- Подходит для игр с прямым IPv4-подключением на один порт TCP/UDP. LAN-широковещание, игры с несколькими обязательными портами и подбор матчей издателя выходят за пределы этого режима.

---

### `04` &nbsp; Гибкая настройка звука и передача речи (Settings → Audio)

В Settings → Audio можно выбрать микрофон и наушники (или системные устройства по умолчанию), настроить громкость 0–200 % раздельно, включить автогромкость микрофона и проверить себя до звонка.

- Проверка микрофона даёт услышать себя в выбранных наушниках и увидеть уровень сигнала (на время проверки передача в комнату приостанавливается).
- Расширенные настройки: активация голосом с порогом или удержание клавиши Push-to-Talk (A–Z или пробел), подавление фонового шума и битрейт Opus от 16 до 32 кбит/с.
- При отключении гарнитуры программа предупреждает о потере устройства и автоматически снимает предупреждение при восстановлении аудиопотока.

<p align="center">
  <a href="./docs/images/settings-audio-en.png"><img src="./docs/images/settings-audio-en.png" alt="Настройки звука (Settings → Audio)" width="400" /></a>
  <br />
  <sub><em>Выбор устройств входа и выхода, автоматическая громкость микрофона и раздельные ползунки (0–200 %).</em></sub>
</p>

---

### `05` &nbsp; 11 языков интерфейса, профиль и вторая копия окна

При первом запуске выбран English. Откройте Settings → Profile → Language для мгновенного переключения на один из 11 языков — основное окно сохраняет выбор в %APPDATA%\noCensorSpeak\config.toml.

- Поддерживаются 11 языков: English, Simplified Chinese, Hindi, Spanish, Arabic, French, Bengali, Brazilian Portuguese, Indonesian, Urdu и Russian (расположение элементов LTR).
- При повторном запуске noCensorSpeak.exe можно открыть отдельное окно со своим именем и аудиоустройствами (временный профиль действует до выхода), закрыть предыдущее окно или отменить запуск.
- Во вкладке Profile отображается версия (0.3.2), кнопка просмотра лицензий компонентов (Licenses) и сброс настроек по умолчанию (Restore defaults) с сохранением языка.

<p align="center">
  <a href="./docs/images/settings-en.png"><img src="./docs/images/settings-en.png" alt="Язык и профиль (Settings → Profile, v0.2.9)" width="400" /></a>
  <br />
  <sub><em>Меню Language в отдельном окне с временным профилем (выбран English, версия 0.2.9).</em></sub>
</p>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/ru/section-quickstart.svg" alt="Быстрый старт" width="100%" />
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <h4><code>01</code> &nbsp; Оба друга · Запустите EXE</h4>
      <p>Откройте noCensorSpeak.exe (Windows x64) и введите имя для комнаты. Нажмите Set up automatically для автоподбора микрофона и наушников.</p>
    </td>
    <td width="33%" valign="top">
      <h4><code>02</code> &nbsp; Хост · Создайте комнату</h4>
      <p>Нажмите Create room, затем Copy key и отправьте ключ приглашения другу лично (до 7 гостей в одной комнате).</p>
    </td>
    <td width="33%" valign="top">
      <h4><code>03</code> &nbsp; Гость · Вставьте ключ</h4>
      <p>Вставьте ключ в Invite key и нажмите Join. Если хост открыл игру, нажмите Copy address и вставьте адрес в прямое подключение игры.</p>
    </td>
  </tr>
</table>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/ru/section-setup.svg" alt="Языки, сеть и сборка из исходников" width="100%" />
</p>

- **11 языков интерфейса:** English · 简体中文 (Simplified Chinese) · हिन्दी (Hindi) · Español · العربية (Arabic) · Français · বাংলা (Bengali) · Português (Brasil) · Bahasa Indonesia · اردو (Urdu) · Русский.
- **Горячие клавиши:** Push-to-Talk: любая клавиша A–Z или пробел (Space) в Settings → Audio · Ручной порт UDP по умолчанию: 47000 (вкладка Network) · Автопроброс роутера: NAT-PMP / PCP · Профиль: %APPDATA%\noCensorSpeak\config.toml

<details>
  <summary><strong><a id="verify-windows"></a>Скачать и проверить сборку Windows</strong></summary>

Откройте успешный запуск [Windows build](https://github.com/azaitsevs/noCensorSpeak/actions/workflows/windows-build.yml), выберите архив в разделе **Artifacts** и распакуйте его. Для скачивания архива нужен вход в GitHub. Внутри находятся EXE и `SHA256SUMS.txt`. В сводке задания **attest** также указаны SHA-256 и коммит исходников.

Выполните команды в PowerShell рядом с распакованным EXE. Вторая команда через GitHub CLI проверит файл по подписанным сведениям об этой сборке.

```powershell
Get-FileHash .\noCensorSpeak.exe -Algorithm SHA256
gh attestation verify .\noCensorSpeak.exe --repo azaitsevs/noCensorSpeak --signer-workflow azaitsevs/noCensorSpeak/.github/workflows/windows-build.yml --deny-self-hosted-runners
```

Для проверки конкретной сборки добавьте `--source-digest` и полный SHA коммита из журнала запуска. Релиз v0.2.9 вышел до появления этого процесса. Для следующих релизов берите EXE и контрольную сумму из успешной сборки соответствующего тега. Аттестация подтверждает происхождение файла. Оценка его безопасности требует отдельной проверки.

</details>

<details>
  <summary><strong>Сборка с разрешения правообладателя</strong></summary>
  <br />

~~~powershell
.\tools\prepare-build.ps1
.\build.ps1
.\build.ps1 -Action test
~~~

  <p>Стек: <code>Rust (Windows x64 MSVC)</code> · <code>egui / eframe</code> · <code>Opus (16–32 kbps)</code> · <code>QUIC / TLS 1.3</code> · <code>Node.js + HyperDHT</code> · <code>NAT-PMP / PCP</code> · <code>Optional Self-Hosted Relay (UDP / TCP-TLS 443)</code></p>
</details>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/ru/section-license.svg" alt="Лицензия" width="100%" />
</p>

> **Copyright (c) 2026 azaitsevs. All Rights Reserved.**
>
> Официальные релизы бесплатны для личного некоммерческого использования. Исходники доступны для проверки безопасности. Друзьям можно отправить ссылку на официальный релиз. Распространение, перепродажа, публикация производных клонов и коммерческое использование требуют письменного разрешения с учётом исключений в лицензии.
>
> [Полные условия](LICENSE) · [Лицензии сторонних компонентов](assets/ThirdPartyNotices.txt) · [Relay modules (Apache-2.0)](relay/LICENSE)

<details>
  <summary><strong>Сторонние компоненты и лицензии</strong></summary>
  <br />
  <ul>
    <li>Rust + egui / eframe — интерфейс и логика клиента.</li>
    <li>Opus (16–32 кбит/с) — голосовой кодек.</li>
    <li>QUIC / TLS 1.3 — шифрованный транспорт между гостем и создателем комнаты.</li>
    <li>Встроенный сетевой модуль Node.js + HyperDHT — поиск комнат и запасные маршруты (полный перечень в assets/ThirdPartyNotices.txt).</li>
  </ul>
</details>

<p align="center">
  <img src="./assets/divider.svg" alt="" width="100%" />
</p>

<p align="center">
  <img src="./assets/ru/section-faq.svg" alt="Сеть, конфиденциальность и ретранслятор" width="100%" />
</p>

<details>
  <summary><strong>Кто может видеть мой IP-адрес?</strong></summary>
  <br />
  <p>Голосовой и игровой трафик шифруются между каждым гостем и создателем комнаты (с проверкой отпечатка сертификата хоста из приглашения). При прямом подключении хост и подключённый гость видят IP-адреса друг друга, а публичные узлы поиска (HyperDHT) видят адреса обратившихся устройств. Передавайте ключ комнаты только лично.</p>
</details>

<details>
  <summary><strong>Что делать, если друг не может подключиться?</strong></summary>
  <br />
  <p>Приложение пробует адреса из приглашения, поиск через публичные узлы HyperDHT и (при автонастройке) временное открытие порта на роутере по NAT-PMP/PCP. Строгий CGNAT или фильтрация UDP всё равно могут помешать прямому звонку — если ключ работает только в локальной сети, попробуйте создать комнату с ПК другого участника или задать порт вручную (по умолчанию 47000).</p>
</details>

<details>
  <summary><strong>Можно ли поднять свой ретранслятор (relay)?</strong></summary>
  <br />
  <p>Да. Хост может открыть сетевой профиль в настройках и подключить совместимый внешний сервер (UDP и запасной маршрут TCP/TLS, обычно через порт 443). Данные маршрута включаются в приглашение PV5 — гостю достаточно вставить ключ. Ретранслятор пересылает зашифрованный трафик и видит только адреса подключений и объём трафика. Публичный ретранслятор в поставку не входит; см. relay/relay-server/README.md.</p>
</details>

> Настройка собственного ретранслятора: relay/relay-server/README.md (опциональный внешний сервер; публичный ретранслятор в поставку не входит).

<p align="center">
  <br />
  <a href="https://github.com/azaitsevs/noCensorSpeak">
    <img src="./docs/images/footer-horizon.png" alt="noCensorSpeak 3D synthwave footer" width="100%" />
  </a>
</p>

<p align="center">
  <sub>Source-Available · Built by <a href="https://github.com/azaitsevs">@azaitsevs</a></sub>
</p>
