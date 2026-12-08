# Linux-служба и TUN из native UI

## Установка Arch-пакета

Текущий пакет `rtrust-host` ставит и окно, и привилегированную службу. Flatpak для этого пути не нужен. Пакет собран из `release/0.7.1` коммита `c61ef5d` и не заменяет опубликованные файлы [v0.7.1](https://github.com/onixus/Rust-trustvpn/releases/tag/v0.7.1).

Скачайте из черновика [rtrust-host 0.7.1-5](https://github.com/onixus/Rust-trustvpn/releases/tag/untagged-bdc52edbeb450a3f6ebf):

- `rtrust-host-0.7.1-5-x86_64.pkg.tar.zst`
- `rtrust-host-0.7.1-5-x86_64.pkg.tar.zst.sig`
- `SHA256SUMS` и `SHA256SUMS.sig`

Отпечаток ключа подписи: `CB9C4FB4B9CFAF255BE008C9F0E6162B056843CC`. Сверьте его до `pacman -U`. Перед обновлением отключите VPN и always-on и закройте окно: пока есть `/run/rtrust/full.json`, `/run/rtrust/lease.json` или `/var/lib/rtrust/always-on.rtrust`, pacman прервёт транзакцию.

```sh
gpg --verify rtrust-host-0.7.1-5-x86_64.pkg.tar.zst.sig rtrust-host-0.7.1-5-x86_64.pkg.tar.zst
gpg --verify SHA256SUMS.sig SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
sudo pacman -U rtrust-host-0.7.1-5-x86_64.pkg.tar.zst
```

Пакет ставит `/usr/bin/rtrust-native`, пункт меню **R-TrustTunnel**, `/usr/libexec/rtrust/rtrust-service` и пункт **R-TrustTunnel Service Setup**. Окно запускайте из меню, без `sudo`. При первой установке откройте Service Setup от владельца рабочего стола: успешная настройка больше не предлагает Flatpak. Нужны Wayland, `/dev/net/tun`, `iproute2`, `nftables` и Vulkan-драйвер (`vulkan-icd-loader` указан в зависимостях). Режимы выбранных сетей и всего компьютера требуют настроенную службу. SOCKS5 слушает `127.0.0.1:1080` и службу не требует.

Собрать тот же пакет из дерева, где уже есть release-бинарники:

```sh
cargo build --release -p rtrust-native -p rtrust-tun --locked
python3 scripts/package-linux-host.py --pkgrel 5
```

`rtrust-tun` собирает службу `rtrust-service` и отдельный preview CLI. В пакет входит только служба и окно `rtrust-native`.

Эта установка не является приёмкой пакета: reboot, sleep и проверка на физической машине для `0.7.1-5` здесь не зафиксированы.

## Актуальный опубликованный Linux-набор: v0.7.1

Опубликованный [v0.7.1](https://github.com/onixus/Rust-trustvpn/releases/tag/v0.7.1)
содержит Flatpak и отдельный host-пакет `rtrust-host-0.7.1-46`. Он не включает
окно `/usr/bin/rtrust-native`: для окна и службы вместе используйте раздел
«Установка Arch-пакета» выше. Предыдущий опубликованный набор —
[v0.7.0](https://github.com/onixus/Rust-trustvpn/releases/tag/v0.7.0)
(28 октября 2026): x86_64 Flatpak **Native / WebView / Both** и host-пакет
`rtrust-host-0.7.0-6`. Среди файлов релиза v0.7.0
нет отдельных `.sig` и `rtrusttunnel.gpg`, поэтому сверяйте загрузки по
`SHA256SUMS` и source manifest; шаги с GPG ниже относятся к v0.3.2-ui.2.
Приёмка установленного пакета 0.7.0 (ARM64, reboot, sleep) этой сверкой не
проводилась — см. [v0.7.0](releases/v0.7.0.md). На установленном Flatpak 0.7.0
строки Route и Connectivity оставались пустыми, потому что в sandbox нет `ip`;
исправление netlink входит в опубликованный [v0.7.1](releases/v0.7.1.md)
([#121](https://github.com/onixus/Rust-trustvpn/pull/121)) и в скачанный релиз
0.7.0 не входит.

Предыдущий набор с Linux-пакетами до 0.7.0 — [v0.6.0](https://github.com/onixus/Rust-trustvpn/releases/tag/v0.6.0)
(`rtrust-host-0.6.0-7`) и [v0.6.2](releases/v0.6.2.md) (`rtrust-host-0.6.2-12`).
В v0.6.1 Linux-пакетов нет.

## Предыдущий UI refresh: v0.3.2-ui.2

[Релиз и загрузки](https://github.com/onixus/Rust-trustvpn/releases/tag/v0.3.2-ui.2)
содержат подписанные x86_64 Flatpak **Native / WebView / Both** и отдельный Arch
host-пакет **rtrust-host-0.3.2-23**. Native использует Freedesktop 25.08,
WebView/Both — GNOME 50. Linux поддерживает только Wayland.

Текущий выпуск с новым значком «Поток» прошёл Linux Jenkins **№23 — SUCCESS**:
Gitleaks/Trivy, unit/clippy, Wayland/tray, сетевые E2E обоих протоколов и упаковку.
SVG проверен внутри всех трёх подписанных Flatpak. Установка этой branding-сборки
на физический desktop пока не повторялась.

Предыдущий выпуск v0.3.2-ui.1 прошёл Linux Jenkins **№20 — SUCCESS**: Gitleaks/Trivy, unit, сборка, Wayland и сетевые
E2E обоих протоколов. Установленные Native и host-служба обновлены; на физическом
KDE проверены главный экран, настройки, портал, трей и IPC. WebView и Both также
прошли smoke в отдельных временных ветках; затем оставлен обновлённый Native master.
Новый ARM64-пакет в этот релиз не входит; прежние ARM64-результаты приведены ниже.

Скачайте выбранный Flatpak, host-пакет, его `.sig`, `rtrusttunnel.gpg` и
`SHA256SUMS` со страницы релиза. Полный отпечаток ключа проекта:
`CB9C4FB4B9CFAF255BE008C9F0E6162B056843CC`. Для Arch после сверки отпечатка:

```sh
gpg --show-keys --with-fingerprint rtrusttunnel.gpg
sha256sum --ignore-missing -c SHA256SUMS
sudo pacman-key --add rtrusttunnel.gpg
sudo pacman-key --lsign-key CB9C4FB4B9CFAF255BE008C9F0E6162B056843CC
sudo pacman -U rtrust-host-0.3.2-23-x86_64.pkg.tar.zst
flatpak install --user ./R-TrustTunnel-Linux-x86_64.flatpak
```

Для WebView или Both замените имя Flatpak. При первой установке настройте владельца
службы через **R-TrustTunnel Service Setup**; GUI запускается без sudo. Перед
обновлением отключите VPN и always-on, восстановите аварийную сессию и закройте GUI.
Не удаляйте данные приложения. Остальные дистрибутивы используют ручную установку
службы из исходников; Arch-пакет не универсален. Исторический HTTPS candidate-канал
ниже — отдельный канал, не доказательство наличия в нём этого GitHub-релиза.

## История первоначального Flatpak-кандидата: 1 октября 2026

Собраны `dist/R-TrustTunnel-Linux-aarch64.flatpak` и
`dist/R-TrustTunnel-Linux-x86_64.flatpak` на Freedesktop 25.08.
x86_64 собран cross-компилятором и проверен под QEMU; его отчёт —
`reports/flatpak-runtime/acceptance-x86_64.json`.
`scripts/package-flatpak.py` требует flatpak-builder 1.4.4 или новее; для Docker
на macOS передавайте `--repo-dir` на Linux filesystem (OSTree использует syncfs).
Отдельный подписанный HTTPS candidate-репозиторий опубликован для x86_64;
анонимная установка из `.flatpakref` проверена. Это канал development preview.

В реальном sandbox от UID 1000 проверены Wayland-окно и app ID, страницы
настроек, StatusNotifier-регистрация/меню/скрытие/восстановление окна. Проверена
цепочка Flatpak → системная D-Bus-служба root → приватный FD → maintenance lease;
чужой UID отклонён. В разрешениях нет X11, host/home filesystem или устройств.
Профили передаются через закрытый сокет, а не сообщения D-Bus.

Повторяемые проверки: `ci/flatpak_smoke.py --installation ci` и контейнерный
`ci/flatpak_service_smoke.py --installation ci --user rtrust-test`. Стенд —
Weston headless, не Plasma/KDE. Результат и хеш пакета сохранены в
`reports/flatpak-runtime/acceptance.json`.

На физическом Arch Linux x86_64 с Plasma/Wayland также пройдены
`ci/kde_flatpak_smoke.py`, синтетический encrypted-vault/KWallet round trip
(`--ci-storage-smoke`), выдача доступа к одному файлу через Document Portal
и включение/выключение Background portal autostart. Эти проверки не подменяют
ручной выбор файла в диалоге и проверку входа в новую desktop-сессию.

Прежняя упаковка держала окно отдельно от службы. С коммита `c61ef5d`
`scripts/package-linux-host.py` кладёт в Arch-пакет и `rtrust-native`, и службу:
systemd unit, D-Bus policy, пункт **R-TrustTunnel** и пункт
**R-TrustTunnel Service Setup** с polkit. Flatpak для этого пакета не ставится.
Пакет не даёт sandbox доступ к host shell.
`ci/linux_host_package_e2e.py` проверяет реальную переустановку, обновление,
откат и отказ транзакции при активной защите через ALPM AbortOnFail hook.
Эта последовательность прошла на физическом Arch Linux; запуск графического
мастера с подтверждением polkit отдельно ещё не принят.

`scripts/sign-flatpak-repo.py` подписывает OSTree commits и summary ключом
из отдельного GPG home и создаёт `.flatpakref`/`.flatpakrepo` для GUI-установки.
`ci/flatpak_update_e2e.py` прошёл установку, обновление, явный откат и отказ
неподписанному commit в отдельной пользовательской установке с временным ключом.
Публичный candidate-репозиторий подписан отдельным release-ключом, который
остаётся на signing workstation; CI-ключ не используется для распространения.
Проверены анонимная установка точного commit и подпись host-пакета.
Холодная загрузка и сон/пробуждение
остаются открытыми. Пакеты пока кандидаты.
Следующий раздел описывает прежний отдельный native preview, не установку Flatpak.

Дополнительно доступен [режим всего компьютера: IPv4 + DNS и nftables kill switch](linux-full-tunnel.md). Ниже описан режим выбранных сетей.

Development preview, 30 сентября 2026. Native-приложение работает от обычного пользователя; отдельная Rust-служба создаёт TUN и маршруты. Официальный TrustTunnel CLI не запускается. Поддерживается один desktop UID на машину и одна активная сессия. На Windows также доступна [Wintun-служба](windows-service.md); macOS поддерживает [системный VPN](macos-system.md).

## Установка и использование

Сборка native-клиента без Flatpak на CachyOS: [cachyos.md](cachyos.md).

Требуются Linux с systemd, iproute2 (`/usr/sbin/ip`), `/dev/net/tun` и сервер с поддержкой HTTP/2. Соберите `cargo build -p rtrust-tun -p rtrust-native --locked` либо используйте соответствующую архитектуре preview-сборку. Из корня проекта:

```sh
sudo sh scripts/install-linux-service.sh "$(id -u)" target/debug/rtrust-service
# GUI запускается без sudo:
target/debug/rtrust-native
```

В готовом пакете `dist/service-preview-linux[-x64]` запустите `sudo sh ./install-linux-service.sh "$(id -u)" ./rtrust-service` из каталога пакета. Linux ARM64 проверен VPN E2E; x86_64 прошёл cross-build и Wayland GUI/CLI smoke под amd64-эмуляцией. Installer копирует бинарник и unit, включает и перезапускает `rtrust-service@UID.service`. Установщик отказывает при активном VPN, аварийном журнале или включённом always-on. Перед атомарной заменой бинарника старая служба останавливается, затем журнал проверяется повторно. Это отдельный установщик службы, не финальный мастер установки приложения.

В настройках подключения выберите **TUN · выбранные IPv4-сети**, введите CIDR через запятую или пробел и нажмите верхнюю кнопку подключения профиля по умолчанию. Например, `10.20.0.0/16, 203.0.113.7/32` — только если эти сети действительно нужны и доступны через ваш endpoint. Поле не заполняется автоматически из импортированной route policy; режим, CIDR и порт SOCKS5 сохраняются вместе с профилями по кнопке «Сохранить шифрованно» и автоматически загружаются при следующем запуске. Подключение не запускается автоматически. Настройки общие для приложения, а не отдельные для каждого профиля.

Разрешено 1–16 непересекающихся канонических IPv4 CIDR с префиксом /8–/32. Default route, loopback, link-local, multicast/reserved и сети с локальными адресами интерфейсов отклоняются. Служба отказывает при конфликтующих policy rules, занятой таблице или интерфейсе. Используются `rtrust0`, адрес `169.254.254.2/32`, таблица `51830`, priority `10530`.

## Область действия и ошибки

Маршруты применяются только к исходящему IPv4-трафику указанного UID в выбранные сети. Служба работает от root, поэтому её транспорт до endpoint не попадает в эти маршруты. Трафик других UID, root/setuid-программ, контейнеров и пересылаемый трафик не покрывается. **Это не защита всего системного трафика.** IPv6, ICMP, фрагментация и управление DNS ещё не поддерживаются. Системный resolver не перенастраивается: DNS от отдельной службы resolver может идти напрямую даже при выбранной IPv4-сети.

В таблице присутствует `unreachable default`: при потере TUN выбранный трафик не переходит на обычный default route. Потеря endpoint переводит сессию в состояние блокировки и запускает автоматическое переподключение. Интервалы повторных попыток — 2, 4, 8, 16 и максимум 30 секунд; каждая попытка ограничена 30 секундами. После 30 секунд стабильной работы интервал сбрасывается при следующем сбое. Правила и unreachable route остаются на месте; восстанавливаются только маршруты к новому TUN. Старые TCP/UDP-потоки не возобновляются: приложения должны открыть новые соединения. Нажатие «Отключить» сначала отменяет переподключение, затем удаляет правила и маршруты, дожидается ACK и возвращает обычную связность. Последующее восстановление endpoint не подключает клиента снова.

Закрытие GUI или потеря его IPC-соединения освобождает сессию и восстанавливает маршруты. Это намеренное поведение preview, а не постоянный kill switch. SIGTERM службы выполняет очистку. При SIGKILL/аварии службы правила и блокировка сохраняются; после её перезапуска нажмите **«Сбросить блокировку после аварии»** в TUN-настройках. Восстановление возможно без подключения к endpoint. Журнал `/run/rtrust/lease.json` содержит только UID и CIDR, имеет права 0600 и сохраняется при неполной очистке. Перезагрузка ОС очищает runtime-журнал и непостоянные правила; автоподключения и защиты до входа пользователя нет.

Служба не хранит профиль на диске. Для переподключения профиль остаётся в памяти на время активной сессии; секретные поля обнуляются при освобождении. После перезапуска самой службы профиль автоматически не восстанавливается. Unix IPC проверяет SO_PEERCRED с обеих сторон: GUI принимает root-сервер, служба — только настроенный UID. Другие процессы того же UID также могут управлять службой. Каталог сокета принадлежит root; кадры имеют лимит размера, версию и ограничение времени первоначального чтения. Одновременно допускается до 16 обработчиков IPC, активная сессия одна. Сетевой стек сейчас тоже находится в root-процессе; дальнейшее разделение привилегий ещё не реализовано. Systemd unit ограничивает capabilities до CAP_NET_ADMIN и доступ к файловой системе/устройствам.

## Проверка

`scripts/service-interop.py` запускается только внутри disposable root Docker-контейнера с NET_ADMIN, SYS_ADMIN, `/dev/net/tun`, Python 3, OpenSSL, curl и iproute2. Нужны собранные `rtrust-service`, `rtrust-inspect` и официальный endpoint 1.1.0 соответствующей архитектуры:

```sh
cargo build -p rtrust-tun -p rtrust-inspect --locked
python3 scripts/service-interop.py /absolute/path/to/trusttunnel_endpoint
```

На Linux ARM64 проверены реальные 512 KiB HTTP через TUN, изменение source address, разделение UID 1000/1001, отказ чужому UID, версия/лимит кадра, запрет второй сессии, Stop ACK и восстановление. SIGKILL службы проверяется при существующем прямом default route: выбранный UID заблокирован, другой UID доступен, перезапуск сохраняет блокировку, авторизованный Recover снимает её. Проверены два последовательных падения/восстановления endpoint: блокировка во время повторных попыток, реальный HTTP после автоматического восстановления, отсутствие дублирующихся правил и отмена переподключения при Stop. Клиент теста использует тот же Rust IPC-код, что и GUI. Повторно пройден [полный data-plane стенд](tun-preview.md): TCP/UDP/DNS, параллельные загрузки и half-close.

Сценарии namespace запускают службу напрямую. Отдельные физические проверки KDE и пакетного lifecycle перечислены выше; они не означают приёмку reboot/sleep. Production-конфигурация сервера не изменялась.
