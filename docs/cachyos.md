# Сборка из исходников на CachyOS

CachyOS ставит пакеты через `pacman`, как Arch Linux. Эта страница собирает native-клиент и привилегированную службу из git и запускает окно без Flatpak. Flatpak остаётся отдельным способом поставки GUI: вне песочницы `rtrust-native` подключается к Unix-сокету службы напрямую. Обход через D-Bus используется только когда окружение само задало `FLATPAK_ID`.

Это процедура сборки по скриптам репозитория. Она не является приёмкой установленного пакета на CachyOS: reboot, sleep и проверка на физической машине здесь не зафиксированы.

## Пакеты

```sh
sudo pacman -S --needed base-devel git rust iproute2 nftables
```

`base-devel` нужен компилятору crate `ring`. Репозиторный `rust` подходит, если `rustc --version` не ниже 1.89. CI собирает Rust 1.98.1. Если пакет старше 1.89, поставьте toolchain через `rustup` и проверьте, что `rustc` и `cargo` указывают на него. Два компилятора в начале `PATH` не смешивайте.

Служба и установщик вызывают `/usr/sbin/ip` и `/usr/sbin/nft`, режим всего компьютера дополнительно вызывает `/usr/bin/resolvectl`. Пакеты `iproute2`, `nftables` и `systemd` дают эти файлы: в текущем Arch и CachyOS каталог `/usr/sbin` является ссылкой на `/usr/bin`. Нужен также `/dev/net/tun`.

Ключ зашифрованного хранилища профилей пишется только в Secret Service текущей сессии (`org.freedesktop.secrets`). Код не обращается к отдельному API KWallet, и открытого текстового запасного варианта нет. В Plasma этот интерфейс обычно даёт разблокированный KWallet, если у кошелька включён Secret Service. В минимальной Wayland-сессии без этого интерфейса поставьте и запустите `gnome-keyring`; иначе хранилище не откроется.

## Сборка

Собирайте от обычного пользователя, из полного дерева git. `--locked` берёт `Cargo.lock`, включая локальные патчи `vendor/h2` и `vendor/h3`. Пакет `rtrust-tun` собирает два бинарника: службу `rtrust-service` и отдельный preview CLI `rtrust-tun`. Для установки нужен только первый. CLI `rtrust-tun` принимает профиль, имя интерфейса и IPv4-адрес и не меняет маршруты по умолчанию, DNS и firewall.

```sh
git clone https://github.com/onixus/Rust-trustvpn.git
cd Rust-trustvpn
cargo build --release -p rtrust-native -p rtrust-tun --locked
```

Результат:

- `target/release/rtrust-native` — окно
- `target/release/rtrust-service` — служба

Release-профиль включает thin LTO. При нехватке памяти ограничьте параллелизм: `CARGO_BUILD_JOBS=2 cargo build --release -p rtrust-native -p rtrust-tun --locked`.

## Служба

На машине поддерживается один desktop UID. Перед установкой и повторной установкой отключите VPN, снимите always-on и сбросьте аварийную блокировку. Пока существуют `/run/rtrust/full.json`, `/run/rtrust/lease.json` или `/var/lib/rtrust/always-on.rtrust`, установщик отказывается менять бинарник.

Запускайте скрипт от root и передайте свой обычный UID, не 0:

```sh
sudo sh scripts/install-linux-service.sh "$(id -u)" target/release/rtrust-service
systemctl is-active "rtrust-service@$(id -u).service"
```

Скрипт копирует бинарник в `/usr/libexec/rtrust/rtrust-service`, ставит `rtrust-service@.service` и `rtrust-boot-guard@.service`, включает службу этого UID и добавляет drop-in, чтобы NetworkManager и systemd-networkd ждали `rtrust-boot-guard@UID`. Чужие правила firewall и маршруты скрипт не удаляет. Если нет `/usr/sbin/nft` или `/usr/bin/resolvectl`, установка службы всё равно завершается, но печатает предупреждение: режим всего компьютера их требует.

Повторная сборка ставится тем же скриптом и тем же путём к новому `target/release/rtrust-service`.

## Окно

Сессия должна быть Wayland. Linux-сборка native-клиента включает backend Wayland и не включает X11. Запускайте клиент без `sudo`, иначе сокет службы его не примет:

```sh
./target/release/rtrust-native
```

Пункт меню необязателен. `Exec` должен указывать на собранный бинарник. Обработчики ссылок совпадают с `LINK_SCHEMES`: `tt://`, `hy2://`, `hysteria2://`, `vless://`. Ассоциацию на все файлы `.toml` не задавайте: импорт файла остаётся действием внутри приложения или аргументом запуска.

```sh
install -Dm644 packaging/branding/icon.svg \
  "$HOME/.local/share/icons/hicolor/scalable/apps/org.rtrusttunnel.Native.svg"
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/org.rtrusttunnel.Native.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=R-TrustTunnel
Comment=TrustTunnel VPN profile manager
Exec=$PWD/target/release/rtrust-native %U
Icon=org.rtrusttunnel.Native
Terminal=false
Categories=Network;Security;
MimeType=x-scheme-handler/tt;x-scheme-handler/hy2;x-scheme-handler/hysteria2;x-scheme-handler/vless;
StartupNotify=true
EOF
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
```

Когда трей поднялся, закрытие окна оставляет процесс в трее. Если трей недоступен, окно сворачивается и завершается только пунктом «Выход». Импорт профиля и режим подключения выбираются в приложении. SOCKS5 по умолчанию слушает `127.0.0.1:1080` и не требует службу. Режимы выбранных сетей и всего компьютера требуют установленную службу.

Для всего компьютера `resolvectl status` должен выполняться успешно: без работающего `systemd-resolved` подключение этого режима отклоняется. Установщик сам не переключает системный DNS-менеджер. Подробности и границы режима: [linux-full-tunnel.md](linux-full-tunnel.md). Режим выбранных сетей описан в [linux-service.md](linux-service.md).

Поиск обновления в этой ветке по-прежнему предлагает Linux-клиенту файл `R-TrustTunnel-Linux-x86_64.flatpak`. Совпадение с `SHA256SUMS` не подменяет установленные бинарники и не запускает пакет.

## Пакет Arch

`scripts/package-linux-host.py` собирает только привилегированную службу: `rtrust-service`, unit-файлы, polkit, D-Bus policy и пункт «R-TrustTunnel Service Setup». Окна в пакете нет. После успешной настройки пункт больше не предлагает открыть Flatpak.

Соберите пакет на Linux из уже собранного `target/release/rtrust-service`. `pkgrel` — номер сборки пакета, не часть версии приложения:

```sh
python3 scripts/package-linux-host.py --pkgrel 3
sudo pacman -U dist/rtrust-host-0.7.1-3-x86_64.pkg.tar.zst
```

`pacman -U` заменяет службу, поставленную `install-linux-service.sh`, если оба пишут `/usr/libexec/rtrust/rtrust-service`. Пока есть `/run/rtrust/full.json`, `/run/rtrust/lease.json` или `/var/lib/rtrust/always-on.rtrust`, обновление пакета обязано прерваться и не менять бинарник. Окно по-прежнему запускается отдельно, без `sudo`.
