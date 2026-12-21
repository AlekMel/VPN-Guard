# Сборка и воспроизведение P0

## 1. Чистая модель на обычном компьютере

Распаковать в короткий путь, например C:\Dev\VPN-Guard. Открыть именно каталог с Cargo.toml и AGENTS.md. Нужен Python 3.11+ с tomllib. Для Rust использовать stable MSVC x64 на Windows с установленными средствами C++ и Windows SDK. Формат edition 2024 требует Rust 1.85 или новее. Точная версия проверки архива записана в STATUS.md. PowerShell запускать без повышения прав. Если Python доступен через python, заменить только py -3 на python.

```powershell
py -3 --version
py -3 tools/check.py
py -3 tools/test_reports.py
rustc -Vv
cargo -V
cargo fmt --all -- --check
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo run --example demo --locked --offline
```

Ожидаются 273 исходных файла с контрольными суммами, 63 проверенные позиции, 34 определения, успешные тесты и 12 строк решений после предупреждения в демо. Для VPN=false браузер сохраняет адаптер 7 только с активным разрешением. Для Chrome и системного DNS в этом состоянии нет разрешённого канала. Код работает в памяти. Проверки не настраивают Windows. Убедиться, что каждая команда завершилась кодом 0. При отсутствии fmt/clippy установить соответствующие компоненты своей цепочки Rust. До добавления зависимостей пакет не требует доступа к реестру Cargo.

На Linux для дополнительной проверки типов с предварительно установленной стандартной библиотекой цели можно выполнить `cargo check --workspace --all-targets --locked --offline --target x86_64-pc-windows-msvc`. Проверка не выполняет линковку, загрузку драйвера или вызовы Windows.

## 2. Контрольный образ Portmaster без установки

Только на отдельной Windows-машине сборки. Понадобятся Visual Studio 2022 с Desktop development with C++, MSVC x64, совместимые SDK и WDK с интеграцией MSBuild, KMDF и Rust MSVC. Сверить [требования WDK](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk). Ссылка на 10.0.26100.0 в release/templates/build_cab.ps1 относится к конкретному upstream-скрипту. Зафиксировать реально установленную пару. Проверить наличие платформы WindowsKernelModeDriver10.0. В этом архиве нет инструментов Microsoft, закрытых ключей, системного драйвера или внешнего кэша Cargo.

1. Прочитать S01–S09. Проверить c_helper.vcxproj, build.rs, драйверный Cargo.lock и источники зависимостей до первой сборки. Любой build.rs выполняется на машине сборки.
2. Запустить следующий блок из корня в Developer PowerShell for VS 2022 x64. Новый каталог должен находиться вне репозитория и вне других Cargo workspace. Не задавать глобальный CARGO_TARGET_DIR или переопределения RUSTFLAGS для этой сессии. Если они нужны в других проектах, использовать чистую сессию.
3. Подготовка только копирует снимок. Первый cargo fetch требует доступа к crates.io и Microsoft windows-rs на GitHub либо подготовленного кэша. Команда cargo build далее принудительно работает офлайн.

```powershell
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:TEMP ('vg-p0-' + [guid]::NewGuid().ToString('N'))
py -3 tools/stage.py $base
if ($LASTEXITCODE -ne 0) { throw 'Проверка или копирование не выполнены' }
Push-Location (Join-Path $base 'windows_kext')
try {
    Get-Command MSBuild.exe, rustc, cargo
    if ($env:CARGO_TARGET_DIR -or $env:RUSTFLAGS -or $env:CARGO_ENCODED_RUSTFLAGS) {
        throw 'Для эталона нужна чистая сессия сборки'
    }
    MSBuild.exe .\c_helper\c_helper.sln /m /t:Build /p:Platform=x64 /p:Configuration=Release
    if ($LASTEXITCODE -ne 0) { throw 'Ошибка WDK или MSBuild' }
    Get-FileHash .\c_helper\x64\c_helper.lib -Algorithm SHA256
    Push-Location .\driver
    try {
        rustc -Vv
        cargo fetch --locked --target x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось получить зависимости по lock' }
        cargo build --locked --offline --release --target x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw 'Базовый driver.lib не собран' }
        Get-FileHash .\target\x86_64-pc-windows-msvc\release\driver.lib -Algorithm SHA256
    } finally { Pop-Location }
} finally { Pop-Location }
Write-Output $base
```

В журнал P0 вложить версии VS/MSBuild/SDK/WDK/KMDF, rustc -Vv, SHA исходного снимка и обеих библиотек, список разрешённых зависимостей и сведения о цели. Статическая библиотека driver.lib ещё требует отдельной линковки в SYS. Проверить таблицу символов через dumpbin и сверить внешние импорты с WDK. Сравнить link-dev.ps1 и release/templates/build_cab.ps1 как тексты. Не запускать автоматическую регистрацию, загрузку, подпись, отправку или копирование по сети. Для испытаний использовать собственный проект пакета и допустимый для тестовой среды процесс подписи Microsoft. Без этого P0 по загрузке остаётся открытым.

## 3. Диагностика

| Наблюдение | Проверить | Решение |
|---|---|---|
| modified в check.py | автозамена LF/CRLF, редактор, синхронизация | Сравнить с чистым ZIP. Не пересчитывать lock по изменённому дереву |
| Ошибка MSB8020 | расширение WDK, совпадение SDK и WDK, выбранная VS | Восстановить компоненты WDK. Сохранить драйверный toolset |
| Не найден c_helper.lib | Release x64, сборка именно SLN, OutDir, имя вывода | Проверить c_helper/x64 и wdk/build.rs. Не брать библиотеку из сторонней поставки |
| Нет kextinterface/version.txt | скопирован лишь driver | Создать новую полную копию stage.py |
| Cargo требует изменить lock | прочитать driver/Cargo.toml, wdk/Cargo.toml, версии Cargo, git source, patch-конфиги | Сохранить ошибку. Разобрать разницу в отдельной копии и зафиксировать патч зависимостей отдельно. Не обновлять весь граф |
| Вызван compile_error! | debug-режим | Запускать release из driver для применения .cargo/config.toml |
| Отсутствует windows-sys | проверить Git rev dffa8b03dc4987c278d82e88015ffe96aa8ac317 и источник fetch | Получить фиксированную ревизию. Прочесть wdk/README.md до замены bindings |
| Сбой линковки SYS | архитектура и библиотеки kernel mode, entry, KMDF, декорирование символов | Сравнить сигнатуры и параметры линковки. Не переименовывать LIB в SYS |
| Загрузка отклонена | подпись, пакет, политика CI, совместимость HVCI | Считать конфигурацию неподдержанной до корректной сборки и подписи. Защиту Windows оставить включённой |

## 4. Рабочая ветка

Создать kernel/ как отдельное Cargo workspace с собственными lock и профилем panic=abort. После воспроизведения копировать driver, wdk, c_helper и временно protocol, kextinterface/version.txt с сохранением относительных путей и LICENSE в kernel/. Первая фиксация содержит только импорт и перечень источников. Второй патч меняет имена устройства, службы, INF, provider, sublayer и GUID всех callout. Третий заменяет старый протокол. Удалять protocol и зависимость от version.txt только после проверок ссылок. Сохранять отдельные журналы upstream и нашего проекта. Вне kernel/ не использовать параметры ядра для пользовательского кода. Перед поставкой заново зафиксировать toolchain, зависимости, lock, инструкции, SBOM, публичные хеши и происхождение изменений.
