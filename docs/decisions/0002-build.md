# P0.2 · Воспроизведение Portmaster

S01–S09 сверены с локальным снимком f6d4471bbb13d886e4dcdcd01e38e94f25b4518f. В рабочий проект код не импортирован. Оригинальный и скопированный driver/Cargo.lock имеют одинаковый SHA-256 ceb43150a9eb94a0457f1e74b5c76c3acfa7ec086720ed700922e4d4fa9d8c1f. Граф ниже получен из lock v4 командой py -3 tools/driver_graph.py. Он включает варианты для других целей. Фактический набор скомпилированных библиотек пока неизвестен.

* driver (2021, no_std, staticlib) → wdk → c_helper/x64/c_helper.lib. Запуск из driver фиксирует x86_64-pc-windows-msvc и panic=abort. Debug отвергается при компиляции. WindowsAllocator и panic с bug_check требуют отдельной квалификации отказов.
* driver → protocol. В entry.rs версия подключается из kextinterface/version.txt [2, 1, 2, 0]. Копии только driver недостаточно.
* driver и wdk закрепляют windows-sys 0.52.0 и одну ревизию dffa8b03dc4987c278d82e88015ffe96aa8ac317, как и git-записи lock. В wdk/README.md отмечены зависимые от версии обходные решения. Не обновлять автоматически.
* Release x64 SLN использует WindowsKernelModeDriver10.0, KMDF и каталог платформы. build.rs добавляет путь поиска и отслеживает изменение библиотеки, но не удостоверяет происхождение. В чистой сборке потребуются проверка фактического пути и SHA-256 перед линковкой.
* helper.c и ffi.rs содержат pm_InitDriverObject, pm_WdfObjectGetTypedContextWorker, pm_GetDeviceObject (вызовы interface.rs) и pm_QuerySystemTime (utils.rs). На стенде сверить соглашение вызова, размеры HANDLE, UNICODE_STRING и WDF-структур, смещения и выравнивание с заголовками x64, затем внешние символы обеих LIB через dumpbin.
* В link-dev и шаблоне build_cab точка входа FxDriverEntry через WdfDriverEntry к DriverEntry, SDK 10.0.26100.0 и KMDF 1.15. Шаблон добавляет uuid.lib и ресурс версии. Отдельная линковка должна проверить импорты kernel, WDF, NDIS и FWPKCLNT, использованные версии, целевую архитектуру и карту символов. Сценарии упаковки не запускались.

При исходной проверке rustc и Cargo 1.100.1, каталог SDK 10.0.26100.0 не содержит km. Отдельная машина BUILD §2 не предоставлена. Версии VS, MSBuild, WDK и KMDF для сборки не подтверждены. Нет fetch, сборки, патча, сравнения фактически разрешённых зависимостей, LIB, SYS, подписания и испытаний. T23, T28, T33 остаются открытыми.

## Граф lock
    atomic-polyfill 1.0.3 -> critical-section
    autocfg 1.4.0
    bitflags 1.3.2
    byteorder 1.5.0
    cfg-if 1.0.1
    critical-section 1.2.0
    driver 0.0.0 -> num, num-derive, num-traits, protocol, smoltcp, wdk, windows-sys
    hash32 0.2.1 -> byteorder
    heapless 0.7.17 -> atomic-polyfill, hash32, rustc_version, spin, stable_deref_trait
    lock_api 0.4.13 -> autocfg, scopeguard
    managed 0.8.0
    ntstatus 0.1.2 -> num_enum
    num 0.4.3 -> num-complex, num-integer, num-iter, num-rational, num-traits
    num-complex 0.4.6 -> num-traits
    num-derive 0.4.2 -> proc-macro2, quote, syn
    num-integer 0.1.46 -> num-traits
    num-iter 0.1.45 -> autocfg, num-integer, num-traits
    num-rational 0.4.2 -> num-integer, num-traits
    num-traits 0.2.19 -> autocfg
    num_enum 0.7.3 -> num_enum_derive
    num_enum_derive 0.7.3 -> proc-macro2, quote, syn
    proc-macro2 1.0.95 -> unicode-ident
    protocol 0.0.0 -> num, num-derive, num-traits
    quote 1.0.40 -> proc-macro2
    rustc_version 0.4.1 -> semver
    scopeguard 1.2.0
    semver 1.0.26
    smoltcp 0.10.0 -> bitflags, byteorder, cfg-if, heapless, managed
    spin 0.9.8 -> lock_api
    stable_deref_trait 1.2.0
    syn 2.0.102 -> proc-macro2, quote, unicode-ident
    unicode-ident 1.0.18
    wdk 0.0.0 -> ntstatus, widestring, windows-sys
    widestring 1.2.0
    windows-sys 0.52.0 -> windows-targets
    windows-targets 0.52.5 -> windows_aarch64_gnullvm, windows_aarch64_msvc, windows_i686_gnu, windows_i686_gnullvm, windows_i686_msvc, windows_x86_64_gnu, windows_x86_64_gnullvm, windows_x86_64_msvc
    windows_aarch64_gnullvm 0.52.5
    windows_aarch64_msvc 0.52.5
    windows_i686_gnu 0.52.5
    windows_i686_gnullvm 0.52.5
    windows_i686_msvc 0.52.5
    windows_x86_64_gnu 0.52.5
    windows_x86_64_gnullvm 0.52.5
    windows_x86_64_msvc 0.52.5

## Возобновление P0.2 · изолированная сборка

Вместо сетевого fetch в BUILD §2 нужен готовый офлайн-комплект. Сборочная ВМ второго поколения должна оставаться без сетевых адаптеров. Перед каждым запуском сверять идентичность ВМ и диска, состояние Off и успешный запрос списка адаптеров с нулевым результатом. Ошибка запроса не означает пустой список. Не подключать коммутатор. Нужен доверенный установочный носитель Windows 11 x64 с разрешённым автономным развёртыванием. Не отключать проверки ОС, Secure Boot или TPM.

Нужны совместимые автономные MSVC x64, SDK, WDK, KMDF и интеграция WindowsKernelModeDriver10.0 (либо эквивалентный EWDK), Rust MSVC и Python 3.11+. Полный lock включает 3 локальных пакета, 31 архив реестра с индексом и 10 пакетов одной Git-ревизии windows-rs. Переносить только проверенные зависимости без ключей, профилей и пользовательского Cargo home. До сборки проверить их исходники и build.rs. Не использовать сценарии регистрации, упаковки, сертификатов и загрузки драйвера.

Для сверки графа из staged driver сохранить UTF-8 вывод cargo metadata --format-version 1 --locked --offline в новый локальный файл вне Git. Проверить код выхода, затем выполнить py -3 tools/driver_metadata.py DRIVER_LOCK METADATA_JSON из корня проекта с путями к скопированному driver/Cargo.lock и экспорту. Не публиковать JSON с абсолютными путями. Фильтр платформы в этой проверке исключён, чтобы сохранить весь граф, в том числе неактивные цели. Сверяются хеш lock, пакеты, источники и рёбра. Это не доказательство сборки, состава реально скомпилированных целей или ABI. Записать отдельный результат сборки обеих LIB и сверки символов.

## Контроль переноса архивов

В полном комплекте выполните `py -3 tools/driver_archives.py LOCAL_ARCHIVE_DIRECTORY`. Укажите неизменяемый локальный каталог с файлами .crate прямо в нём. Утилита сверяет SHA-256 исходного driver/Cargo.lock перед использованием имён. Для каждого из 31 архива сверяет SHA-256 без распаковки и запуска. Пропуски, ошибки чтения, подмена содержимого или ссылка вместо обычного файла дают код 1. В выводе нет путей. Прочие файлы в проверку не входят, переносить весь каталог по этому результату нельзя.

Проверка должна пройти для одних и тех же архивов до и после переноса. Отдельно нужны индекс, Git-источники и проверка разрешения всего графа по предыдущему разделу. В автономном госте не выполнять fetch. Синтетические проверки доступны командой `py -3 tools/test_driver_archives.py`. Тест состава lock требует локальный снимок.

## Получение и повторная проверка зависимостей P0.2

Только на машине с разрешением на загрузку использовать новую копию stage.py и пустой, отдельный CARGO_HOME. После проверки снимка выполнить из driver команду `cargo fetch --locked` без фильтра цели. Сверить архивы, неизменность lock и Git-ревизию. Для переноса достаточно каталогов registry/index, registry/cache и git/db с одной закреплённой ревизией. Исключить пользовательские настройки, учётные данные, hooks, ссылки на внешние хранилища и готовые рабочие деревья. Проверить целостность Git, состав файлов и зафиксировать контрольные суммы вне публикации. Формат кэша зависит от версии Cargo.

Для испытания копии задать новый CARGO_HOME только с этими тремя каталогами, CARGO_NET_OFFLINE=true и ту же версию Cargo. Из driver выполнить `cargo metadata --format-version 1 --locked --offline`, проверить код возврата и полный экспорт, как описано выше. Получено 44 пакета и 64 связи. В этом lock каждому разрешённому ID соответствует одно имя в пределах одного потребителя. Проверка сопоставляет dependencies и deps по ID, затем сравнивает имя с декларацией пакета с учётом rename и замены дефиса на подчёркивание. Например, spin использует lock_api как lock_api_crate. Это проверка согласованности графа, она не удостоверяет подлинность самого экспорта или содержимое всех исходников.

Отдельно проверены три NuGet-пакета Microsoft.Windows.WDK.x64, Microsoft.Windows.SDK.CPP.x64 и Microsoft.Windows.SDK.CPP версии 10.0.26100.6584. В них есть заголовки KMDF и файлы сборки, но нет MSVC, MSBuild и полного окружения WindowsKernelModeDriver10.0 для неизменённого .vcxproj. До воспроизведения не переписывать проект под NuGet. Для эталона подходит [EWDK 25H2 для VS 2022](https://learn.microsoft.com/en-us/legal/windows/hardware/enterprise-wdk-license-2022) после личного решения владельца о лицензии. Версии указаны в [таблице Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/other-wdk-downloads).

## Проверка копии перед сборкой

В полном локальном комплекте выполните `py -3 tools/stage.py DEST` с новым каталогом вне проекта и существующим родительским каталогом. Перед переносом и повторно в госте выполните `py -3 tools/stage.py --verify DEST`. В этом режиме достаточно Python 3.11+ и проверенных файлов tools/stage.py, tools/check.py и third-party.lock.json из одного доверенного коммита с сохранением структуры. DEST указывает на каталог с LICENSE и windows_kext. Храните проверяющие программы отдельно от DEST.

Утилита сверяет SHA-256 самого манифеста и всех 92 файлов, включая LICENSE. Пропуски, лишние файлы, изменённые данные, символьные ссылки и точки повторной обработки в копии приводят к отказу. При ошибке отложите копию и подготовьте новую. Проверяйте до запуска инструментов сборки, пока в дереве нет их результатов. Для тестов выполните `py -3 tools/test_stage.py`.

Перед сборкой выполните `py -3 tools/stage.py --verify --check-parents DEST`. В сеансе Direct этот режим обязателен перед Cargo. Помимо снимка он проверяет все каталоги от родителя DEST до корня тома. Причина отказа — внешний Cargo.toml, .cargo/config, .cargo/config.toml, Directory.Build.props, Directory.Build.targets, Directory.Build.rsp, Directory.Solution.props или Directory.Solution.targets. Данные этих файлов не читаются. При отказе проверьте окружение и подготовьте новую копию в отдельном месте. Не удаляйте чужие настройки.

Используйте обычные локальные каталоги без параллельной записи. Проверка не защищает от подмены после чтения. Отдельно проверяйте переменные среды, CARGO_HOME, импорты MSBuild из профиля и установленных инструментов. Результат не подтверждает работу инструментария, сборку или ABI.

## Передача проверки и сборки через PowerShell Direct

### Уже открытая OOBE

[Microsoft описывает Unattend](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/automate-oobe) для прохода oobeSystem. [Параметры обрабатываются до запуска OOBE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/sysprep-command-line-options?view=windows-11). Добавление XML на уже открытом экране не является документированным способом продолжения. Параметр HideWirelessSetupInOOBE управляет показом страницы сети и не отменяет [требований Windows 11 Pro для личного использования](https://www.microsoft.com/en-us/windows/windows-11-specifications). При таком сценарии завершение первичной настройки с нулём адаптеров не подтверждено.

Для разрешённого организационного развёртывания сначала подтвердить применимость к данной установке. [Ctrl+Shift+F3 в OOBE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/boot-windows-to-audit-mode-or-oobe?view=windows-11) перезагружает гостя в режим аудита. Это временный режим подготовки образа под встроенным администратором. Он сохраняется до явного возврата в OOBE. Если такой этап согласован, подготовить и проверить в Windows SIM файл ответов для точной версии образа и следующего прохода oobeSystem. Оставить личные решения владельцу. Для той же установки Microsoft документирует возврат через Sysprep с /oobe и /unattend. Не применять /generalize, не сохранять пароли, не запускать сборки в аудите. Автоматизация ниже не меняет OOBE.

При диагностике различайте явный /unattend и [автоматический поиск файла ответов](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview?view=windows-11). Команда без этого параметра сама по себе не доказывает отсутствие кэшированных настроек. При разрешённом доступе сверяйте время и результат прохода oobeSystem по журналам Panther внутри гостя. Не публикуйте содержимое XML и журналов. [Штатное отключение встроенного администратора в аудите](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/audit-mode-overview?view=windows-11) не объясняет отказ для отдельной обычной записи. Остановите автоматизацию при ошибке входа.

### Применимость пакета подготовки

Мастер [Windows Configuration Designer](https://learn.microsoft.com/en-us/windows/configuration/provisioning-packages/provisioning-packages) поддерживает Pro и позволяет задать локального администратора. Для этого нужны решение владельца, имя и пароль. В проверку переноса учётные данные и .ppkg не входят.

[Инструкция Microsoft для OOBE](https://learn.microsoft.com/en-us/windows/configuration/provisioning-packages/provisioning-apply-package) предусматривает USB на первом экране. Если этот экран пройден, инструкция предлагает сброс. Пять нажатий Windows относятся к обнаружению USB именно в этом сценарии. Другой документированный вариант применения требует завершённой первичной настройки. На странице подключения к сети после выбора региона и раскладки путь без сброса не подтверждён. Виртуальный DVD не указан как замена USB. [Перенаправление устройств в расширенном сеансе Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enhanced-session-mode) требует Remote Desktop в госте. Не включать его ради подготовки.

### Локальная учётная запись для сборки

Для новой установки в режиме аудита Sysprep поддерживает возврат к OOBE на той же машине. Встроенный администратор нужен только для подготовки. Владелец задаёт пароль отдельной обычной учётной записи в локальном скрытом приглашении гостя. [Звёздочка в net user](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/net-user) запрашивает пароль без отображения. Не передавать его в командной строке, XML, сообщениях и журналах. Не использовать пустой пароль или автоматический вход. Создание записи ещё не подтверждает наличие профиля.

При повторной OOBE файл ответов применим для поддерживаемых настроек oobeSystem. Создание пользователя через UserAccounts меняет ход OOBE. Задание пароля таким способом помещает его в файл ответов, даже если его отображение скрыто. Здесь этот вариант исключён. Не скрывать обязательные страницы и не изменять требования ОС. Режим аудита не гарантирует завершения настройки без сети.

### Перед первым сеансом

[PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct) требует запущенную локальную ВМ, настроенный профиль, права администратора Hyper-V на хосте и действительные учётные данные гостя. Владелец завершает поддерживаемую настройку и первый вход, затем подтверждает доступ локально через Get-Credential при каждом новом сеансе. Не передавать секреты агенту. Убедиться, что профиль изолирован, временные каталоги локальные, без посторонних записей и перенаправлений. Для проверки комплекта в госте нужны Python 3.11+ с py.exe, проверенные Cargo и Rust MSVC. Инструменты передаются отдельно после проверки и решений о лицензиях. Не запускать из непроверенного рабочего дерева.

Автономные тесты из корня проекта без прав администратора выполняются командой `pwsh -NoProfile -NonInteractive -File tools/test_direct.ps1`. Для настоящего сеанса в доверенном PowerShell с модулем Hyper-V и доступным параметром New-PSSession -VMId подготовить локальные переменные из независимой записи о создании ВМ. Не подставлять текущие значения автоматически. Переменная $bundle указывает на локальную папку с SHA256SUMS.txt и media, $pin содержит заранее проверенный SHA-256 этого списка.

```powershell
. ./tools/direct.ps1
$target = @{ Name=$expectedName; Id=$expectedVmId; DiskPath=$expectedPath; DiskId=$expectedDiskId }
Invoke-GuardDirect -Target $target -ProbeOnly
```

Первую пробу выполнять только после подтверждения первого входа владельца. Режим `-ProbeOnly` не требует комплекта, Python, Cargo или WDK. До создания временного каталога проверяются состояние IMAGE_STATE_COMPLETE, наличие каталога профиля, активная локальная учётная запись и роль Users. Отдельно проверяются административная роль текущего токена и прямое членство в локальной группе Administrators по SID. UAC может ограничить токен администратора, сохранив членство в группе. Такая запись не допускается. Встроенные записи с RID 500–504 также исключены. На хост возвращаются только логические признаки без имён и SID. Если сеанс недоступен обычной учётной записи или права нельзя проверить, зафиксировать отказ. Не повышать права для прохождения пробы. Хост отправляет 32 байта со случайным идентификатором в probe.txt. Гость проверяет тип, длину и независимо вычисляет SHA-256. После совпадения хеша хост запрашивает тот же файл через Copy-Item -FromSession в отдельный новый временный каталог. Нужны совпадение длины и SHA-256 возвращённой копии с исходным файлом, закрытие сеанса и повторная проверка изоляции. Ожидается одна строка `PROBED roundtrip=32 sha256=<хеш>`. Возвращённый файл не исполняется. Локальные временные файлы пробы удаляются по точным именам. Результат подтверждает только передачу этих байтов в обе стороны. Готовность сборки проверяется отдельно.

После подготовки инструментов команда `Invoke-GuardDirect -Target $target -Media $bundle -InventorySha256 $pin` повторяет пробу в собственном сеансе перед упаковкой. Отказ пробы, неожиданный ответ или изменение изоляции останавливают работу до передачи комплекта.

Контроль перед доступом, до передачи, перед выполнением и при выходе проверяет идентичность, Running, Gen 2, Secure Boot, TPM, единственный динамический VHDX 160 ГиБ и отсутствие адаптеров. Ошибка запроса блокирует успех. На протяжении операции запрещено менять конфигурацию. Проверки дискретны. Передача одного ZIP через Copy-Item -ToSession включает только 92 файла снимка, 70 файлов проверенного кэша Cargo и 7 файлов проекта. До распаковки в новом каталоге гостя сверяется SHA-256. Никаких общих папок, WinRM или сетевых подключений. При повторе создаётся новый каталог. Журналы, граф и результаты остаются в госте под %TEMP% в подкаталоге vg- с уникальным суффиксом.

Ожидаемый ответ по умолчанию `CHECKED stage=92 graph=44` означает успешные проверки stage, тестов stage и driver_metadata и полного cargo metadata с --locked --offline. Для сборки только после проверки зависимостей, build.rs, импортов и инструментов добавить `-ReviewedBuild`. В самом сеансе Direct должны разрешаться доверенные MSBuild.exe, dumpbin.exe и среда WDK x64. Окно LaunchBuildEnv.cmd в VMConnect не передаёт переменные уже созданному сеансу. Пока окружение конкретного EWDK не проверено, оставить сборку выключенной.

Режим сборки выполняет BUILD §2 до двух LIB и сохраняет вывод dumpbin /symbols в госте. Ответ BUILT содержит только два SHA-256. Вывод символов ещё нужно сверить вручную вместе с версиями SDK, WDK, KMDF и фактическими входами. При отказе проверять этап, код возврата и локальные файлы .err и .out в госте. Сеанс закрывается в finally. Линковки SYS, установки и загрузки нет.

## Воспроизведение на хосте через EWDK · 2026-12-24

Владелец разрешил действия на этом хосте и принял лицензию EWDK. Прежняя изолированная ВМ недоступна. Сборка статических библиотек (без установки, загрузки драйвера и изменения сети) выполнена здесь в окружении EWDK. Загрузка и испытания драйвера по-прежнему только в изолированной лаборатории.

Снимок third_party восстановлен из девяти публичных ревизий (work/restore_sources.py), check.verify_sources подтвердил 273 файла / 9 проектов по Git blob и SHA-256; ревизии не менялись. Копия подготовлена py -3 tools/stage.py --check-parents C:\vg-p0\s1 (92 файла). Зависимости загружены cargo fetch --locked без фильтра цели в отдельный CARGO_HOME=C:\vg-p0\cargo-home; cargo metadata --format-version 1 --locked --offline и tools/driver_metadata.py сверили 44 пакета и рёбра с driver/Cargo.lock (SHA-256 ceb43150a9eb94a0457f1e74b5c76c3acfa7ec086720ed700922e4d4fa9d8c1f, идентичен оригиналу).

Среда: EWDK ge_release_svc_prod1.26100.6584 (ISO 20002537472 байта, linkid=2335681, VS Build Tools 17.14.0), смонтирован на G:. Окружение поднято неинтерактивно: call G:\BuildEnv\SetupBuildEnv.cmd amd64, затем call G:\BuildEnv\SetupVSEnv.cmd. EWDK вызывает vsdevcmd.bat с -winsdk=none, поэтому для линковки host build-скриптов Cargo в LIB и INCLUDE добавлены пути SDK um/x64 и ucrt/x64 (иначе LNK1181 kernel32.lib). Фактические версии: MSBuild 17.14.10, MSVC 14.44.35207, SDK/WDK 10.0.26100.0 (QFE 6584), KMDF 1.15, rustc/Cargo 1.100.1. Сборка work/build_p0.cmd: MSBuild c_helper.sln /p:Platform=x64 /p:Configuration=Release (toolset WindowsKernelModeDriver10.0, KMDF 1.15, 0 ошибок, предупреждение MSB8004 о хвостовом слеше OutDir benign) и cargo build --locked --offline --release --target x86_64-pc-windows-msvc из driver (30 crate, windows-sys из закреплённой git-ревизии dffa8b03dc4987c278d82e88015ffe96aa8ac317, 0 ошибок). Исходник собран без патчей.

Результаты (C:\vg-p0\s1\windows_kext):
* c_helper\x64\c_helper.lib — SHA-256 57b8139ea0498172d3f47a02f4aba331ac90e60b668a8f4874e8b348c67e5d88, 108680 байт.
* driver\target\x86_64-pc-windows-msvc\release\driver.lib — SHA-256 11c9f67db168959799c1d9850e6fc15f0de08c4e7939e4a34f0b50494526281b, 8112976 байт.

Сверка символов dumpbin /symbols (C:\vg-p0\c_helper.symbols.txt, driver.symbols.txt, сводка symbols-summary.txt): c_helper определяет четыре обёртки pm_GetDeviceObject, pm_InitDriverObject, pm_QuerySystemTime, pm_WdfObjectGetTypedContextWorker и импортирует WdfFunctions_01015 (KMDF 1.15), WdfDriverGlobals, ExPoolZeroingNativelySupported. driver.lib ссылается на те же четыре pm_* (связь driver → c_helper) и импортирует FwpsCalloutRegister3, FwpsCalloutUnregisterById0, FwpsAllocateNetBufferAndNetBufferList0, FwpsFreeNetBufferList0, FwpsInjectionHandleCreate0/Destroy0, FwpsInjectNetworkSendAsync0/ReceiveAsync0, FwpsInjectTransportSendAsync1/ReceiveAsync0, FwpsPendOperation0, FwpsCompleteOperation0, FwpsQueryPacketInjectionState0, KeBugCheckEx, KeInitializeQueue/KeInsertQueue/KeRemoveQueue/KeRundownQueue, NdisAllocateNetBufferListPool/NdisFreeNetBufferListPool/NdisGetDataBuffer/NdisAdvanceNetBufferDataStart/NdisRetreatNetBufferDataStart, PsGetCurrentProcessId, WdfFunctions_01015, WdfDriverGlobals, ExPoolZeroingNativelySupported. Набор соответствует WFP-callout, WDF, NDIS net buffer и kernel queue; управленческий Fwpm* остаётся в пользовательской службе. Это проверка таблицы символов, не доказательство ABI или загрузки.

### План отдельной линковки SYS (не выполнялся)

driver.lib — статическая библиотека; SYS собирается отдельной линковкой, команды установки и загрузки в P0.2 не входят. Ориентиры из link-dev.ps1 и release/templates/build_cab.ps1 (только чтение): точка входа FxDriverEntry через WdfDriverEntry к DriverEntry, KMDF 1.15, SDK 10.0.26100, uuid.lib и ресурс версии. План: слинковать driver.lib + c_helper.lib с ntoskrnl.lib, hal.lib, wdfldr.lib (WdfVersionBind/Unbind), fwpkclnt.lib (Fwps*), ndis.lib (Ndis*), bufferoverflowfastfailk.lib, uuid.lib; entry через WdfDriverEntry; целевая архитектура x64, kernel-mode subsystem; сверить импорты kernel/WDF/NDIS/FWPKCLNT и декорирование символов с заголовками x64; подписать тестовым сертификатом только в лаборатории. Переименование LIB в SYS недопустимо. Отдельная линковка, подпись и загрузка требуют изолированной лаборатории и решения владельца о тестовой подписи; на хосте не выполняются.
