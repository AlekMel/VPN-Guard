# 0004 · Импорт kernel и рабочая ветка

S17–S24. BUILD.md § 4. Первая фиксация — только импорт и перечень источников; изменения имён/GUID и замена протокола идут отдельными патчами позже. kernel/ исключён из открытого репозитория (.gitignore), это локальная рабочая ветка; перечень источников — kernel/SOURCES.md.

## Происхождение и проверка

Импорт скопирован из проверенной копии снимка C:\vg-p0\s1\windows_kext (подготовлена tools/stage.py, 92 файла сверены с third-party.lock.json). Скопированы driver, wdk, c_helper, protocol, kextinterface/version.txt с сохранением относительных путей и LICENSE в kernel/. Артефакты сборки (target, x64) не копировались. work/kernel_sources.py сверил каждый импортированный файл с SHA-256 снимка: 73 файла совпали, LICENSE совпал; единственное отличие — патч wdk/build.rs (ниже). Перечень с хешами — kernel/SOURCES.md.

## Структура workspace

kernel/Cargo.toml — отдельный workspace, resolver 2, members driver и wdk; protocol оставлен path-зависимостью driver, а не членом, чтобы lock не тянул dev-зависимость protocol (rand) как члена. kernel/.cargo/config.toml задаёт target x86_64-pc-windows-msvc и rustflags panic=abort; профиль release panic=abort. Параметры ядра применяются только внутри kernel/, не к пользовательским crates родительского workspace. kernel/Cargo.lock — собственный lock: создан из закреплённого driver/Cargo.lock и дополнен деревом rand (9 пакетов: rand 0.8.8, rand_chacha, rand_core, getrandom, libc, ppv-lite86, wasi, zerocopy, zerocopy-derive) после cargo fetch; закреплённые версии драйвера и git-ревизия windows-sys dffa8b03dc4987c278d82e88015ffe96aa8ac317 сохранены.

## Патч wdk/build.rs (единственный)

Upstream emit относительный путь поиска cargo:rustc-link-search=native=../c_helper/x64. rustc разрешает его от своего CWD; в Cargo workspace это корень kernel/, а не каталог пакета driver, поэтому c_helper.lib не находился (ошибка «could not find native static library c_helper»). Патч якорит путь к CARGO_MANIFEST_DIR (каталог crate wdk, kernel/wdk), делая его абсолютным: ../c_helper/x64 → kernel/c_helper/x64. Логика upstream, связываемая библиотека и её расположение не меняются. Исходный хеш снимка f3840310d44f1b3bb8f6c004f65a70d0e737cb5790c82a60e9f2a773c3f50b36; патч зафиксирован в kernel/SOURCES.md. Это инфраструктурный патч сборки, отдельный от будущих патчей имён/GUID и протокола.

## Сборка и сверка

Окружение EWDK ge_release_svc_prod1.26100.6584 (G:), SetupBuildEnv.cmd amd64 + SetupVSEnv.cmd, LIB/INCLUDE дополнены SDK um/x64 и ucrt/x64 (см. 0002-build.md). work/build_kernel.cmd: MSBuild c_helper.sln Release x64 (toolset WindowsKernelModeDriver10.0, KMDF 1.15, 0 ошибок) и cargo build --locked --offline --release -p driver из kernel/ (0 ошибок). kernel/c_helper/x64/c_helper.lib и kernel/target/x86_64-pc-windows-msvc/release/driver.lib собраны.

kernel driver.lib SHA-256 797a1f64e42fef133e6e01861d381837b4b9cef24995b7ad03ad5497280d3713 (8113072 байт). Отличие от staged driver.lib (11c9f67d…, 8112976 байт) — 96 байт метаданных пути поиска wdk; кодогенерация та же. dumpbin /symbols: 31 значимый импорт kernel driver.lib идентичен staged (work/compare_symbols.py): четыре pm_* (GetDeviceObject, InitDriverObject, QuerySystemTime, WdfObjectGetTypedContextWorker), Fwps* (callout/injection), Ke*Queue, KeBugCheckEx, Ndis*NetBuffer*, PsGetCurrentProcessId, WdfFunctions_01015 (KMDF 1.15), WdfDriverGlobals, ExPoolZeroingNativelySupported. Это проверка таблицы символов, не доказательство ABI или загрузки.

## Дальнейшие шаги (не выполнены)

Второй патч: имена устройства, службы, INF, provider, sublayer и GUID всех callout. Третий: замена старого протокола; удаление protocol и зависимости от version.txt только после проверок ссылок. Планировщик фильтров без системных вызовов (снимки наборов объектов, отказ на каждом шаге) — автономная часть P1.4. Собственные WFP-объекты, переход загрузки, постоянство и временная сессия — только на изолированном стенде с офлайн-восстановлением и доступом к консоли. Линковка SYS, подпись и загрузка требуют лаборатории и решения владельца о тестовой подписи.