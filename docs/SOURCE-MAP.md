# Карта исходников и изменений

Все пути ниже отсчитываются от third_party. Ссылки открывают локальную копию. Число после имени файла указывает стартовую строку в зафиксированной ревизии. Для перехода в VS Code используйте Ctrl+G. В ANCHORS.csv приведены точные строки для поиска после переноса. В FILES.csv есть ссылка на оригинал и контрольная сумма каждого файла. Повтор одного пути означает несколько независимых мест аудита.

Обозначения целей в новом коде приведены в IMPLEMENTATION.md. Копировать разрешено только выбранные компоненты Portmaster в собственном дереве с сохранением лицензий и заголовков. Для остальных проектов воспроизвести требуемое поведение по тестам. Не запускать чужие сценарии из этого каталога.

## P0. Воспроизвести сборку

| № | Снимок и строка | Что сделать в нашем коде | Проверка |
|---|---|---|---|
| S01 | [portmaster/windows_kext/driver/Cargo.toml · 24](../third_party/portmaster/windows_kext/driver/Cargo.toml) | Закрепить windows-sys в обеих зависимостях. Проверить совпадение rev с driver/Cargo.lock. Отдельная задача на смену bindings. | T33 |
| S02 | [portmaster/windows_kext/driver/.cargo/config.toml · 3](../third_party/portmaster/windows_kext/driver/.cargo/config.toml) | Выполнить Cargo из каталога driver. Сохранить target MSVC и panic=abort для ядра. Не распространять параметры на GUI. | T33 |
| S03 | [portmaster/windows_kext/driver/src/lib.rs · 1](../third_party/portmaster/windows_kext/driver/src/lib.rs) | Сохранить no_std и минимальное окружение. Проследить обработчики panic и аллокаций. Проверить отсутствие unwinding. | T28 T33 |
| S04 | [portmaster/windows_kext/c_helper/helper.c · 31](../third_party/portmaster/windows_kext/c_helper/helper.c) | Собрать все четыре обёртки. Согласовать WDF, соглашения о вызове и владение. До проверки эквивалента FFI не удалять. | T33 |
| S05 | [portmaster/windows_kext/c_helper/c_helper.vcxproj · 56](../third_party/portmaster/windows_kext/c_helper/c_helper.vcxproj) | Проверить выбранные PlatformToolset и каталог результата статической библиотеки при Release x64. | T33 |
| S06 | [portmaster/windows_kext/wdk/build.rs · 4](../third_party/portmaster/windows_kext/wdk/build.rs) | Убедиться, что найден x64/c_helper.lib. Запретить случайную подстановку чужой бинарной версии. | T33 |
| S07 | [portmaster/windows_kext/wdk/src/ffi.rs · 307](../third_party/portmaster/windows_kext/wdk/src/ffi.rs) | Сверить имена функций и типы с helper.c. Записать размер и выравнивание общих структур x64. | T33 |
| S08 | [portmaster/windows_kext/driver/src/entry.rs · 13](../third_party/portmaster/windows_kext/driver/src/entry.rs) | Сначала перенести kextinterface/version.txt, затем заменить зависимость собственной версией ABI. | T23 T33 |
| S09 | [portmaster/windows_kext/release/templates/build_cab.ps1 · 6](../third_party/portmaster/windows_kext/release/templates/build_cab.ps1) | Использовать для сверки версии SDK и шага линковки. Разработать новый процесс упаковки со своими именами и INF. | T33 |

## P1. Блокировка, служба и протокол

| № | Снимок и строка | Что сделать в нашем коде | Проверка |
|---|---|---|---|
| S10 | [portmaster/windows_kext/driver/src/entry.rs · 32](../third_party/portmaster/windows_kext/driver/src/entry.rs) | Разделить инициализацию и активацию. При частичном старте отменять только созданные ресурсы в обратном порядке. | T14 T30 |
| S11 | [portmaster/windows_kext/driver/src/entry.rs · 84](../third_party/portmaster/windows_kext/driver/src/entry.rs) | Закрыть выдачу, дождаться rundown и завершить отложенные операции безопасным отказом. Базовые правила живут отдельно. | T15 T30 |
| S12 | [portmaster/windows_kext/driver/src/device.rs · 74](../third_party/portmaster/windows_kext/driver/src/device.rs) | Заменить доверие PID проверкой ACL управляющего устройства, service SID и сессии открытого файла. | T16 T24 |
| S13 | [portmaster/windows_kext/driver/src/device.rs · 144](../third_party/portmaster/windows_kext/driver/src/device.rs) | Удалить старые команды verdict/inject. Ввести декодер ограниченных кадров guard-driver-api. | T15 T23 |
| S14 | [portmaster/windows_kext/driver/src/device.rs · 321](../third_party/portmaster/windows_kext/driver/src/device.rs) | Сначала сделать все динамические права недействительными, потом остановить очереди. Нагрузка не должна удерживать разрешения. | T15 T30 |
| S15 | [portmaster/windows_kext/protocol/src/command.rs · 1](../third_party/portmaster/windows_kext/protocol/src/command.rs) | Разобрать старую структуру лишь для понимания интеграции. Заменить версиями, длинами, нулевыми резервами и проверкой поколения. | T23 |
| S16 | [portmaster/windows_kext/protocol/src/info.rs · 85](../third_party/portmaster/windows_kext/protocol/src/info.rs) | Новая ограниченная очередь без содержимого пакетов. При переполнении считать потери. Отправка диагностических данных не задерживает решения. | T28 |
| S17 | [portmaster/windows_kext/wdk/src/filter_engine/ffi.rs · 32](../third_party/portmaster/windows_kext/wdk/src/filter_engine/ffi.rs) | Оставить динамическую сессию только для временных прав. В guard-wfp выделить постоянные объекты и отдельные правила загрузки. | T14 T30 |
| S18 | [portmaster/windows_kext/wdk/src/filter_engine/ffi.rs · 228](../third_party/portmaster/windows_kext/wdk/src/filter_engine/ffi.rs) | Сверить begin/commit/abort. В службе обеспечить откат при каждой ошибке и повторную инвентаризацию. | T23 T30 |
| S19 | [portmaster/windows_kext/driver/src/ale_callouts.rs · 107](../third_party/portmaster/windows_kext/driver/src/ale_callouts.rs) | Заново определить исходы всех ветвей, включая пропажу устройства, shutdown, loopback и reauth. Удалить автоматический permit для управляющего процесса. | T15 T19 T30 |
| S20 | [portmaster/windows_kext/driver/src/packet_callouts.rs · 91](../third_party/portmaster/windows_kext/driver/src/packet_callouts.rs) | Убрать льготу служебного трафика Portmaster. Не давать доверия по одному порту, адресу или метке инъекции. | T19 T22 |
| S21 | [wireguard/tunnel/firewall/blocker.go · 102](../third_party/wireguard/tunnel/firewall/blocker.go) | Составить схему порядка правил и транзакций. Запрет переживает закрытие сессии. | T10 T30 |
| S22 | [wireguard/tunnel/firewall/rules.go · 28](../third_party/wireguard/tunnel/firewall/rules.go) | Сравнить условия LUID, DHCP, NDP, DNS и blockAll. Заменить широкие исключения для службы, Hyper-V и loopback точными условиями. | T18 T20 T21 |
| S23 | [ivpn/daemon/service/firewall/firewall_windows.go · 120](../third_party/ivpn/daemon/service/firewall/firewall_windows.go) | Сверить хранение постоянного состояния и обнаружение после перезапуска. Проверять реальные объекты. | T14 T23 |
| S24 | [mullvad/src/firewall/firewall.cpp · 36](../third_party/mullvad/src/firewall/firewall.cpp) | Сравнить срок жизни WFP-сессии с нашим базовым запретом. Уничтожение динамической сессии обязано закрыть выход. | T30 |

## P2. Настоящий сокет и проверка владельца

| № | Снимок и строка | Что сделать в нашем коде | Проверка |
|---|---|---|---|
| S25 | [portmaster/windows_kext/driver/src/callouts.rs · 10](../third_party/portmaster/windows_kext/driver/src/callouts.rs) | Добавить собственные регистрации BIND_REDIRECT v4/v6 и декларативный реестр слоёв с условием поддержки и откатом. | T06 T31 |
| S26 | [portmaster/windows_kext/wdk/src/filter_engine/layer.rs · 152](../third_party/portmaster/windows_kext/wdk/src/filter_engine/layer.rs) | Сверить GUID и индексы с установленным WDK. Само наличие enum не регистрирует обработчик. | T31 |
| S27 | [portmaster/windows_kext/wdk/src/filter_engine/callout_data.rs · 109](../third_party/portmaster/windows_kext/wdk/src/filter_engine/callout_data.rs) | Использовать Option для PID, пути и endpoint. Различать отсутствие поля и нулевое значение. Зафиксировать доступность метаданных по слоям. | T02 T16 |
| S28 | [portmaster/windows_kext/wdk/src/filter_engine/connect_request.rs · 49](../third_party/portmaster/windows_kext/wdk/src/filter_engine/connect_request.rs) | Оставить как пример работы с адресами. Создать новый bind_request.rs для FWPS_BIND_REQUEST0. Не менять адрес назначения. | T29 T31 |
| S29 | [portmaster/windows_kext/driver/src/ale_callouts.rs · 68](../third_party/portmaster/windows_kext/driver/src/ale_callouts.rs) | Сверить нормализацию v4/v6 и byte order. На AUTH_CONNECT проверить решение, включая повторную авторизацию и путь. | T05 T06 |
| S30 | [portmaster/windows_kext/driver/src/ale_callouts.rs · 348](../third_party/portmaster/windows_kext/driver/src/ale_callouts.rs) | Удалять привязку экземпляра endpoint и его UDP-получателей. Позднее событие не удаляет нового владельца. | T16 T32 |
| S31 | [portmaster/windows_kext/driver/src/connection_map.rs · 8](../third_party/portmaster/windows_kext/driver/src/connection_map.rs) | Переписать ключи. К порту добавить экземпляр процесса, endpoint, compartment, семейство, адреса, поколения, протокол и удалённый узел. | T05 T16 |
| S32 | [portmaster/windows_kext/driver/src/connection_cache.rs · 37](../third_party/portmaster/windows_kext/driver/src/connection_cache.rs) | Сделать актуальность обязательной при каждом попадании. Отзыв синхронный. Очистка мусора не обеспечивает отзыв. | T04 T34 |
| S33 | [portmaster/windows_kext/driver/src/packet_callouts.rs · 20](../third_party/portmaster/windows_kext/driver/src/packet_callouts.rs) | Создать проверку фактического интерфейса для v4 и v6. При неоднозначном соответствии пакета разрешению запретить выход. | T05 T13 T31 |
| S34 | [portmaster/windows_kext/driver/src/connection.rs · 16](../third_party/portmaster/windows_kext/driver/src/connection.rs) | Удалить RedirectInfo для пользовательского Direct и связанный путь к 719. Проверить отсутствие перенаправления на loopback. | T29 |
| S35 | [portmaster/service/firewall/split-tunnel.go · 1](../third_party/portmaster/service/firewall/split-tunnel.go) | Проследить связь с service/splittun/proxy. Не создавать Go-службу и сокеты-посредники. | T29 |
| S36 | [mullvad/src/firewall/filters.cpp · 35](../third_party/mullvad/src/firewall/filters.cpp) | Сопоставить типы фильтров и протоколы. Не копировать выбор connect redirect для смены локального TCP-адреса. | T31 |
| S37 | [mullvad/src/firewall/callouts.cpp · 232](../third_party/mullvad/src/firewall/callouts.cpp) | Сравнить wildcard и заданный источник. Исключить изменение loopback. Положительное прохождение TCP implicit bind обязательно. | T19 T31 |
| S38 | [mullvad/src/firewall/callouts.cpp · 495](../third_party/mullvad/src/firewall/callouts.cpp) | Разобрать отличие TCP-пути. Не опираться на недокументированное изменение локальной стороны. При неуспехе оформить ограничение. | T31 |
| S39 | [mullvad/src/procmgmt/procmgmt.cpp · 174](../third_party/mullvad/src/procmgmt/procmgmt.cpp) | Учитывать гонку регистрации процесса. Не копировать передачу разрешения от предка. | T03 T32 |
| S40 | [mullvad/src/ioctl.cpp · 127](../third_party/mullvad/src/ioctl.cpp) | Исключить наследование также при пересчёте настроек и исчезновении родителя. | T32 |

## P1–P4. Адаптеры, DNS и интеграция

| № | Снимок и строка | Что сделать в нашем коде | Проверка |
|---|---|---|---|
| S41 | [v2rayn/v2rayN/ServiceLib/Handler/Builder/CoreConfigContextBuilder.cs · 1](../third_party/v2rayn/v2rayN/ServiceLib/Handler/Builder/CoreConfigContextBuilder.cs) | Определить выбранный движок, входы и условия генерации. Сверить с реально запущенными образами, PID и сокетами. | T11 T22 |
| S42 | [v2rayn/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayInboundService.cs · 93](../third_party/v2rayn/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayInboundService.cs) | Сравнить параметры TUN, IPv6, строгой маршрутизации и DNS с фактическими маршрутами и WFP. Чужие запреты не снимать. | T06 T24 |
| S43 | [v2rayn/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayRoutingService.cs · 1](../third_party/v2rayn/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayRoutingService.cs) | Проследить порядок правил и выход по умолчанию. При любом потенциальном direct для обычного трафика сохранить внешний барьер. | T01 T10 T22 |
| S44 | [v2rayn/v2rayN/ServiceLib/Services/CoreConfig/Singbox/SingboxInboundService.cs · 65](../third_party/v2rayn/v2rayN/ServiceLib/Services/CoreConfig/Singbox/SingboxInboundService.cs) | Сравнить параметры TUN, IPv6, строгой маршрутизации и DNS с фактическими маршрутами и WFP. Чужие запреты не снимать. | T06 T24 |
| S45 | [v2rayn/v2rayN/ServiceLib/Services/CoreConfig/Singbox/SingboxRoutingService.cs · 1](../third_party/v2rayn/v2rayN/ServiceLib/Services/CoreConfig/Singbox/SingboxRoutingService.cs) | Проследить порядок правил и выход по умолчанию. При любом потенциальном direct для обычного трафика сохранить внешний барьер. | T01 T10 T22 |
| S46 | [portmaster/service/nameserver/nameserver.go · 1](../third_party/portmaster/service/nameserver/nameserver.go) | Оценить границы общего резолвера. Не вводить глобальную привилегию DNS. | T07 T18 |
| S47 | [pia/PiaWFPCallout/Driver.c · 142](../third_party/pia/PiaWFPCallout/Driver.c) | Понять различие обычного DNS и зашифрованных потоков. Не переносить подмену DNS-адресов или выделение классов по порту. | T09 T18 |
| S48 | [pia/PiaWFPCallout/DnsFlows.c · 1](../third_party/pia/PiaWFPCallout/DnsFlows.c) | Сверить сценарии очистки записей потоков. Хранить раздельные контексты без глобального кэша имён. | T08 T16 |
| S49 | [dns-lab/docs/limitations.md · 1](../third_party/dns-lab/docs/limitations.md) | Использовать граничные случаи для проверки Dnscache. ETW пригоден только для диагностики. | T25 |
| S50 | [mullvad-app/talpid-core/src/split_tunnel/windows/driver.rs · 1](../third_party/mullvad-app/talpid-core/src/split_tunnel/windows/driver.rs) | Проверить модель открытия устройства, версионирование и очистку дескрипторов. | T15 |
| S51 | [mullvad-app/talpid-core/src/split_tunnel/windows/path_monitor.rs · 1](../third_party/mullvad-app/talpid-core/src/split_tunnel/windows/path_monitor.rs) | Изучить смену объекта на диске и гонки проверки образа. | T17 |
| S52 | [mullvad-app/talpid-core/src/split_tunnel/windows/volume_monitor.rs · 1](../third_party/mullvad-app/talpid-core/src/split_tunnel/windows/volume_monitor.rs) | Инвалидировать авторизацию после смены тома и повторной проверки пути. | T02 T17 |
| S53 | [mullvad-app/talpid-core/src/split_tunnel/windows/service.rs · 1](../third_party/mullvad-app/talpid-core/src/split_tunnel/windows/service.rs) | Сравнить жизненный цикл SCM и обработку остановки. | T15 T26 |
| S54 | [mullvad-app/talpid-core/src/firewall/windows/hyperv.rs · 1](../third_party/mullvad-app/talpid-core/src/firewall/windows/hyperv.rs) | Определить отдельную проверку транзита. Исключить автоматическое разрешение виртуальных адаптеров. | T20 T21 |
| S55 | [ivpn/daemon/splittun/splittun_windows.go · 1](../third_party/ivpn/daemon/splittun/splittun_windows.go) | Сопоставить запуск и остановку сетевой интеграции с активными потоками. | T10 T15 |
| S56 | [amnezia/client/platforms/windows/daemon/windowssplittunnel.cpp · 1](../third_party/amnezia/client/platforms/windows/daemon/windowssplittunnel.cpp) | Проверить какие сведения передаются между службой и драйвером. Собственный формат описать в guard-driver-api. | T23 |

## Сценарии Mullvad. Перенос в guard-lab

| № | Снимок и строка | Что сделать в нашем коде | Проверка |
|---|---|---|---|
| S57 | [mullvad/leaktest/split-tunnel/st1.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st1.cpp) | Bind на TUN, на LAN и без явного bind. Проверить TCP и UDP. | T31 |
| S58 | [mullvad/leaktest/split-tunnel/st2.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st2.cpp) | VPN → Direct. Проверить старое соединение. | T04 |
| S59 | [mullvad/leaktest/split-tunnel/st3.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st3.cpp) | Direct → VPN. Старое разрешение прекращается. | T04 |
| S60 | [mullvad/leaktest/split-tunnel/st4.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st4.cpp) | Вызов системного DNS. Здесь это отрицательный сценарий для строгого Direct. | T25 |
| S61 | [mullvad/leaktest/split-tunnel/st5.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st5.cpp) | Инвертировать ожидание. Дочерний EXE обязан пройти отдельную проверку. | T03 |
| S62 | [mullvad/leaktest/split-tunnel/st6.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st6.cpp) | Локальный bind остаётся локальным. Не допускать экспозицию на LAN. | T19 |
| S63 | [mullvad/leaktest/split-tunnel/st7.cpp · 1](../third_party/mullvad/leaktest/split-tunnel/st7.cpp) | Инвертировать ожидание для уже запущенных потомков при смене правила предка. | T32 |
