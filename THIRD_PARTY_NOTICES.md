# Сторонние материалы

В third_party находятся исходные файлы с исходным авторством. Утилита пока их не линкует. Это извлечённые части проектов, а не установщики. Пути, коммиты и исходные Git blob записаны в third-party.lock.json. Лицензия корня относится к новому коду. У каждого импорта сохраняются его условия. Перед передачей производных сборок проверить заголовки всех используемых файлов и совместимость зависимостей.

| Каталог | GitHub и ревизия | Файлов | Условия | Назначение |
|---|---|---:|---|---|
| amnezia | [99662db6f8ab](https://github.com/amnezia-vpn/amnezia-client/tree/99662db6f8abca70efd99187a3ca6c01d682984a) | 3 | MPL-2.0 в выбранных файлах, проект GPL-3.0 | Вторая реализация интеграции с Mullvad |
| dns-lab | [841e5a8fc848](https://github.com/kylejduan/Wireguard-DNS-Program-Split/tree/841e5a8fc84883a9812af2af2f0109f9aa701003) | 4 | GPL-3.0 | Только документация об ограничениях корреляции DNS |
| ivpn | [1fd063064f46](https://github.com/ivpn/desktop-app/tree/1fd063064f466322c3749dc758f7e72dfbae4b99) | 4 | GPL-3.0-or-later по заголовкам .go | Постоянство и смена состояния |
| mullvad | [81ada9f3ca1e](https://github.com/mullvad/win-split-tunnel/tree/81ada9f3ca1e0233f8cf41617d5aecc8c812089b) | 113 | GPL-3.0-or-later OR MPL-2.0 | Драйвер, testing и leaktest как эталон поведения |
| mullvad-app | [08618b4407b0](https://github.com/mullvad/mullvadvpn-app/tree/08618b4407b05afb4e7dc5bf6361171505aef56d) | 11 | GPL-3.0 (см. LICENSE.md) | Примеры управления драйвером и firewall на Rust |
| pia | [f4612a6c66e4](https://github.com/pia-foss/desktop-windows-wfp-callout/tree/f4612a6c66e47b1845c201f01fc710cca63e3661) | 6 | GPL-3.0-or-later по заголовкам Driver.c | Примеры правил DNS и различий UDP/TCP |
| portmaster | [f6d4471bbb13](https://github.com/safing/portmaster/tree/f6d4471bbb13d886e4dcdcd01e38e94f25b4518f) | 113 | GPL-3.0 (см. LICENSE) | Исходная база. windows_kext для адаптации. Go и CI только для чтения |
| v2rayn | [1883178b5f1e](https://github.com/2dust/v2rayN/tree/1883178b5f1e222b6c6db2782e7a3d989b7cc18f) | 8 | GPL-3.0 | Чтение параметров v2rayN 7.25.6 |
| wireguard | [6ece77bc487c](https://github.com/WireGuard/wireguard-windows/tree/6ece77bc487c8aa697e3c092197621c4f3e5ccb8) | 11 | MIT | Сравнить порядок WFP-фильтров |

Лицензии проектов находятся рядом с импортами. В pia/COPYING.GPL3 и amnezia/COPYING.MPL2 дополнительно продублированы тексты соответствующих лицензий из portmaster/LICENSE и mullvad/LICENSE-MPL.txt. Они не учитываются в количестве исходных файлов. Правила из заголовков самих файлов сохраняются. Сторонние товарные знаки принадлежат владельцам. Проект не является официальной сборкой перечисленных продуктов.

Снимок Portmaster охватывает ядро windows_kext, его сборочные исходники, интерфейс, тесты, документацию и выбранные файлы службы. В комплекте нет готовых драйверов, библиотек SDK, инструментов сборки, репозиториев внешних зависимостей Cargo и подписей. Для сетевой части понадобится Windows и загрузка зависимостей из соответствующих lock-файлов. В исходных скриптах других проектов могут быть команды сборки, передачи артефактов и установки. Они не входят в запуск проверок этого комплекта.
