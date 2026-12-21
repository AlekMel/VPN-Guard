# P0.4 · Предпосылки контроля, BLOCKED_ENV

Проект для стенда. Признаки ниже — кандидаты на проверку по заголовкам конкретного WDK. [Условия фильтров](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer) не гарантируют заполнения поля события. Для каждой строки отдельно сверить типы и индексы FWPS_FIELD, разрешённость условий FWPM_CONDITION, флаги FWPS_METADATA_FIELD, измерить IRQL и порядок вызовов. До этого проектировать горячий путь как неперемещаемый в файл подкачки, без ожидания и выделения памяти, с верхней границей DISPATCH_LEVEL. Проверить ограничения каждого DDI.

W требует права FWPS_RIGHT_ACTION_WRITE для записи решения и отдельной проверки изменяемого объекта для bind. I только наблюдает. При пропуске любого обязательного поля, слоя или права нет собственного разрешения, обязателен независимо доказанный запрет. При его отсутствии активация невозможна. Потеря события I обесценивает связанные полномочия. Tuple включает семейство, протокол, оба адреса и порта, IPv6 scope проверяется отдельно. Ни у одного уровня нет презумпции PID.

| Слой | Кандидаты fixed / условия | Проверить metadata | Действие | Связь | Опыт | IRQL и доступность |
|---|---|---|---|---|---|---|
| ALE_BIND_REDIRECT_V4 | App ID, local, protocol | PROCESS_ID, PROCESS_PATH | W, только источник, порт сохранить | ProcessKey → endpoint | T31 | требует измерения |
| ALE_BIND_REDIRECT_V6 | App ID, local, protocol | PROCESS_ID, PROCESS_PATH | W, только источник, порт сохранить | ProcessKey → endpoint | T31 | требует измерения |
| ALE_AUTH_CONNECT_V4 | App ID, user, tuple, flags | PROCESS_ID, TRANSPORT_ENDPOINT_HANDLE | W, авторизация и reauth | endpoint + peer + эпохи | T05 T31 | требует измерения |
| ALE_AUTH_CONNECT_V6 | App ID, user, tuple, flags | PROCESS_ID, TRANSPORT_ENDPOINT_HANDLE | W, авторизация и reauth | endpoint + peer + эпохи | T05 T31 | требует измерения |
| ALE_AUTH_RECV_ACCEPT_V4 | App ID, user, tuple | PROCESS_ID, TRANSPORT_ENDPOINT_HANDLE | W, запрет входа и посредника | пара и направление | T19 | требует измерения |
| ALE_AUTH_RECV_ACCEPT_V6 | App ID, user, tuple | PROCESS_ID, TRANSPORT_ENDPOINT_HANDLE | W, запрет входа и посредника | пара и направление | T19 | требует измерения |
| ALE_FLOW_ESTABLISHED_V4 | tuple, direction | FLOW_HANDLE | I, связать после авторизации | flow → endpoint | T16 | требует измерения |
| ALE_FLOW_ESTABLISHED_V6 | tuple, direction | FLOW_HANDLE | I, связать после авторизации | flow → endpoint | T16 | требует измерения |
| ALE_ENDPOINT_CLOSURE_V4 | local, protocol | TRANSPORT_ENDPOINT_HANDLE | I, отзыв | endpoint + экземпляр | T16 T32 | требует измерения |
| ALE_ENDPOINT_CLOSURE_V6 | local, protocol | TRANSPORT_ENDPOINT_HANDLE | I, отзыв | endpoint + экземпляр | T16 T32 | требует измерения |
| OUTBOUND_TRANSPORT_V4 | tuple, interface index | TRANSPORT_ENDPOINT_HANDLE, COMPARTMENT_ID | W, проверить каждый peer | endpoint и полный tuple | T05 | требует измерения |
| OUTBOUND_TRANSPORT_V6 | tuple, interface index | TRANSPORT_ENDPOINT_HANDLE, COMPARTMENT_ID | W, проверить каждый peer | endpoint и полный tuple | T05 | требует измерения |
| INBOUND_TRANSPORT_V4 | tuple, interface index | COMPARTMENT_ID | W, ответ по состоянию | обратный tuple | T19 | требует измерения |
| INBOUND_TRANSPORT_V6 | tuple, interface index | COMPARTMENT_ID | W, ответ по состоянию | обратный tuple | T19 | требует измерения |
| OUTBOUND_IPPACKET_V4 | local, remote, interface index | COMPARTMENT_ID, FRAGMENT_DATA | W, контроль выхода включая повторы | пакет → однозначный FlowProof | T06 T13 T31 | требует измерения |
| OUTBOUND_IPPACKET_V6 | local, remote, interface index | COMPARTMENT_ID, FRAGMENT_DATA | W, контроль выхода включая повторы | пакет → однозначный FlowProof | T06 T13 T31 | требует измерения |
| INBOUND_IPPACKET_V4 | local, remote, interface index | COMPARTMENT_ID, FRAGMENT_DATA | W, закрыть неоднозначный вход | обратный FlowProof | T06 | требует измерения |
| INBOUND_IPPACKET_V6 | local, remote, interface index | COMPARTMENT_ID, FRAGMENT_DATA | W, закрыть неоднозначный вход | обратный FlowProof | T06 | требует измерения |
| IPFORWARD_V4 | source, destination, destination index | COMPARTMENT_ID | W, запрет транзита | оба интерфейса | T20 T21 | требует измерения |
| IPFORWARD_V6 | source, destination, destination index | COMPARTMENT_ID | W, запрет транзита | оба интерфейса | T20 T21 | требует измерения |
| INGRESS_VSWITCH_TRANSPORT_V4 | tuple, vSwitch ID | vSwitch metadata | W, запрет неизвестного пути | виртуальный порт и NIC | T20 T21 | требует измерения |
| INGRESS_VSWITCH_TRANSPORT_V6 | tuple, vSwitch ID | vSwitch metadata | W, запрет неизвестного пути | виртуальный порт и NIC | T20 T21 | требует измерения |
| EGRESS_VSWITCH_TRANSPORT_V4 | tuple, vSwitch ID | vSwitch metadata | W, запрет неизвестного пути | виртуальный порт и NIC | T20 T21 | требует измерения |
| EGRESS_VSWITCH_TRANSPORT_V6 | tuple, vSwitch ID | vSwitch metadata | W, запрет неизвестного пути | виртуальный порт и NIC | T20 T21 | требует измерения |

## Жизненный цикл собственного provider

| Подуровень | Фаза и срок | Вес внутри подуровня | Действие при потере обработчика |
|---|---|---|---|
| Старт | boot-time до BFE | один запрет | Независимый block |
| База | persistent после BFE без контроллера | нижний запрет | Запрет по умолчанию |
| Узкое решение в подуровне базы | динамическая сессия только после сверки | выше базы, ниже барьера | Без callout разрешения нет |
| Барьер в подуровне базы | с начала изменения до доказанного commit | высший | Сохранять запрет при ошибке |

Это относительный порядок проекта. Числа, допустимые слои и флаги, арбитраж при стороннем block и поведение при исчезновении сессии проверять отдельно для T14, T15, T23, T24 и T30. Запрещены принудительный permit и снятие чужого запрета. Не считать переход к BFE непрерывным до замеров.

## Почему нельзя прямо перенести образцы

* S25–S28. В device.rs:57 берётся get_callout_vec. Enum и GUID bind существуют, регистрации bind в векторе нет. Доступоры PID, пути и endpoint опциональны. set_remote меняет другую сторону. Нужен отдельный FWPS_BIND_REQUEST0 без замены назначения. Проверить wildcard, явный и неявный TCP, UDP sendto, повторный вход, loopback и слушателей.
* S36–S40. Mullvad разделяет не-TCP bind и TCP connect. В callouts.cpp:649,654 локальная сторона берётся из connect request. [Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection) поддерживает изменение источника только при bind. Если автоматическая привязка браузера не даёт нужного пути, Direct закрыт. В procmgmt.cpp:174 и ioctl.cpp:127,237 наследование возможно при создании и пересчёте. Нужна независимая авторизация, включая позднее завершение родителя.
* S41–S45. Builder выбирает движок и параметры TUN. У Xray StrictRoute на Windows запрашивает ограничения DNS и misconfigtun, у sing-box отдельно задаётся strict_route. Оба генератора маршрутов обрабатывают список прямых EXE. Финальный proxy не доказывает отсутствие более раннего direct. Для Xray и пары sing-box + Xray отдельно установить владельца TUN, локальной связи и внешнего транспорта. При конфликте сторонних ограничений активация закрыта.
* S46–S49. Общий резолвер с кэшем, подстановка DNS в PIA и таблица по локальному порту не удостоверяют инициатора каждого имени. В dns-lab описаны границы ETW и возврат обычного DNS после сбоя диспетчера. Эти решения не обеспечивают строгую изоляцию.

[Яндекс для организаций](https://browser.yandex.ru/support/browser-corporate/ru/policy/dns-over-https-mode) описывает secure и возможность особой обработки имени DoH-узла. [Шаблон](https://browser.yandex.ru/support/browser-corporate/ru/policy/dns-over-https-templates) обязателен. Для конкретного канала и хеша нет подтверждения применения политик, поддержки IP-литерала с корректным TLS, холодного запуска без общей службы и отсутствия fallback. Нужны T07–T09, T18, T25 и контроль обеих сторон кэша до допуска. Обычная установка не исследовалась.
