# MagiTrickle IP Override / Native Relay (Data Plane)

Исполнительная часть перенесена из MAWG (ветка `feat/ip-override`).
MagiTrickle самостоятельно исполняет IP Override: MAWG (и любой другой
control plane) управляет настройками через REST API и может отсутствовать.

## 1. Что делает механизм

Прозрачное проксирование TCP-соединений через нативные WireGuard/AmneziaWG
интерфейсы, к которым привязаны группы, с подменой адреса назначения
(IP Override). Целевой сценарий - IPv4-соединения Telegram на IPv6-адреса
его дата-центров через группу с WARP-интерфейсом.

Ограничения: без sing-box/mihomo, без отдельного процесса и TUN-интерфейсов,
без userspace WG/AWG, без тяжёлых зависимостей (только stdlib + BusyBox
роутера). Через userspace проходит только трафик, которому нужна подмена;
обычная маршрутизация остаётся нативной (ядро).

## 2. Пайплайн

```text
Входящий пакет
      │
      ▼
Классификация групп MT (mangle PREROUTING, существующая)
      │
      ▼
Победившая группа
      │
      ├── обычный трафик ──► нативная маршрутизация (policy-таблица группы)
      │
      └── IP Override ──► REDIRECT (цепочка <chain>_ovr в nat PREROUTING)
                              │
                              ▼
                    TCP relay listener группы (порт 9050)
                              │ SO_ORIGINAL_DST
                              ▼
                    StaticResolver (атомарный снапшот правил)
                    fail closed: нет правила - соединения нет
                              │
                              ▼
                    исходящий dial с SO_MARK маркой группы
                    (policy-таблица группы; 386 - socketcall-вариант)
```

## 3. Компоненты

| Файл | Ответственность |
|---|---|
| `src/backend/relay/server.go` | TCP listener группы на `0.0.0.0:<port>`, общий лимит 512 сессий, отменяемый dial-контекст, одна запись-сессия владеет client/upstream; half-close сохраняется при штатном EOF, фатальная ошибка/остановка закрывает оба сокета. Stop закрывает listener'ы, дожидается accept-loop, затем обработчиков в пределах grace period. |
| `src/backend/relay/resolver.go` | `StaticResolver` (атомарный снапшот), `CompileRules`, `ParseSource` (IPv4/IPv4-CIDR; IPv6-источники отклоняются), `ParseTarget` (IPv4/IPv6), `ErrNoRule`; интерфейс `DestinationResolver` - точка расширения FakeIP |
| `src/backend/relay/dial_linux.go`, `dial_other.go`, `getsockopt_*.go` | платформенный dial: `SO_MARK` (+`SO_BINDTODEVICE` при необходимости); `SO_ORIGINAL_DST` через getsockopt 80; 386 - socketcall (`getsockopt_386.go`) |
| `src/backend/relay_app.go` | жизненный цикл: `syncRelay` использует скомпилированный снимок RuleSet, bind listener до REDIRECT, `SyncRelay`, `RelayStatus`; порт выбирается по группе и его фактическую доступность подтверждает `net.Listen` |
| `src/backend/utils/netfilterTools/ipset-to-link.go` | Netfilter-интеграция: relay-mark выделяется существующим аллокатором MT с проверкой существующих masked fwmark rules (фиксированный диапазон удалён); compiled IPv4-префиксы используются для `SetOverride`; INPUT guard-chain разрешает только ожидаемый group mark + conntrack original destination, затем блокирует прямые подключения; OUTPUT исключение ставится только при активном override; REDIRECT — в начале nat PREROUTING |
| `src/backend/models/group.go`, `config.go` | модель: `Group.IpOverride *OverrideSettings{Enabled, Rules []OverrideRule{On *bool, Sources, Target}}`, `RuleOn()` (nil = включено) |
| `src/backend/api/v1/` | API: `ipOverride` в запросах групп (nil = сохранить существующее), `GET /api/v1/relay/status`, хендлеры в `handlers.go`, роут в `router.go` |

## 4. Ключевые решения

- **Перехват = марка победившей группы + исходный CIDR + `-p tcp`.**
  Второй механизм классификации не создаётся: решение о группе принято
  существующей логикой MT (приоритеты, ограничения по источникам).
  UDP не перехватывается (этап 2).
- **Relay-сокеты не классифицируются повторно.** Для каждой реально
  включённой relay-группы в начало mangle OUTPUT добавляется точное
  исключение по выделенной relay-марке; при выключенном IP Override этих
  правил нет. Марки не резервируются фиксированным диапазоном.
- **REDIRECT в nat PREROUTING позицию 1** (jump из начала цепочки):
  на Keenetic REDIRECT должен исполниться до завершающих verdict-цепочек
  NDM (проверено live на прежней реализации MAWG).
- **Исходящий dial - SO_MARK, не per-target маршруты.** Марка группы из
  актуальной классификации; fwmark netlink-правило (ovrRule4/ovrRule6)
  направляет relay-сокет в policy-таблицу группы. Глобальных маршрутов в
  main-таблицу нет (отказ от RouteSync прежней реализации).
- **Марка relay-сокета** выделяется от `StartMarkTableIndex` существующего
  аллокатора MT и проверяется против имеющихся masked fwmark rules.
- **Порт listener'а стабилен для ID группы** (`relayPortFor`), общий обработчик
  соединений; отдельный relay на группу не создаётся.
- **Порядок включения** (`RuleSet.enable()`): компиляция/валидация → bind
  listener и установка снимка resolver → подготовка mark/table/interface
  маршрутизации и Netfilter guard → REDIRECT → публикация группы. Ошибка
  возвращается вызывающему коду; откат группы снимает listener/сессию и
  Netfilter-состояние. Занятый порт не считается доступным по внутренней
  карте: решающая проверка — bind сокета.
- **`syncRelay()` идемпотентен** и вызывается один раз на батч, после
  отката, после одиночных PutGroup/DeleteGroup и каждый тик reconcile.
  При отключённом IP Override нет listeners, правил и фоновых циклов.
- **Fail closed.** INPUT guard-chain блокирует прямой доступ к порту, кроме
  соединений с ожидаемыми group mark и original destination; обработчик
  дополнительно требует `SO_ORIGINAL_DST`, отклоняет локальные адреса (в том
  числе при ошибке чтения адресов интерфейсов), а dial проверяет текущую
  маршрутизацию и привязывается к interface. Это не заменяет проверку
  реального firewall/NAT на устройстве; синтетические unit-тесты её не доказывают.
- **Смена маршрутизации группы** пересоздаёт RuleSet: старый listener и его
  сессии закрываются до снятия mark/table. Смена только IP Override также
  пересобирает RuleSet в текущем API и может завершить существующие соединения.
- **Порт группы** не возвращается в аллокатор в течение жизни процесса,
  чтобы не передать старые conntrack-перенаправления другой группе; при
  удалении и повторном использовании того же ID сохраняется его прежний порт.
- Правила Override компилируются при создании/пересоздании RuleSet и один
  результат используется для Resolver и Netfilter; reconcile не парсит
  таблицу заново.
- **Пересечение CIDR между группами разрешено** (в отличие от прежнего
  глобального запрета MAWG): группы имеют приоритеты и источники, один
  адрес может обрабатываться по-разному для разных клиентов.

## 5. Модель данных и API

Правила - настройка группы (`ipOverride` в `PUT /api/v1/groups/{id}`):

```yaml
ipOverride:
  enabled: true
  rules:
    - sources: ["149.154.175.100/32"]
      target: "2001:b28:f23d:f003::a"
```

`OverrideRule.On *bool` (nil = включено); порядок правил значим - первое
подходящее активное правило побеждает; сохраняется оригинальный порт.
Отсутствие поля `ipOverride` в запросе старого клиента сохраняет
существующую конфигурацию (nil-семантика); пустой список правил выключает
функцию. Функция выключена по умолчанию.

- `GET /api/v1/relay/status` - `{Running, Active, OK, Failed, Groups[{GroupId, Port, Active, OK, Failed}]}`
  (суммарные счётчики + состояние и счётчики listener'ов по группам). Ответ
  пока не содержит отдельного last-error/причины ошибки применения конфигурации.
- Версия сборки: `constant.Version` из git-тега (`0.8.2-revN-mawg-dev`);
  поддержка IP Override - rev27+.

## 6. Платформенные особенности

- **Keenetic**: BusyBox iptables, `nft` может отсутствовать; housekeeping
  Netfilter - существующая событийная инфраструктура MT (netfilterd),
  отдельного housekeeping у функции нет. Эмпирика прежней реализации MAWG
  (REDIRECT до verdict NDM, доставление на адрес принимающего интерфейса)
  учтена; новая интеграция подлежит повторной live-проверке.
- **OpenWrt**: fw4/nft; MT уже управляет nftables-таблицами транзакционно.
- **386 (x86)**: getsockopt через socketcall.
- **MIPS**: softfloat-сборки; лимит соединений и отсутствие shell-команд
  на соединение.

## 7. Тесты

- `src/backend/relay/relay_test.go`: парсинг источников/целей, компиляция
  правил, TCP proxy, освобождение сессий/лимита, отмена dial при Stop и
  RemoveGroup, shutdown долгой сессии.
- `src/backend/rule_set_test.go`: listener готов до применения, отказ при
  занятом порте.
- `src/backend/utils/netfilterTools/ipset-to-link_test.go`: canonical CIDR,
  REDIRECT/INPUT guard-chain, марка и удаление правил (генерация, не live
  проверка Netfilter).
- Проверено локально: `go test ./relay -count=20`; `GOOS=linux go build ./...`;
  Linux cross-build для amd64, arm64, arm, 386, mips/mipsle (softfloat),
  mips64, riscv64; `go vet` для CI matrix mips/mipsle/arm/arm64.
- Все 10 Go test packages с тестами были cross-compiled в Linux test binaries
  и выполнены в WSL; все прошли. Отдельно выполнен пакет
  `utils/netfilterTools` с tag `testing`, также PASS. Они запускались от root,
  потому что API-тестам нужно писать `/var/lib/magitrickle`; тестовая папка
  отсутствовала до запуска и удалена после (проверено read-back).
- Race detector не проверен: WSL имеет GCC, но Go toolchain отсутствует;
  Windows Go имеет `CGO_ENABLED=0` и не видит GCC.
- Новая интеграция на оборудовании этой версии кода не проверялась.
  Read-only SSH определил доступный `192.168.1.1` как Keenetic/NDM, где
  установлен MagiTrickle `0.8.2-rev26-mawg-dev`; IP Override требует rev27+.
  OpenWrt `192.168.10.1` недоступен по имеющемуся SSH-ключу. Поэтому live
  packet/NAT/policy-routing, перезагрузка, ротация, WAN-leak и Telegram не
  подтверждены. Старые результаты OpenWrt/MAWG не считаются проверкой этой версии.
- Race detector не запускался: локальный Go собран с `CGO_ENABLED=0`, Windows
  toolchain не имеет доступного GCC; WSL имеет GCC, но не Go toolchain.
- Потребление CPU/RAM, fd/goroutine в soak-тесте, пропускная способность и
  сравнение бинарников/правил до/после отдельно не измерялись.

## 8. Дальний план (не реализовано)

- **UDP relay**: отдельный транспортный обработчик UDP-сессий
  (таймаут простоя, лимит сессий, обратная доставка датаграмм, QUIC);
  задел - `DestinationResolver` и контекст соединения с группой.
- **FakeIP**: виртуальные адреса поверх существующего DNS-прокси MT
  (`dnsRequestHook`/`dnsResponseHook`); выборочное включение по группам;
  `FakeIPResolver` как второй реализатор `DestinationResolver`.