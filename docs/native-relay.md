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
| `src/backend/relay/server.go` | TCP listener группы на `0.0.0.0:9050` (`DefaultPort`), `maxConns = 512`, `dialTimeout = 10s`, счётчики active/ok/failed, graceful shutdown с таймаутом (закрытие остатка соединений) |
| `src/backend/relay/resolver.go` | `StaticResolver` (атомарный снапшот), `CompileRules`, `ParseSource` (IPv4/IPv4-CIDR; IPv6-источники отклоняются), `ParseTarget` (IPv4/IPv6), `ErrNoRule`; интерфейс `DestinationResolver` - точка расширения FakeIP |
| `src/backend/relay/dial_linux.go`, `dial_other.go`, `getsockopt_*.go` | платформенный dial: `SO_MARK` (+`SO_BINDTODEVICE` при необходимости); `SO_ORIGINAL_DST` через getsockopt 80; 386 - socketcall (`getsockopt_386.go`) |
| `src/backend/relay_app.go` | жизненный цикл: `syncRelay` (batch/откат/start/reconcile/PutGroup/DeleteGroup), `SyncRelay`, `RelayStatus`, `relayPortFor` (стабильный порт на группу), `overrideSources` |
| `src/backend/utils/netfilterTools/ipset-to-link.go` | Netfilter-интеграция: `RelayMarkBase`/`relayMarkMask`, `SetOverride` (валидация целиком), `overrideActive`, `RelayRoute`, ovrRule4/ovrRule6 (fwmark netlink-правило), цепочка `<chain>_ovr` с REDIRECT и jump в начало nat PREROUTING (позиция 1 - Keenetic NDM), удаление в `deleteIPTablesRules` |
| `src/backend/models/group.go`, `config.go` | модель: `Group.IpOverride *OverrideSettings{Enabled, Rules []OverrideRule{On *bool, Sources, Target}}`, `RuleOn()` (nil = включено) |
| `src/backend/api/v1/` | API: `ipOverride` в запросах групп (nil = сохранить существующее), `GET /api/v1/relay/status`, хендлеры в `handlers.go`, роут в `router.go` |

## 4. Ключевые решения

- **Перехват = марка победившей группы + исходный CIDR + `-p tcp`.**
  Второй механизм классификации не создаётся: решение о группе принято
  существующей логикой MT (приоритеты, ограничения по источникам).
  UDP не перехватывается (этап 2).
- **RETURN-правило relay-марки первым во всех mangle-цепочках групп.**
  Relay-сокет группы A при пересечении адресов иначе получил бы чужую
  MARK в цепочке группы B и петлю.
- **REDIRECT в nat PREROUTING позицию 1** (jump из начала цепочки):
  на Keenetic REDIRECT должен исполниться до завершающих verdict-цепочек
  NDM (проверено live на прежней реализации MAWG).
- **Исходящий dial - SO_MARK, не per-target маршруты.** Марка группы из
  актуальной классификации; fwmark netlink-правило (ovrRule4/ovrRule6)
  направляет relay-сокет в policy-таблицу группы. Глобальных маршрутов в
  main-таблицу нет (отказ от RouteSync прежней реализации).
- **Марки relay-сокетов** `0x10000000`, маска `0xF0000000`
  (`RelayMarkBase`/`relayMarkMask`).
- **Порт listener'а стабилен для группы** (`relayPortFor`), общий обработчик
  соединений; отдельный relay на группу не создаётся.
- **Порядок включения** (`SetOverride` в `RuleSet.enable()` до `Enable()`):
  валидация конфигурации целиком → resolver → listener → инфраструктура
  маршрутизации → перехват → публикация состояния. Ошибка → группа не
  включается; частично применённая конфигурация не публикуется.
- **`syncRelay()` идемпотентен** и вызывается один раз на батч, после
  отката, после одиночных PutGroup/DeleteGroup и каждый тик reconcile.
  При отключённом IP Override нет listeners, правил и фоновых циклов.
- **Fail closed.** Прямые подключения без корректного `SO_ORIGINAL_DST`
  отклоняются; listener не является открытым прокси; при недоступности
  интерфейса соединение завершается, неявного выхода в WAN нет.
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
  (суммарные счётчики всех групп + GroupStatus по каждой группе).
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
  правил (порядок, off), резолвер (fail closed, первый match, порт),
  TCP relay (эхо через net.Pipe, отказ без правила).
- `src/backend/utils/netfilterTools/ipset-to-link_test.go`: порядок
  правил, идемпотентность, удаление.
- Платформенный код под build-тегами (`linux`/`!linux`,
  `linux && !386`/`linux && 386`).
- Кросс-сборка: mipsle, 386, mips, mips64, arm, arm64, riscv64, amd64.
- Live-проверки на оборудовании (Keenetic/OpenWrt) новой интеграции не
  выполнены; результаты прежней реализации MAWG
  (OpenWrt 25.12.4: полный сквозной цикл HTTPS 200 через AmneziaWG) -
  платформенная эмпирика, не подтверждение новой интеграции.

## 8. Дальний план (не реализовано)

- **UDP relay**: отдельный транспортный обработчик UDP-сессий
  (таймаут простоя, лимит сессий, обратная доставка датаграмм, QUIC);
  задел - `DestinationResolver` и контекст соединения с группой.
- **FakeIP**: виртуальные адреса поверх существующего DNS-прокси MT
  (`dnsRequestHook`/`dnsResponseHook`); выборочное включение по группам;
  `FakeIPResolver` как второй реализатор `DestinationResolver`.