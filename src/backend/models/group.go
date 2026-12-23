package models

import (
	"magitrickle/utils/intID"
)

type Group struct {
	ID        intID.ID `yaml:"id"`
	Name      string   `yaml:"name"`
	Color     string   `yaml:"color"`
	Interface string   `yaml:"interface"`
	Enable    bool     `yaml:"enable"`
	Sources   []string `yaml:"sources,omitempty"`
	// LocalOnly - группа не обрабатывает трафик самого роутера: mangle
	// OUTPUT-прыжок не ставится, LAN идёт по PREROUTING как раньше
	// (reconcile не считает отсутствие прыжка пропажей). Контроллер
	// ставит для пуловых групп «вся локалка»: пробы/DNS/проверки роутера
	// идут напрямую (инцидент затора 21.11: googlevideo-проба уходила в
	// туннель группы). Пусто = прежнее поведение (прыжок есть).
	LocalOnly bool    `yaml:"localOnly,omitempty"`
	// IpOverride - IP Override (Native Relay): подмена адреса назначения
	// соединений группы через локальный relay с выходом по интерфейсу
	// группы. Выключено по умолчанию; nil = функция не настроена.
	// Настройка группы, а не пула/интерфейса: один VPN-интерфейс может
	// одновременно обслуживать обычные группы и группы с IP Override.
	IpOverride *OverrideSettings `yaml:"ipOverride,omitempty"`
	Rules      []*Rule           `yaml:"rules"`
}

// OverrideSettings - настройки IP Override группы: выключатель функции
// и таблица правил подмены.
type OverrideSettings struct {
	Enabled bool            `yaml:"enabled"`
	Rules   []OverrideRule  `yaml:"rules,omitempty"`
}

// OverrideRule - одно правило подмены: один или несколько исходных
// IPv4-адресов/CIDR -> адрес назначения IPv4 или IPv6. Порт
// оригинального соединения сохраняется всегда.
type OverrideRule struct {
	// On - состояние правила; nil = включено (импорт sing-box не несёт
	// выключенных правил).
	On      *bool    `yaml:"on,omitempty"`
	Sources []string `yaml:"sources"`
	Target  string   `yaml:"target"`
}

// RuleOn - включено ли правило (nil - включено).
func (r OverrideRule) RuleOn() bool { return r.On == nil || *r.On }
