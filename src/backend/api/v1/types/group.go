package types

import (
	"magitrickle/utils/intID"
)

type GroupsReq struct {
	Groups *[]GroupReq `json:"groups"`
}

type GroupsRes struct {
	Groups *[]GroupRes `json:"groups,omitempty"`
}

type GroupReq struct {
	ID        *intID.ID `json:"id" example:"0a1b2c3d" swaggertype:"string"`
	Name      string    `json:"name" example:"Routing"`
	Color     string    `json:"color" example:"#ffffff"`
	Interface string    `json:"interface" example:"nwg0"`
	Enable    *bool     `json:"enable" example:"true" TODO:"Make required after 1.0.0"`
	Sources   []string  `json:"sources,omitempty" example:"192.168.1.0/24"`
	LocalOnly bool      `json:"localOnly,omitempty" example:"true"`
	// IpOverride - настройки IP Override группы (ТЗ §9/§14). nil = поле
	// отсутствует: существующая конфигурация сохраняется (PUT старого
	// клиента не должен молча очищать подмену, §14.1). Присутствие =
	// полная замена подобъекта.
	IpOverride *IpOverrideReq `json:"ipOverride,omitempty"`
	RulesReq
}

// IpOverrideReq - запрос настроек IP Override: выключатель функции и
// таблица правил подмены (порядок значим, первое совпадение побеждает).
type IpOverrideReq struct {
	Enabled *bool              `json:"enabled,omitempty" example:"true"`
	Rules   *[]OverrideRuleReq `json:"rules,omitempty"`
}

// OverrideRuleReq - одно правило подмены: исходные IPv4-адреса/CIDR ->
// адрес назначения IPv4 или IPv6. Порт оригинального соединения
// сохраняется всегда. On: nil = включено (импорт sing-box не несёт
// выключенных правил).
type OverrideRuleReq struct {
	On      *bool    `json:"on,omitempty" example:"true"`
	Sources []string `json:"sources" example:"149.154.175.100/32"`
	Target  string   `json:"target" example:"2001:b28:f23d:f003::a"`
}

type GroupRes struct {
	ID        intID.ID `json:"id" example:"0a1b2c3d" swaggertype:"string"`
	Name      string   `json:"name" example:"Routing"`
	Color     string   `json:"color" example:"#ffffff"`
	Interface string   `json:"interface" example:"nwg0"`
	Enable    bool     `json:"enable" example:"true"`
	Sources   []string `json:"sources,omitempty" example:"192.168.1.0/24"`
	LocalOnly bool     `json:"localOnly,omitempty" example:"true"`
	// IpOverride - текущая конфигурация IP Override (nil - не настроена).
	IpOverride *IpOverrideRes `json:"ipOverride,omitempty"`
	RulesRes
}

// IpOverrideRes - настройки IP Override группы в ответе API.
type IpOverrideRes struct {
	Enabled bool               `json:"enabled" example:"true"`
	Rules   []OverrideRuleRes  `json:"rules,omitempty"`
}

// OverrideRuleRes - правило подмены в ответе API.
type OverrideRuleRes struct {
	On      *bool    `json:"on,omitempty" example:"true"`
	Sources []string `json:"sources" example:"149.154.175.100/32"`
	Target  string   `json:"target" example:"2001:b28:f23d:f003::a"`
}
