package app

import (
	"context"
	"errors"
	"time"

	"magitrickle/models"
	"magitrickle/relay"
	"magitrickle/utils/dnsMITMProxy"
	"magitrickle/utils/intID"
	"magitrickle/utils/netfilterTools"

	"github.com/vishvananda/netlink"
)

var (
	ErrSubscriptionConflict = errors.New("subscription id conflict")
	ErrSubscriptionNotFound = errors.New("subscription not found")
	ErrSubscriptionInvalid  = errors.New("subscription invalid")
	ErrSubscriptionFetch    = errors.New("subscription fetch failed")
	ErrDnsUpstreamsInvalid  = errors.New("dns upstreams invalid")
	ErrDnsZonesInvalid      = errors.New("dns zones invalid")
	ErrDnsHostsInvalid      = errors.New("dns hosts invalid")
	ErrLogLevelInvalid      = errors.New("log level invalid")
)

type SubscriptionSyncResult struct {
	URL        string
	LastUpdate uint32
	Rules      []*models.SubscriptionRule
}

type Main interface {
	Config() models.AppConfig
	UserGroups() []RuleSet
	ClearGroups()
	// AddGroup serializes its Netfilter mutation and updates relay state.
	AddGroup(groupModel *models.Group) error
	// ReplaceUserGroups - инкрементальная замена списка групп одним
	// батчем (rev26): неизменившиеся не трогаются, список моделей
	// публикуется атомарно. Пустой возврат = батч встал целиком.
	ReplaceUserGroups(groupModels []*models.Group) (failures []string)
	// NFApply - выполнить fn под сериализатором netfilter-операций:
	// обработчики API не интерливятся с reconcile-тиком (шторм 09.12).
	NFApply(fn func() error) error
	RemoveGroupByIndex(idx int)
	RemoveGroupByID(id intID.ID) bool
	SyncSubscriptionRuleSets() error
	WithSubscriptions(fn func([]*models.Subscription))
	ReplaceSubscriptions(subscriptions []*models.Subscription) error
	AddSubscription(subscription *models.Subscription) error
	RemoveSubscriptionByID(id intID.ID) (bool, error)
	SyncSubscriptionByID(id intID.ID, now time.Time, urlOverride string) (result SubscriptionSyncResult, changed bool, err error)
	SyncDueSubscriptions(now time.Time) (bool, error)
	ListInterfaces() ([]models.InterfaceInfo, error)
	DnsOverrider() *netfilterTools.PortRemap
	// DnsUpstreamsSnapshot - состояние апстримов dns-proxy (API rev8);
	// ok=false, если dns-proxy ещё не построен (до Start).
	DnsUpstreamsSnapshot() (snap dnsMITMProxy.UpstreamsSnapshot, ok bool)
	// SetDnsUpstreams - замена списка апстримов (host:port, порядок =
	// приоритет) с персистентной записью и горячей подменой живому
	// dns-proxy; ErrDnsUpstreamsInvalid - кривой/пустой список.
	// С rev14: addrs == nil - список не трогать (запись только health);
	// health - необязательный патч политики зондов (nil-поля = не трогать).
	SetDnsUpstreams(addrs []string, health *models.AppConfigDNSProxyHealthPatch) error
	// DnsZonesSnapshot - состояние таблицы зон dns-proxy (API rev13);
	// ok=false, если dns-proxy ещё не построен (до Start).
	DnsZonesSnapshot() (snap []dnsMITMProxy.ZoneSnapshot, ok bool)
	// SetDnsHosts - замена таблицы статических hosts (rev21): имена,
	// на которые dns-proxy отвечает сам (мимо апстримов и AAAA-фильтра).
	SetDnsHosts(hosts []models.AppConfigDNSProxyHost) error
	// DnsHostsSnapshot - состояние таблицы статических hosts (API rev21);
	// ok=false, если dns-proxy ещё не построен (до Start).
	DnsHostsSnapshot() (snap []dnsMITMProxy.HostPair, ok bool)
	// SetDnsZones - замена таблицы зон (API rev13) с персистентной
	// записью и горячей подменой живому dns-proxy; ErrDnsZonesInvalid -
	// кривая зона/пустой список её апстримов. Пустой список = очистка.
	SetDnsZones(zones []models.AppConfigDNSProxyZone) error
	// SetLogLevel - смена уровня лога на лету (API rev22): глобальный
	// уровень zerolog + запись в конфиг (переживает рестарт);
	// ErrLogLevelInvalid - неизвестное имя уровня.
	SetLogLevel(level string) error
	// LogLevelSnapshot - текущий уровень лога (API rev22).
	LogLevelSnapshot() string
	LoadConfig() error
	SaveConfig() error
	ForceCommitIPTables() error
	// EnforceGroupJumpOrder чинит live-порядок джампов групп в mangle до
	// порядка конфига (приоритет групп: первый совпавший выигрывает, rev25);
	// без дрейфа - no-op.
	EnforceGroupJumpOrder()
	// SyncRelay - пересобрать listener'ы и таблицы резолвера Native
	// Relay по текущему списку групп (после одиночных изменений групп
	// вне bulk-PUT). Под nfMu.
	SyncRelay()
	// RelayStatus - снимок состояния Native Relay для API (ТЗ §22).
	RelayStatus() relay.ServerStatus
	Start(ctx context.Context) (err error)
}

type RuleSet interface {
	Enabled() bool
	Model() *models.Group
	AddIPv4Subnet(subnet netfilterTools.IPv4Subnet, ttl netfilterTools.IPSetTimeout) error
	AddIPv6Subnet(subnet netfilterTools.IPv6Subnet, ttl netfilterTools.IPSetTimeout) error
	DelIPv4Subnet(subnet netfilterTools.IPv4Subnet) error
	DelIPv6Subnet(subnet netfilterTools.IPv6Subnet) error
	ListIPv4Subnets() (map[netfilterTools.IPv4Subnet]netfilterTools.IPSetTimeout, error)
	ListIPv6Subnets() (map[netfilterTools.IPv6Subnet]netfilterTools.IPSetTimeout, error)
	Enable() error
	Disable() error
	Sync() error
	LinkUpHook(event netlink.LinkUpdate) error
	AddrChangeHook(event netlink.AddrUpdate) error
}
