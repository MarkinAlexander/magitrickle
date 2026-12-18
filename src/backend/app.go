package magitrickle

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"

	"magitrickle/app"
	"magitrickle/constant"
	groupruntime "magitrickle/groups"
	"magitrickle/internal/interfaces"
	"magitrickle/models"
	"magitrickle/relay"
	"magitrickle/utils/dnsMITMProxy"
	"magitrickle/utils/intID"
	"magitrickle/utils/netfilterTools"
	"magitrickle/utils/recordsCache"

	"github.com/rs/zerolog/log"
)

var (
	ErrAlreadyRunning           = errors.New("already running")
	ErrGroupIDConflict          = errors.New("group id conflict")
	ErrRuleIDConflict           = errors.New("rule id conflict")
	ErrConfigUnsupportedVersion = errors.New("config unsupported version")
)

// App – основная структура ядра приложения
type App struct {
	enabled atomic.Bool

	config         models.AppConfig
	stateMu        sync.RWMutex
	relayRouteSets atomic.Pointer[[]*RuleSet]

	subscriptionSyncMu sync.Mutex

	// nfMu сериализует ВСЕ потоки, мутирующие netfilter (bulk-PUT групп,
	// reconcile-тик, порядок джампов, netfilter.d-хук). Внутренний лок
	// IPTables-хелпера пер-операционный: последовательности из разных
	// горутин интерливились, Enable группы падал на чужих desire-операциях
	// -> 500 и откат, а рантайм оставался полусобранным (шторм 09.12:
	// mawg-PUT против reconcile-тика, усечения списка в GET).
	// Порядок локов: nfMu снаружи, stateMu внутри; обратной вложенности нет.
	nfMu sync.Mutex

	dnsMITM              *dnsMITMProxy.DNSMITMProxy
	dnsListenerGen       atomic.Int64
	nfHelper             *netfilterTools.Helper
	recordsCache         *recordsCache.Records
	userRuleSets         []*RuleSet
	subscriptionRuleSets []*RuleSet
	dnsOverrider         *netfilterTools.PortRemap
	subscriptions        []*models.Subscription

	// Native Relay (IP Override): сервер и таблицы резолвера; listener
	// ports aren't recycled during this process to avoid stale conntrack
	// redirects reaching another group's listener.
	relayServer   *relay.Server
	relayResolver *relay.Resolver
	relayPorts    map[string]int
	relayPortsMu  sync.Mutex
}

// New создаёт новый экземпляр App
func New() *App {
	a := &App{
		config: constant.DefaultAppConfig,
	}
	if err := a.LoadConfig(); err != nil {
		log.Error().Err(err).Msg("failed to load config file")
	}
	return a
}

// Config возвращает конфигурацию
func (a *App) Config() models.AppConfig {
	return a.config
}

// UserGroups returns only user-defined groups.
func (a *App) UserGroups() []app.RuleSet {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	list := make([]app.RuleSet, len(a.userRuleSets))
	for i, g := range a.userRuleSets {
		list[i] = g
	}
	return list
}

// publishRelayRouteSetsLocked publishes a stable user-group slice for the
// connection path. It must be called while stateMu is held for writing.
func (a *App) publishRelayRouteSetsLocked() {
	snapshot := append([]*RuleSet(nil), a.userRuleSets...)
	a.relayRouteSets.Store(&snapshot)
}

// ClearGroups отключает все группы и очищает список
func (a *App) ClearGroups() {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	groups := a.userRuleSets
	var failedCleanup []*RuleSet
	for _, g := range groups {
		if err := g.Disable(); err != nil {
			log.Error().Err(err).Str("group", g.DisplayName()).Msg("failed to disable group while clearing")
			failedCleanup = append(failedCleanup, g)
		}
	}
	a.userRuleSets = failedCleanup
	a.publishRelayRouteSetsLocked()
}

// AddGroup добавляет новую группу под сериализатором Netfilter и обновляет
// состояние relay после изменения списка.
func (a *App) AddGroup(groupModel *models.Group) error {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	a.stateMu.Lock()
	err := a.addGroupLocked(groupModel)
	a.stateMu.Unlock()
	if a.enabled.Load() {
		// Enable may have staged an override listener before a later
		// routing/netfilter step failed; restore the relay snapshot.
		a.syncRelay()
	}
	return err
}

// NFApply выполняет fn под сериализатором netfilter-операций: обработчики
// API оборачивают им свои последовательности Enable/Disable/Commit, чтобы
// не интерливиться с reconcile-тиком и чужими PUT (см. nfMu).
func (a *App) NFApply(fn func() error) error {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	return fn()
}

// ReplaceUserGroups заменяет список пользовательских групп одним батчем.
// Инкрементально, как у подписок: группы с неизменившейся моделью не
// трогаются вовсе (текущий bulk-PUT рвал цепочки ВСЕХ групп на каждую
// запись - на softfloat-MIPS это десятки секунд iptables-работы, mawg
// пишет список сплошь и рядом: sniq-дрейф, ротации, лестница порядка).
// Список моделей меняется одним присваиванием под stateMu - GET групп
// никогда не видит полусобранный список (это и выглядело как «усечение
// рантайма» в шторме 09.12). Возвращает список неудач: пустой = батч
// встал целиком, иначе конфиг откачен к прежнему списку.
func (a *App) ReplaceUserGroups(newModels []*models.Group) (failures []string) {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	return a.replaceUserGroupsNF(newModels)
}

func (a *App) replaceUserGroupsNF(newModels []*models.Group) (failures []string) {
	validate := func(models []*models.Group) []string {
		var bad []string
		seen := make(map[intID.ID]bool, len(models))
		for _, m := range models {
			if seen[m.ID] {
				bad = append(bad, fmt.Sprintf("%q: duplicate id", m.Name))
				continue
			}
			seen[m.ID] = true
			dup := make(map[[4]byte]struct{}, len(m.Rules))
			for _, r := range m.Rules {
				if _, ok := dup[r.ID]; ok {
					bad = append(bad, fmt.Sprintf("%q: duplicate rule id", m.Name))
					break
				}
				dup[r.ID] = struct{}{}
			}
			// IP Override: каноническая конфигурация валидируется на
			// границе API (ТЗ §13/§14.2) - некорректные правила отклоняют
			// весь батч, частично применённая подмена не публикуется
			if m.IpOverride != nil && m.IpOverride.Enabled {
				if _, err := relay.CompileRules(m.ID.String(), m.IpOverride.Rules); err != nil {
					bad = append(bad, fmt.Sprintf("%q: IP Override: %v", m.Name, err))
				}
			}
		}
		return bad
	}
	if bad := validate(newModels); len(bad) > 0 {
		return bad
	}

	a.stateMu.Lock()
	oldSets := append([]*RuleSet(nil), a.userRuleSets...)
	oldModels := make([]*models.Group, 0, len(oldSets))
	for _, g := range oldSets {
		oldModels = append(oldModels, g.Model())
	}

	desired := make(map[intID.ID]*models.Group, len(newModels))
	for _, m := range newModels {
		desired[m.ID] = m
	}
	next := make([]*RuleSet, 0, len(newModels))
	reuse := make(map[intID.ID]*RuleSet, len(oldSets))
	// неизменившиеся: модель глубоко равна и группа жива в рантайме -
	// переезжает как есть, iptables не трогаем
	for _, g := range oldSets {
		m, ok := desired[g.IDValue()]
		if ok && reflect.DeepEqual(g.Model(), m) && g.Enabled() {
			reuse[g.IDValue()] = g
		}
	}
	// порядок списка = порядок нового конфига (приоритет групп, rev25)
	created := make([]*RuleSet, 0, len(newModels))
	for _, m := range newModels {
		if g, ok := reuse[m.ID]; ok {
			next = append(next, g)
			continue
		}
		grp, err := newRuleSet(groupruntime.BuildRuntimeRuleSet(m), a)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%q: %v", m.Name, err))
			continue
		}
		next = append(next, grp)
		created = append(created, grp)
	}
	// снятие ушедших/изменившихся: строго ДО присваивания, чтобы список
	// и рантайм не разъезжались
	var disabledOld []*RuleSet
	for _, g := range oldSets {
		if _, kept := reuse[g.IDValue()]; kept {
			continue
		}
		if err := g.Disable(); err != nil {
			failures = append(failures, fmt.Sprintf("%q: %v", g.DisplayName(), err))
			a.stateMu.Unlock()
			if a.enabled.Load() {
				for _, restore := range disabledOld {
					if err := restore.Enable(); err != nil {
						log.Error().Err(err).Str("group", restore.DisplayName()).Msg("restore after failed group replacement")
						continue
					}
					if err := restore.Sync(); err != nil {
						log.Error().Err(err).Str("group", restore.DisplayName()).Msg("sync after failed group replacement")
					}
				}
				a.syncRelay()
			}
			return failures
		}
		disabledOld = append(disabledOld, g)
	}
	a.userRuleSets = next
	a.publishRelayRouteSetsLocked()
	a.stateMu.Unlock()

	if a.enabled.Load() {
		for _, grp := range created {
			if err := grp.Enable(); err != nil {
				failures = append(failures, fmt.Sprintf("%q: %v", grp.DisplayName(), err))
				continue
			}
			if err := grp.Sync(); err != nil {
				failures = append(failures, fmt.Sprintf("%q: %v", grp.DisplayName(), err))
			}
		}
		// listener'ы и таблицы резолвера relay - один раз на весь батч
		// (после включения всех групп, иначе промежуточный syncRelay
		// снимал бы listener'ы ещё не включённых relay-групп)
		a.syncRelay()
	}
	if len(failures) > 0 {
		// откат к прежнему списку: как в прежнем PutGroups, батч атомарен
		log.Error().Msg("replace groups: batch failed, rolling back")
		a.stateMu.Lock()
		cleanupFailed := false
		for _, g := range a.userRuleSets {
			if _, kept := reuse[g.IDValue()]; kept {
				continue
			}
			if err := g.Disable(); err != nil {
				failures = append(failures, fmt.Sprintf("%q cleanup failed: %v", g.DisplayName(), err))
				cleanupFailed = true
			}
		}
		if cleanupFailed {
			// Keep the RuleSets that still own a live interception/listener;
			// dropping them would let syncRelay close a listener under REDIRECT.
			a.stateMu.Unlock()
			if a.enabled.Load() {
				a.syncRelay()
			}
			return failures
		}
		a.userRuleSets = oldSets
		a.publishRelayRouteSetsLocked()
		a.stateMu.Unlock()
		if a.enabled.Load() {
			for _, g := range oldSets {
				if _, kept := reuse[g.IDValue()]; kept {
					continue
				}
				if err := g.Enable(); err != nil {
					log.Error().Err(err).Str("group", g.DisplayName()).Msg("rollback: failed to restore group")
					continue
				}
				if err := g.Sync(); err != nil {
					log.Error().Err(err).Str("group", g.DisplayName()).Msg("rollback: failed to sync group")
				}
			}
			// откат вернул прежний список - relay-состояние пересобирается
			// из него же (listener'ы снятых групп восстанавливаются)
			a.syncRelay()
		}
	}
	return failures
}

func (a *App) addGroupLocked(groupModel *models.Group) error {
	for _, group := range a.userRuleSets {
		if groupModel.ID == group.IDValue() {
			return ErrGroupIDConflict
		}
	}
	// Проверка уникальности rule.ID внутри группы.
	dup := make(map[[4]byte]struct{})
	for _, rule := range groupModel.Rules {
		if _, exists := dup[rule.ID]; exists {
			return ErrRuleIDConflict
		}
		dup[rule.ID] = struct{}{}
	}

	grp, err := NewRuleSet(groupruntime.BuildRuntimeRuleSet(groupModel), a)
	if err != nil {
		return fmt.Errorf("failed to create group: %w", err)
	}
	a.userRuleSets = append(a.userRuleSets, grp)
	a.publishRelayRouteSetsLocked()
	removeAdded := func() {
		a.userRuleSets = a.userRuleSets[:len(a.userRuleSets)-1]
		a.publishRelayRouteSetsLocked()
	}

	log.Info().
		Str("id", grp.IDValue().String()).
		Str("name", grp.DisplayName()).
		Msg("added group")

	// если приложение уже запущено – включаем группу и выполняем синхронизацию
	if a.enabled.Load() {
		if err = grp.Enable(); err != nil {
			if !grp.Enabled() || grp.ipsetToLink == nil {
				removeAdded()
			}
			return fmt.Errorf("failed to enable group: %w", err)
		}
		if err = grp.Sync(); err != nil {
			cleanupErr := grp.Disable()
			if cleanupErr == nil {
				removeAdded()
			}
			return errors.Join(fmt.Errorf("failed to sync group: %w", err), cleanupErr)
		}
	}
	return nil
}

// RemoveGroupByIndex удаляет группу по индексу
func (a *App) RemoveGroupByIndex(idx int) {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	a.userRuleSets = append(a.userRuleSets[:idx], a.userRuleSets[idx+1:]...)
	a.publishRelayRouteSetsLocked()
}

// RemoveGroupByID removes a group by ID.
func (a *App) RemoveGroupByID(id intID.ID) bool {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	for idx, group := range a.userRuleSets {
		if group.IDValue() == id {
			a.userRuleSets = append(a.userRuleSets[:idx], a.userRuleSets[idx+1:]...)
			a.publishRelayRouteSetsLocked()
			return true
		}
	}
	return false
}

// WithSubscriptions invokes fn while holding the state read lock so the slice
// passed in is a stable snapshot of the live subscriptions. Callers must treat
// the slice and its elements as read-only and must not retain references past
// the callback.
func (a *App) WithSubscriptions(fn func([]*models.Subscription)) {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	fn(a.subscriptions)
}

// ReplaceSubscriptions replaces the subscriptions list and rebuilds subscription rule sets.
func (a *App) ReplaceSubscriptions(subscriptions []*models.Subscription) error {
	a.subscriptionSyncMu.Lock()
	defer a.subscriptionSyncMu.Unlock()
	a.nfMu.Lock()
	defer a.nfMu.Unlock()

	a.stateMu.Lock()
	defer a.stateMu.Unlock()

	previous := a.subscriptions
	a.subscriptions = subscriptions
	if err := a.syncSubscriptionRuleSetsLocked(); err != nil {
		a.subscriptions = previous
		if rollbackErr := a.syncSubscriptionRuleSetsLocked(); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("failed to rollback subscriptions: %w", rollbackErr))
		}
		return err
	}
	return nil
}

// AddSubscription adds a new subscription if ID is unique and rebuilds subscription rule sets.
func (a *App) AddSubscription(subscription *models.Subscription) error {
	a.subscriptionSyncMu.Lock()
	defer a.subscriptionSyncMu.Unlock()
	a.nfMu.Lock()
	defer a.nfMu.Unlock()

	a.stateMu.Lock()
	defer a.stateMu.Unlock()

	for _, sub := range a.subscriptions {
		if sub.ID == subscription.ID {
			return app.ErrSubscriptionConflict
		}
	}
	a.subscriptions = append(a.subscriptions, subscription)
	if err := a.syncSubscriptionRuleSetsLocked(); err != nil {
		a.subscriptions = a.subscriptions[:len(a.subscriptions)-1]
		if rollbackErr := a.syncSubscriptionRuleSetsLocked(); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("failed to rollback subscriptions: %w", rollbackErr))
		}
		return err
	}
	return nil
}

// RemoveSubscriptionByID removes a subscription by ID.
func (a *App) RemoveSubscriptionByID(id intID.ID) (bool, error) {
	a.subscriptionSyncMu.Lock()
	defer a.subscriptionSyncMu.Unlock()
	a.nfMu.Lock()
	defer a.nfMu.Unlock()

	a.stateMu.Lock()
	defer a.stateMu.Unlock()

	for idx, sub := range a.subscriptions {
		if sub.ID == id {
			removed := sub
			a.subscriptions = append(a.subscriptions[:idx], a.subscriptions[idx+1:]...)
			if err := a.syncSubscriptionRuleSetsLocked(); err != nil {
				a.subscriptions = append(a.subscriptions[:idx], append([]*models.Subscription{removed}, a.subscriptions[idx:]...)...)
				if rollbackErr := a.syncSubscriptionRuleSetsLocked(); rollbackErr != nil {
					return true, errors.Join(err, fmt.Errorf("failed to rollback subscriptions: %w", rollbackErr))
				}
				return true, err
			}
			return true, nil
		}
	}
	return false, nil
}

// ListInterfaces возвращает список сетевых интерфейсов, доступных для выбора в UI.
func (a *App) ListInterfaces() ([]models.InterfaceInfo, error) {
	return interfaces.List(a.config.ShowAllInterfaces)
}

// DnsOverrider возвращает dnsOverrider
func (a *App) DnsOverrider() *netfilterTools.PortRemap {
	return a.dnsOverrider
}

func (a *App) ruleSetSnapshot() []*RuleSet {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()

	list := make([]*RuleSet, 0, len(a.userRuleSets)+len(a.subscriptionRuleSets))
	list = append(list, a.userRuleSets...)
	list = append(list, a.subscriptionRuleSets...)
	return list
}
