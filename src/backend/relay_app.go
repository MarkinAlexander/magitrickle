package magitrickle

import (
	"errors"
	"fmt"

	"magitrickle/relay"
	"magitrickle/utils/intID"
	"magitrickle/utils/netfilterTools"

	"github.com/rs/zerolog/log"
)

// Native Relay на стороне App (ТЗ §12): жизненный цикл таблиц резолвера
// и listener'ов групп сериализуется вместе с netfilter-изменениями
// групп (nfMu - вызывается из ReplaceUserGroups, reconcile-тика и
// старта). Фоновых циклов нет: listener существует только для relay-
// группы, при выключенном IP Override - ничего; исходящие соединения
// проверяют живость маршрутизации группы на каждом соединении
// (fail closed, RouteProvider).

// startRelay - создать резолвер и сервер. Listener'ы поднимаются
// лениво syncRelay (при выключенном IP Override - ни одного).
func (a *App) startRelay() {
	a.relayResolver = relay.NewResolver(map[string][]relay.CompiledRule{})
	a.relayServer = relay.NewServer(a.relayResolver, a.relayRoute, func(format string, args ...any) {
		log.Debug().Msg(fmt.Sprintf(format, args...))
	})
}

// relayRoute - RouteProvider сервера: маршрутизация группы для
// исходящего сокета (relay-марка + интерфейс группы). ok=false -
// группы нет/выключена/интерфейс blackhole: relay не звонит, неявного
// выхода в WAN нет (ТЗ §11.3). Вызывается на каждое новое соединение.
func (a *App) relayRoute(groupID string) (mark uint32, device string, ok bool) {
	id, err := intID.ParseID(groupID)
	if err != nil {
		return 0, "", false
	}
	sets := a.relayRouteSets.Load()
	if sets == nil {
		return 0, "", false
	}
	for _, g := range *sets {
		if g.IDValue() != id {
			continue
		}
		return g.RelayRoute()
	}
	return 0, "", false
}

// relayPortFor - локальный порт listener'а relay-группы: стабильный
// для id группы (listener не должен переезжать между sync), первый
// свободный от relay.DefaultPort. Вызывается под nfMu (пути включения
// групп) и из syncRelay; отдельный мьютекс - потому что чтение есть и
// из API-статуса.
func (a *App) relayPortFor(groupID string) int {
	a.relayPortsMu.Lock()
	defer a.relayPortsMu.Unlock()
	if a.relayPorts == nil {
		a.relayPorts = map[string]int{}
	}
	if port, ok := a.relayPorts[groupID]; ok {
		return port
	}
	used := make(map[int]bool, len(a.relayPorts))
	for _, p := range a.relayPorts {
		used[p] = true
	}
	port := relay.DefaultPort
	for used[port] {
		port++
	}
	a.relayPorts[groupID] = port
	return port
}

// prepareRelayGroup makes listener and resolver state ready before the
// group's Enable installs REDIRECT rules.
func (a *App) prepareRelayGroup(groupID string, rules []relay.CompiledRule) (int, error) {
	if a.relayServer == nil || a.relayResolver == nil {
		return 0, errors.New("IP Override relay is not initialized")
	}
	port := a.relayPortFor(groupID)
	if err := a.relayServer.EnsureGroup(groupID, port); err != nil {
		return 0, fmt.Errorf("start relay listener for group %s: %w", groupID, err)
	}
	a.relayResolver.SetGroupRules(groupID, rules)
	return port, nil
}

func (a *App) removeRelayGroup(groupID string, link *netfilterTools.IPSetToLink) error {
	var cleanup func() error
	if link != nil {
		cleanup = link.DeleteOverrideConntrack
	}
	if a.relayServer != nil {
		if err := a.relayServer.RemoveGroupWithCleanup(groupID, cleanup); err != nil {
			return err
		}
	} else if cleanup != nil {
		if err := cleanup(); err != nil {
			return err
		}
	}
	if a.relayResolver != nil {
		a.relayResolver.SetGroupRules(groupID, nil)
	}
	return nil
}

// syncRelay - перестроить таблицы резолвера и listener'ы групп по
// текущему списку групп. Идемпотентна и дёшева (несколько групп):
// вызывается после успешного ReplaceUserGroups/отката, на старте и на
// reconcile-тике (восстановление после починки группы). Под nfMu.
func (a *App) syncRelay() {
	if a.relayServer == nil || a.relayResolver == nil {
		return
	}
	tables := make(map[string][]relay.CompiledRule)
	active := make(map[string]int)
	groups := make(map[string]*RuleSet)
	for _, g := range a.ruleSetSnapshot() {
		if !g.OverrideActive() {
			continue
		}
		m := g.Model()
		gid := m.ID.String()
		rules := g.compiledOverrideRules()
		if len(rules) == 0 {
			err := errors.New("compiled IP Override rules are unavailable")
			g.recordApplyError(err)
			log.Error().Err(err).Str("group", m.Name).Msg("IP Override: disabling group")
			if err := g.Disable(); err != nil {
				log.Error().Err(err).Str("group", m.Name).Msg("IP Override: failed to disable unready group")
			}
			continue
		}
		tables[gid] = rules
		active[gid] = a.relayPortFor(gid)
		groups[gid] = g
	}

	// Listener teardown belongs to RuleSet.Disable: it removes interception,
	// drains sessions and conntrack, and releases the port as one lifecycle.
	for gid, port := range active {
		if err := a.relayServer.EnsureGroup(gid, port); err != nil {
			if group := groups[gid]; group != nil {
				group.recordApplyError(fmt.Errorf("start relay listener: %w", err))
			}
			log.Error().Err(err).Str("group", gid).Int("port", port).
				Msg("IP Override: failed to start listener; disabling interception")
			if group := groups[gid]; group != nil {
				if disableErr := group.Disable(); disableErr != nil {
					log.Error().Err(disableErr).Str("group", gid).Msg("IP Override: failed to disable unready group")
				}
			}
			delete(active, gid)
			delete(tables, gid)
		}
	}
	a.relayResolver.SetTables(tables)
}

// RelayStatus - снимок состояния relay для API (ТЗ §22): listener'ы,
// порты и счётчики по группам. До Start - Running=false.
func (a *App) RelayStatus() relay.ServerStatus {
	if a.relayServer == nil {
		return relay.ServerStatus{}
	}
	status := a.relayServer.Snapshot()
	indexes := make(map[string]int, len(status.Groups))
	for i, group := range status.Groups {
		indexes[group.GroupID] = i
	}
	for _, group := range a.ruleSetSnapshot() {
		model := group.Model()
		if !group.NeedsReconcile() || model == nil || model.IpOverride == nil || !model.IpOverride.Enabled {
			continue
		}
		id := group.IDValue().String()
		if index, ok := indexes[id]; ok {
			status.Groups[index].ApplyError = group.LastApplyError()
			continue
		}
		indexes[id] = len(status.Groups)
		status.Groups = append(status.Groups, relay.GroupStatus{GroupID: id, ApplyError: group.LastApplyError()})
	}
	return status
}

// SyncRelay - публичная точка пересборки relay-состояния для
// обработчиков API (создание/правка/удаление группы вне bulk-PUT).
// Сериализуется тем же nfMu, под которым обработчики меняют группы.
func (a *App) SyncRelay() {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	a.syncRelay()
}

// relayStopAll - остановка сервера при shutdown демона (вызывается из
// defer Start после снятия правил перехвата: новых перенаправлений нет,
// активные соединения доживают в пределах shutdownTimeout).
func (a *App) relayStopAll() {
	if a.relayServer != nil {
		a.relayServer.Stop()
	}
}
