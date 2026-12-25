package iptables

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type Protocol byte

const (
	ProtocolIPv4 Protocol = 0
	ProtocolIPv6 Protocol = 1
)

var (
	ErrChainNotInitialized = errors.New("chain not initialized")
)

type IPTables struct {
	rules      map[string]map[string]chain
	executable Executable
	// ownPrefix - префикс СВОИХ цепочек: висячие прыжки только на них
	// выбрасываются билдером (чужие ссылки - не наше дело)
	ownPrefix string
	sync      sync.RWMutex
}

// SetOwnChainPrefix включает выбрасывание прыжков на отсутствующие
// цепочки с этим префиксом. Пустой префикс (по умолчанию) - фича выключена.
func (ipt *IPTables) SetOwnChainPrefix(prefix string) {
	ipt.sync.Lock()
	ipt.ownPrefix = prefix
	ipt.sync.Unlock()
}

// tableRange - границы потока одной таблицы в буфере коммита
// (для потабличного фолбэка при отказе рестора)
type tableRange struct {
	name  []byte
	start int
}

func NewIPTables(executable Executable) *IPTables {
	return &IPTables{
		rules:      make(map[string]map[string]chain),
		executable: executable,
	}
}

func (ipt *IPTables) Proto() Protocol {
	return ipt.executable.Proto()
}

func (ipt *IPTables) RegisterChainDelete(table, chainName string) error {
	ipt.sync.Lock()
	defer ipt.sync.Unlock()

	if _, ok := ipt.rules[table]; !ok {
		ipt.rules[table] = make(map[string]chain)
	}
	ipt.rules[table][chainName] = &chainDelete{}
	return nil
}

func (ipt *IPTables) RegisterChainPatch(table, chainName string) error {
	ipt.sync.Lock()
	defer ipt.sync.Unlock()

	if _, ok := ipt.rules[table]; !ok {
		ipt.rules[table] = make(map[string]chain)
	}
	ipt.rules[table][chainName] = &chainPatch{}
	return nil
}

func (ipt *IPTables) RegisterChainOverride(table, chainName string) error {
	ipt.sync.Lock()
	defer ipt.sync.Unlock()

	if _, ok := ipt.rules[table]; !ok {
		ipt.rules[table] = make(map[string]chain)
	}
	ipt.rules[table][chainName] = &chainOverride{}
	return nil
}

func (ipt *IPTables) Append(table, chain string, ruleArgs ...string) error {
	ipt.sync.RLock()
	defer ipt.sync.RUnlock()

	if ipt.rules[table] == nil || ipt.rules[table][chain] == nil {
		return ErrChainNotInitialized
	}

	return ipt.rules[table][chain].Append(ruleFromStrings(ruleArgs))
}

func (ipt *IPTables) Insert(table, chain string, ruleNum int, ruleArgs ...string) error {
	ipt.sync.RLock()
	defer ipt.sync.RUnlock()

	if ipt.rules[table] == nil || ipt.rules[table][chain] == nil {
		return ErrChainNotInitialized
	}

	return ipt.rules[table][chain].Insert(ruleNum, ruleFromStrings(ruleArgs))
}

func (ipt *IPTables) Delete(table, chain string, ruleArgs ...string) error {
	ipt.sync.RLock()
	defer ipt.sync.RUnlock()

	if ipt.rules[table] == nil || ipt.rules[table][chain] == nil {
		return ErrChainNotInitialized
	}

	return ipt.rules[table][chain].Delete(ruleFromStrings(ruleArgs))
}

func (ipt *IPTables) GetCurrentRules() (map[string]map[string][]Rule, error) {
	rules := make(map[string]map[string][]Rule)

	data, err := ipt.executable.Save()
	if err != nil {
		return nil, err
	}

	lines := bytes.Split(data, []byte("\n"))
	var currentTable string
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}

		switch line[0] {
		case '*':
			currentTable = string(line[1:])
			if rules[currentTable] == nil {
				rules[currentTable] = make(map[string][]Rule)
			}

		case ':':
			// Формат: ":CHAIN POLICY [packets:bytes]"
			// Найдём первый пробел для получения имени chain
			spaceIdx := bytes.IndexByte(line[1:], ' ')
			var chainName string
			if spaceIdx == -1 {
				chainName = string(line[1:])
			} else {
				chainName = string(line[1 : 1+spaceIdx])
			}
			if chainName == "" {
				return nil, fmt.Errorf("invalid chain declaration")
			}
			if rules[currentTable][chainName] == nil {
				rules[currentTable][chainName] = []Rule{}
			}

		case '-':
			if currentTable == "" {
				return nil, fmt.Errorf("rule outside of table")
			}

			fields := splitFields(line)
			if len(fields) < 2 {
				return nil, fmt.Errorf("invalid rule: %q", line)
			}

			chainName := string(fields[1])
			if len(fields[0]) < 2 {
				return nil, fmt.Errorf("invalid rule command: %q", fields[0])
			}
			switch fields[0][1] {
			case 'A': // Append
				// fields[2:] - правило без оператора; канонизируем
				// mark-числа (0x-hex из save -> десятичные), чтобы
				// строковые сравнения с желаниями не расходились вечно
				rules[currentTable][chainName] = append(rules[currentTable][chainName],
					canonicalRuleTokens(fields[2:]))

			default:
				return nil, fmt.Errorf("unknown iptables command %q", fields[0])
			}

		case '#':
			continue

		case 'C':
			currentTable = ""

		default:
			return nil, fmt.Errorf("unknown iptables input %q", line)
		}
	}

	return rules, nil
}

// splitFields разбивает строку на поля по пробелам, возвращая срезы оригинального буфера
func splitFields(data []byte) [][]byte {
	var fields [][]byte
	start := -1
	for i, b := range data {
		if b == ' ' || b == '\t' {
			if start >= 0 {
				fields = append(fields, data[start:i])
				start = -1
			}
		} else {
			if start < 0 {
				start = i
			}
		}
	}
	if start >= 0 {
		fields = append(fields, data[start:])
	}
	return fields
}

func (ipt *IPTables) Commit() (err error) {
	ipt.sync.RLock()
	defer ipt.sync.RUnlock()

	start := time.Now()
	var lastStream []byte
	defer func() {
		elapsed := time.Since(start)
		iptType := "iptables"
		if ipt.Proto() == ProtocolIPv6 {
			iptType = "ip6tables"
		}
		var logEvent *zerolog.Event
		if err != nil {
			logEvent = log.Error().Err(err)
		} else {
			logEvent = log.Trace()
		}
		logEvent.Dur("elapsed_ms", elapsed).Str("type", iptType).Bytes("buf", lastStream).Msg("iptables commit")
	}()

	// build собирает поток рестора по СВЕЖЕМУ снимку live: Compile решает
	// по нему, какие желания материализовать (delete отсутствующего
	// правила скипается). Вынесено в замыкание ради повтора при гонке.
	build := func() (data []byte, tableStarts []tableRange, err error) {
		curRules, err := ipt.GetCurrentRules()
		if err != nil {
			return nil, nil, err
		}

		buf := new(bytes.Buffer)
		ruleDropped := 0

		// ipset sets are family-bound: a rule referencing an IPv4 set
		// must never reach the IPv6 restore stream and vice versa,
		// iptables-restore rejects such a commit as a whole ("The
		// protocol family of set ... is not applicable"). Drop those
		// commands instead of failing the entire batch. ipset names
		// embed the family suffix: "_4" for IPv6, "_6" for IPv4
		// (see netfilterTools.IPSet naming).
		oppositeSuffix := []byte("_4")
		if ipt.Proto() == ProtocolIPv4 {
			oppositeSuffix = []byte("_6")
		}
		dropCrossFamily := func(rule Rule) bool {
			for _, part := range rule {
				if bytes.HasSuffix(part, oppositeSuffix) {
					return true
				}
			}
			return false
		}
		// Детерминированный порядок таблиц в потоке рестора: iptables-restore
		// применяет таблицы последовательно и падает на первой ошибке, поэтому
		// случайный порядок map давал недетерминированное частичное состояние
		// ("какие хуки выжили" менялось от попытки к попытке). Сортировка
		// даёт стабильный порядок (filter < mangle < nat) и воспроизводимые
		// отказы.
		tableNames := make([]string, 0, len(ipt.rules))
		for tableName := range ipt.rules {
			tableNames = append(tableNames, tableName)
		}
		slices.Sort(tableNames)
		// границы таблиц в буфере - для потабличного фолбэка при отказе рестора
		tableStarts = make([]tableRange, 0, len(tableNames))
		for _, tableName := range tableNames {
			table := ipt.rules[tableName]
			curTable := curRules[tableName]

			var tableExists bool
			tableNameBytes := []byte(tableName)

			commandsPrioritized := make(map[int8][]command)
			// объявления отсутствующих в kernel цепочек: и с правилами,
			// и пустых (чистых таргетов прыжков вроде MT_OUTPUT - желания
			// групп ссылаются на них до появления собственных команд).
			// Пишутся строго до команд, порядок детерминированный
			declarations := make([][]byte, 0, len(table))
			for chainName, chain := range table {
				chainNameBytes := []byte(chainName)
				var curChain []Rule
				if curTable[chainName] != nil {
					curChain = curTable[chainName]
				}
				commands, priority, err := chain.Compile(chainNameBytes, curChain)
				if err != nil {
					return nil, nil, err
				}
				// -X умирающей цепочки - строго после всех флашей (125) и
				// свипа прыжков (126): прыжки в неё живут в других умирающих
				// цепочках, порядок пар F/X по map давал занятый -X
				if _, isDelete := chain.(*chainDelete); isDelete && curTable[chainName] != nil {
					if commandsPrioritized[127] == nil {
						commandsPrioritized[127] = make([]command, 0)
					}
					commandsPrioritized[127] = append(commandsPrioritized[127],
						command{Option: optionDeleteChain, Chain: chainNameBytes})
				}
				if len(commands) > 0 {
					if commandsPrioritized[int8(priority)] == nil {
						commandsPrioritized[int8(priority)] = make([]command, 0)
					}
					commandsPrioritized[int8(priority)] = append(commandsPrioritized[int8(priority)], commands...)
				}
				// объявление цепочки в потоке создаёт её в батче и ПРЯЧЕТ
				// от -D её kernel-правила (живой кейс owrt 17.12.2026:
				// RULE_DELETE ENOENT по существующему правилу валил весь
				// транзакт mangle, каждый reconcile откатывался, PUT
				// override отдавал 500). Объявляем только отсутствующие в
				// kernel цепочки - для существующих все операции работают
				// по имени. Пустые цепочки объявляются тоже: после сноса
				// ndm прыжки на них валили весь рестор (прод 25.12.2026:
				// -I OUTPUT -j MT_OUTPUT при снесённом ndm MT_OUTPUT -
				// каждая запись групп 500, пока рестарт не пересоздаст)
				if _, isDelete := chain.(*chainDelete); !isDelete && curTable[chainName] == nil {
					declarations = append(declarations, chainNameBytes)
				}
			}
			if len(declarations) > 0 {
				slices.SortFunc(declarations, func(a, b []byte) int { return bytes.Compare(a, b) })
			}
			if len(declarations) > 0 || len(commandsPrioritized) > 0 {
				if !tableExists {
					tableStarts = append(tableStarts, tableRange{name: tableNameBytes, start: buf.Len()})
					buf.WriteByte('*')
					buf.Write(tableNameBytes)
					buf.WriteByte('\n')
					tableExists = true
				}
				for _, decl := range declarations {
					buf.WriteByte(':')
					buf.Write(decl)
					buf.WriteString(" - [0:0]\n")
				}
			}

			if !tableExists {
				continue
			}

			// валидные цели прыжков: цепочки желаний (объявляются или уже
			// существуют) плюс живые. Своя цепочка вне обоих множеств -
			// висячая ссылка: restore v1.4.21 отказывается грузить -j на
			// несуществующую цепочку и валил ВЕСЬ транзакт, каждую запись
			// групп (прод-Кинетик 18.12.2026: прыжок 2ip на цепочку
			// каскада после её удаления - PUT 500 в ловушке-22)
			validTargets := make(map[string]bool, len(table)+len(curTable))
			for chainName := range table {
				validTargets[chainName] = true
			}
			for chainName := range curTable {
				validTargets[chainName] = true
			}
			if ipt.ownPrefix != "" {
				ruleDropped += dropForeignJumps(commandsPrioritized, ipt.ownPrefix, validTargets)
			}

			// снос цепочки: снимаем все живые прыжки на неё по всему
			// столу ДО -X, иначе CHAIN_DEL Resource busy валит транзакт
			// (осиротевшие legacy-прыжки на базовых цепочках никто не
			// держит в желаниях - живой кейс owrt 17.12.2026: -A OUTPUT
			// -j MT_<группа> от старого бинаря). -D матчится по состоянию
			// kernel на старте транзакта, поэтому порядок с -F других
			// цепочек не важен.
			if sweep := chainDeleteSweep(table, curTable, commandsPrioritized); len(sweep) > 0 {
				commandsPrioritized[126] = append(commandsPrioritized[126], sweep...)
			}

			priorities := make([]int8, 0, len(commandsPrioritized))
			for priority := range commandsPrioritized {
				priorities = append(priorities, priority)
			}
			slices.Sort(priorities)

			for _, priority := range priorities {
				for _, cmd := range commandsPrioritized[priority] {
					switch cmd.Option {
					case optionAppend:
						if dropCrossFamily(cmd.Rule) {
							ruleDropped++
							continue
						}
						buf.WriteString("-A ")
						buf.Write(cmd.Chain)
						if len(cmd.Rule) > 0 {
							buf.WriteByte(' ')
							ruleWriteTo(buf, cmd.Rule)
						}
						buf.WriteByte('\n')
					case optionDelete:
						buf.WriteString("-D ")
						buf.Write(cmd.Chain)
						if len(cmd.Rule) > 0 {
							buf.WriteByte(' ')
							ruleWriteTo(buf, cmd.Rule)
						}
						buf.WriteByte('\n')
					case optionInsert:
						if dropCrossFamily(cmd.Rule) {
							ruleDropped++
							continue
						}
						buf.WriteString("-I ")
						buf.Write(cmd.Chain)
						buf.WriteByte(' ')
						buf.WriteString(strconv.Itoa(cmd.RuleNum))
						if len(cmd.Rule) > 0 {
							buf.WriteByte(' ')
							ruleWriteTo(buf, cmd.Rule)
						}
						buf.WriteByte('\n')
					case optionFlush:
						buf.WriteString("-F ")
						buf.Write(cmd.Chain)
						buf.WriteByte('\n')
					case optionDeleteChain:
						buf.WriteString("-X ")
						buf.Write(cmd.Chain)
						buf.WriteByte('\n')
					}
				}
			}
			buf.WriteString("COMMIT\n")
		}

		if ruleDropped > 0 {
			log.Warn().Int("count", ruleDropped).Msg("dropped cross-family ipset rules")
		}
		return buf.Bytes(), tableStarts, nil
	}

	data, tableStarts, err := build()
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	lastStream = data
	restoreErr := ipt.executable.Restore(data)
	// Отказ рестора - пересборка на свежем снимке и повтор раз. Пожелания
	// идемпотентны, скип выполненного происходит сам. Два живых источника
	// расхождения (owrt 16-17.12.2026, 500 на PUT групп): гонка окна
	// Save->Restore (параллельный писатель - каскадные OUTPUT-хуки mawg,
	// ndm Кинетика - снимает правило ПОСЛЕ снимка) и ЧАСТИЧНОЕ применение
	// общего потока: таблицы в одном вызове идут последовательно, откат
	// только хвоста - filter применяется, mangle падает, и повтор тех же
	// байтов бьётся об уже несуществующие цепочки.
	if restoreErr != nil {
		log.Warn().Err(restoreErr).Msg("iptables commit: restore failed, rebuilding on fresh snapshot")
		if data2, starts2, berr := build(); berr == nil {
			data, tableStarts, lastStream = data2, starts2, data2
			restoreErr = ipt.executable.Restore(data)
		}
	}
	// Толерантный проход (живой кейс owrt 17.12.2026, вечный откат
	// транзакта reconcile и teardown при рестарте демона): -D правила,
	// которого нет, -X цепочки, которая ещё занята, и операции по уже
	// несуществующей цепочке ("Chain 'x' does not exist" - следствие
	// частичного применения) вырезаются из потока с повтором рестора -
	// остальное должно примениться, ядовитые строки дождутся следующего
	// тика. Вырезается только заведомо переживоемое (-D/-F/-X),
	// синтаксис и отсутствие цепочки под -A остаются ошибкой.
	for range 8 {
		if restoreErr == nil {
			break
		}
		stripped, dropped := stripBenign(restoreErr, data)
		if dropped == 0 {
			break
		}
		data = stripped
		tableStarts = scanTableRanges(data)
		lastStream = data
		log.Warn().Err(restoreErr).Int("dropped_lines", dropped).
			Msg("iptables commit: dropped benign delete lines, retrying without them")
		restoreErr = ipt.executable.Restore(data)
	}
	if restoreErr != nil {
		// Потабличный фолбэк (Кинетик 03.11, инцидент геоблока): отказ
		// общего потока раньше хоронил ВСЕ таблицы - poisoned-хвост в одной
		// из них валил коммит каждого ретрая (reconcile бьётся каждые 30с
		// об одно и то же) до рестарта процесса. Теперь таблицы
		// пересылаются по одной: яд в mangle не мешает filter/nat, а
		// упавший поток целиком уходит в лог для диагностики. Таблицы,
		// применившиеся в общем потоке, могут дать дубликаты правил -
		// следующая Commit их снимает (точные -D / -F у override).
		log.Error().Err(restoreErr).Int("bytes", len(data)).Msg("iptables commit failed, retrying table-by-table")
		starts := make([]int, 0, len(tableStarts)+1)
		for _, tr := range tableStarts {
			starts = append(starts, tr.start)
		}
		starts = append(starts, len(data))
		var errs []error
		for i, tr := range tableStarts {
			table := data[starts[i]:starts[i+1]]
			if err := ipt.executable.Restore(table); err != nil {
				// и внутри одной таблицы ядовитая строка не должна
				// хоронить остальные
				if stripped, dropped := stripBenign(err, table); dropped > 0 {
					table = stripped
					log.Warn().Err(err).Str("table", string(tr.name)).Int("dropped_lines", dropped).
						Msg("iptables commit: table stream dropped benign delete lines")
					err = ipt.executable.Restore(table)
				}
				if err != nil {
					log.Error().Err(err).Str("table", string(tr.name)).Bytes("stream", table).
						Msg("iptables commit: table stream failed")
					errs = append(errs, fmt.Errorf("table %s: %w", tr.name, err))
				}
			}
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
	}

	return nil
}

// stripBenign - вырезает из потока строки, чей отказ переживаем:
//  1. -D/-X с benign-причиной по номеру строки (форматы nf_tables
//     "line N: OP failed (...)" и legacy "line N failed: Bad rule"):
//     правило уже снято (желание удовлетворено) или цепочка занята
//     (дождётся следующего тика);
//  2. строки -D/-F/-X, задевающие цепочку из "Chain 'x' does not exist"
//     (exit 2): номер строки в этом формате указывает на COMMIT, а не на
//     виновника, поэтому вырезаем всё delete-фильтрованное по имени.
//
// Возвращает поток без ядовитых строк и их число.
func stripBenign(err error, data []byte) ([]byte, int) {
	text := err.Error()
	drop := benignDropLines(err, data)
	out := data
	if len(drop) > 0 {
		out = removeStreamLines(out, drop)
	}
	dropped := len(drop)
	if names := missingChains(text); len(names) > 0 {
		var n int
		out, n = dropDeleteLinesReferencing(out, names)
		dropped += n
	}
	return out, dropped
}

// missingChains - имена цепочек из ошибки "Chain 'x' does not exist".
func missingChains(text string) map[string]bool {
	var out map[string]bool
	for _, m := range chainMissingRe.FindAllStringSubmatch(text, -1) {
		if out == nil {
			out = make(map[string]bool)
		}
		out[m[1]] = true
	}
	return out
}

// dropDeleteLinesReferencing - убрать -D/-F/-X, задевающие цепочки
// (полем цепочки или целью прыжка): их уже нельзя выполнить.
func dropDeleteLinesReferencing(data []byte, chains map[string]bool) ([]byte, int) {
	var out bytes.Buffer
	dropped := 0
	lines := bytes.Split(data, []byte("\n"))
	for i, line := range lines {
		if i == len(lines)-1 && len(line) == 0 {
			break // хвостовой разрыв строки
		}
		if isDeleteFlavoredLine(line) {
			ref := false
			for _, f := range splitFields(line) {
				if chains[string(f)] {
					ref = true
					break
				}
			}
			if ref {
				dropped++
				continue
			}
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return out.Bytes(), dropped
}

func isDeleteFlavoredLine(line []byte) bool {
	return bytes.HasPrefix(line, []byte("-D ")) ||
		bytes.HasPrefix(line, []byte("-F ")) ||
		bytes.HasPrefix(line, []byte("-X "))
}

// chainDeleteSweep - команды -D, снимающие живые прыжки на умирающие
// (chainDelete) цепочки со ВСЕХ цепочек стола, включая неуправляемые
// желаниями (осиротевший legacy -A OUTPUT -j MT_x от старого бинаря).
// Без этого -X бьётся об Resource busy и валит транзакт.
func chainDeleteSweep(table map[string]chain, curTable map[string][]Rule, commandsPrioritized map[int8][]command) []command {
	var dying []string
	for chainName, ch := range table {
		if _, isDelete := ch.(*chainDelete); isDelete && curTable[chainName] != nil {
			dying = append(dying, chainName)
		}
	}
	if len(dying) == 0 {
		return nil
	}
	dyingSet := make(map[string]bool, len(dying))
	for _, name := range dying {
		dyingSet[name] = true
	}
	// дедуп против уже собранных -D: второй одинаковый -D бьёт ENOENT
	emitted := make(map[string]bool)
	for _, cmds := range commandsPrioritized {
		for _, cmd := range cmds {
			if cmd.Option == optionDelete {
				emitted[string(cmd.Chain)+" "+cmd.Rule.String()] = true
			}
		}
	}
	var out []command
	for parentChain, rules := range curTable {
		if dyingSet[parentChain] {
			continue // сама умирающая цепочка: -F снесёт содержимое
		}
		for _, rule := range rules {
			if !ruleJumpsToChain(rule, dyingSet) {
				continue
			}
			key := parentChain + " " + rule.String()
			if emitted[key] {
				continue
			}
			emitted[key] = true
			out = append(out, command{Option: optionDelete, Chain: []byte(parentChain), Rule: rule})
		}
	}
	return out
}

// ruleJumpsToChain - прыгает ли правило на одну из цепочек targets.
func ruleJumpsToChain(rule Rule, targets map[string]bool) bool {
	for i := 0; i+1 < len(rule); i++ {
		if (string(rule[i]) == "-j" || string(rule[i]) == "-g") && targets[string(rule[i+1])] {
			return true
		}
	}
	return false
}

// dropForeignJumps выкидывает -A/-I правила с прыжком на СВОЮ цепочку
// (prefix) вне validTargets и возвращает число выкинутых. Правило
// вернётся само, когда владелец цепочки её создаст. Чужие цепочки и
// вербальные таргеты не трогаем - не наше дело.
func dropForeignJumps(commandsPrioritized map[int8][]command, prefix string, validTargets map[string]bool) int {
	dropped := 0
	for prio, cmds := range commandsPrioritized {
		kept := cmds[:0]
		for _, cmd := range cmds {
			if cmd.Option != optionAppend && cmd.Option != optionInsert {
				kept = append(kept, cmd)
				continue
			}
			if !ruleJumpsOwnForeign(cmd.Rule, prefix, validTargets) {
				kept = append(kept, cmd)
				continue
			}
			dropped++
		}
		commandsPrioritized[prio] = kept
	}
	return dropped
}

func ruleJumpsOwnForeign(rule Rule, prefix string, validTargets map[string]bool) bool {
	for i := 0; i+1 < len(rule); i++ {
		if string(rule[i]) != "-j" && string(rule[i]) != "-g" {
			continue
		}
		t := string(rule[i+1])
		if strings.HasPrefix(t, prefix) && !validTargets[t] {
			return true
		}
	}
	return false
}

// Форматы ошибок restore: nf_tables "line 27: RULE_DELETE failed (No such
// file or directory)" и legacy "line 4 failed: Bad rule (does a
// matching rule exist in that chain?)".
var nftFailRe = regexp.MustCompile(`line (\d+): (RULE_DELETE|CHAIN_DEL) failed \(([^)]+)\)`)
var legacyFailRe = regexp.MustCompile(`line (\d+) failed: Bad rule`)
var chainMissingRe = regexp.MustCompile(`Chain '([^']+)' does not exist`)

// benignDropLines - номера (1-based) строк потока, чей отказ можно
// пережить вырезанием: -D уже отсутствующего правила (желание
// удовлетворено) и -X занятой/исчезнувшей цепочки (дождётся следующего
// тика). Прочее (синтаксис, -A в несуществующую цепочку) не вырезается.
func benignDropLines(err error, data []byte) map[int]bool {
	text := err.Error()
	drop := make(map[int]bool)
	for _, m := range nftFailRe.FindAllStringSubmatch(text, -1) {
		if m[3] == "No such file or directory" || m[3] == "Resource busy" {
			if n, conv := strconv.Atoi(m[1]); conv == nil {
				drop[n] = true
			}
		}
	}
	for _, m := range legacyFailRe.FindAllStringSubmatch(text, -1) {
		if n, conv := strconv.Atoi(m[1]); conv == nil {
			drop[n] = true
		}
	}
	for n := range drop {
		line := streamLine(data, n)
		if line == nil || !(bytes.HasPrefix(line, []byte("-D ")) || bytes.HasPrefix(line, []byte("-X "))) {
			delete(drop, n)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	return drop
}

func streamLine(data []byte, n int) []byte {
	lines := bytes.Split(data, []byte("\n"))
	if n < 1 || n > len(lines) {
		return nil
	}
	return lines[n-1]
}

func removeStreamLines(data []byte, drop map[int]bool) []byte {
	var out bytes.Buffer
	lines := bytes.Split(data, []byte("\n"))
	for i, line := range lines {
		if i == len(lines)-1 && len(line) == 0 {
			break // хвостовой разрыв строки
		}
		if drop[i+1] {
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// scanTableRanges - границы таблиц в потоке по строкам *table.
func scanTableRanges(data []byte) []tableRange {
	var out []tableRange
	off := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(line) > 0 && line[0] == '*' {
			out = append(out, tableRange{name: append([]byte(nil), line[1:]...), start: off})
		}
		off += len(line) + 1
	}
	return out
}
