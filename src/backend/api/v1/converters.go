package v1

import (
	"fmt"
	"net"
	"strings"

	"magitrickle/api/v1/types"
	"magitrickle/models"
	"magitrickle/relay"
	"magitrickle/utils/intID"

	"github.com/dlclark/regexp2"
)

var colorRegExp = regexp2.MustCompile(`^#[0-9a-f]{6}$`, regexp2.IgnoreCase)

// cloneGroup - глубокая копия модели группы: GroupFromReq мутирует
// существующую модель на месте, а инкрементальный PutGroups (rev26)
// сравнивает живую модель с присланной - мерджить надо в клон, иначе
// дифф сравнит указатель сам с собой и изменение не пересоберёт группу
func cloneGroup(src *models.Group) *models.Group {
	if src == nil {
		return nil
	}
	out := &models.Group{
		ID:        src.ID,
		Name:      src.Name,
		Color:     src.Color,
		Interface: src.Interface,
		Enable:    src.Enable,
		LocalOnly: src.LocalOnly,
	}
	if src.Sources != nil {
		out.Sources = append([]string(nil), src.Sources...)
	}
	if src.IpOverride != nil {
		out.IpOverride = cloneOverride(src.IpOverride)
	}
	if src.Rules != nil {
		// по полям, не копией структуры: Rule несёт sync.Once компиляции
		out.Rules = make([]*models.Rule, 0, len(src.Rules))
		for _, r := range src.Rules {
			out.Rules = append(out.Rules, &models.Rule{
				ID: r.ID, Name: r.Name, Type: r.Type, Rule: r.Rule, Enable: r.Enable,
			})
		}
	}
	return out
}

// isValidSource - элемент списка источников группы: одиночный IP или CIDR
func isValidSource(src string) bool {
	if _, _, err := net.ParseCIDR(src); err == nil {
		return true
	}
	return net.ParseIP(src) != nil
}

func GroupFromReq(req types.GroupReq, existing *models.Group) (*models.Group, error) {
	var group *models.Group
	if existing == nil {
		group = &models.Group{ID: intID.RandomID()}
	} else {
		group = existing
	}
	if req.ID != nil {
		if existing != nil && group.ID != *req.ID {
			return nil, fmt.Errorf("group ID mismatch")
		}
		if existing == nil {
			group.ID = *req.ID
		}
	}
	group.Name = req.Name
	group.Color = "#ffffff"
	if match, _ := colorRegExp.MatchString(req.Color); match {
		group.Color = strings.ToLower(req.Color)
	}
	group.Interface = req.Interface
	group.Enable = true
	if req.Enable != nil {
		group.Enable = *req.Enable
	}
	// локалка-без-роутера подлежит полной замене вместе с группой (семантика
	// PUT): отсутствие поля = прежнее поведение (OUTPUT-прыжок есть)
	group.LocalOnly = req.LocalOnly
	// источники подлежат полной замене вместе с группой (семантика PUT);
	// отсутствие поля или пустой список = группа без ограничения источников
	group.Sources = nil
	for _, src := range req.Sources {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		if !isValidSource(src) {
			return nil, fmt.Errorf("invalid source IP or CIDR: %s", src)
		}
		group.Sources = append(group.Sources, src)
	}
	// IP Override (§14.1): отсутствие поля = сохранить существующую
	// конфигурацию (PUT старого клиента не очищает подмену); присутствие
	// = полная замена подобъекта с валидацией канонической таблицы
	if req.IpOverride != nil {
		override, err := overrideFromReq(*req.IpOverride)
		if err != nil {
			return nil, err
		}
		group.IpOverride = override
	}

	if req.Rules != nil {
		newRules := make([]*models.Rule, len(*req.Rules))
		for i, ruleReq := range *req.Rules {
			r, err := RuleFromReq(ruleReq, group.Rules)
			if err != nil {
				return nil, err
			}
			newRules[i] = r
		}
		group.Rules = newRules
	}
	return group, nil
}

func RuleFromReq(ruleReq types.RuleReq, existingRules []*models.Rule) (*models.Rule, error) {
	var rule *models.Rule
	if ruleReq.ID != nil {
		for _, r := range existingRules {
			if r.ID == *ruleReq.ID {
				rule = r
				break
			}
		}
	}
	if rule == nil {
		rule = &models.Rule{
			ID: intID.RandomID(),
		}
	}
	rule.Name = ruleReq.Name
	rule.Type = ruleReq.Type
	rule.Rule = ruleReq.Rule
	rule.Enable = ruleReq.Enable
	return rule, nil
}

func RespFromGroups(groups []*models.Group, withRules bool) types.GroupsRes {
	groupResList := make([]types.GroupRes, len(groups))
	for i, group := range groups {
		groupResList[i] = RespFromGroup(group, withRules)
	}
	return types.GroupsRes{Groups: &groupResList}
}

// cloneOverride - глубокая копия настроек IP Override (срез правил
// копируется, чтобы мутации запроса не задевали живую модель).
func cloneOverride(src *models.OverrideSettings) *models.OverrideSettings {
	if src == nil {
		return nil
	}
	out := &models.OverrideSettings{Enabled: src.Enabled}
	if src.Rules != nil {
		out.Rules = make([]models.OverrideRule, 0, len(src.Rules))
		for _, r := range src.Rules {
			rule := models.OverrideRule{On: r.On, Target: r.Target}
			if r.Sources != nil {
				rule.Sources = append([]string(nil), r.Sources...)
			}
			out.Rules = append(out.Rules, rule)
		}
	}
	return out
}

// overrideFromReq - каноническая конфигурация IP Override из запроса:
// валидация источников и целей тем же парсером, что и исполнительная
// часть (relay.ParseSource/ParseTarget, ТЗ §14.2) - некорректная
// таблица не применяется частично.
func overrideFromReq(req types.IpOverrideReq) (*models.OverrideSettings, error) {
	out := &models.OverrideSettings{}
	if req.Enabled != nil {
		out.Enabled = *req.Enabled
	}
	if req.Rules == nil {
		return out, nil
	}
	out.Rules = make([]models.OverrideRule, 0, len(*req.Rules))
	for i, ruleReq := range *req.Rules {
		if len(ruleReq.Sources) == 0 {
			return nil, fmt.Errorf("ipOverride: правило %d: нет исходных адресов", i+1)
		}
		for _, s := range ruleReq.Sources {
			if _, err := relay.ParseSource(s); err != nil {
				return nil, fmt.Errorf("ipOverride: правило %d: %w", i+1, err)
			}
		}
		if _, err := relay.ParseTarget(ruleReq.Target); err != nil {
			return nil, fmt.Errorf("ipOverride: правило %d: %w", i+1, err)
		}
		rule := models.OverrideRule{On: ruleReq.On, Target: strings.TrimSpace(ruleReq.Target)}
		rule.Sources = make([]string, 0, len(ruleReq.Sources))
		for _, s := range ruleReq.Sources {
			rule.Sources = append(rule.Sources, strings.TrimSpace(s))
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, nil
}

func RespFromGroup(group *models.Group, withRules bool) types.GroupRes {
	groupRes := types.GroupRes{
		ID:        group.ID,
		Name:      group.Name,
		Color:     group.Color,
		Interface: group.Interface,
		Enable:    group.Enable,
		Sources:   group.Sources,
		LocalOnly: group.LocalOnly,
	}
	if group.IpOverride != nil {
		res := types.IpOverrideRes{Enabled: group.IpOverride.Enabled}
		for _, r := range group.IpOverride.Rules {
			res.Rules = append(res.Rules, types.OverrideRuleRes{
				On:      r.On,
				Sources: r.Sources,
				Target:  r.Target,
			})
		}
		groupRes.IpOverride = &res
	}
	if withRules {
		groupRes.RulesRes = RespFromRules(group.Rules)
	}
	return groupRes
}

func RespFromRules(rules []*models.Rule) types.RulesRes {
	ruleResList := make([]types.RuleRes, len(rules))
	for i, rule := range rules {
		ruleResList[i] = RespFromRule(rule)
	}
	return types.RulesRes{Rules: &ruleResList}
}

func RespFromRule(rule *models.Rule) types.RuleRes {
	return types.RuleRes{
		ID:     rule.ID,
		Name:   rule.Name,
		Type:   rule.Type,
		Rule:   rule.Rule,
		Enable: rule.Enable,
	}
}
