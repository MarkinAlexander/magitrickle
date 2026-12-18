package iptables

// Chain for removal
type chainDelete struct {
}

// Compile отдаёт только флаш по приоритету 125; -X билдер добавляет
// отдельным бакетом 127, ПОСЛЕ всех флашей и свипа -D. Прыжок в
// умирающую цепочку живёт в другой умирающей цепочке (общая MT_OUTPUT
// несёт прыжки групп) - пара F/X в порядке обхода map давала -X занятой
// цепочки и отказ транзакта при любом удалении группы (фейковый исполнитель
// это скрывал: не моделировал refcount, прод-Кинетик 18.12.2026).
func (c *chainDelete) Compile(chainName []byte, existedRules []Rule) ([]command, priority, error) {
	// Если chain не существует, ничего делать не нужно
	if existedRules == nil {
		return nil, 125, nil
	}
	return []command{
		{Option: optionFlush, Chain: chainName},
	}, 125, nil
}

// No rules operations for removed chain
func (c *chainDelete) Append(rule Rule) error {
	return nil
}
func (c *chainDelete) Insert(ruleNum int, rule Rule) error {
	return nil
}
func (c *chainDelete) Delete(rule Rule) error {
	return nil
}
