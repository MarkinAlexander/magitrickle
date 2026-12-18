package netfilterTools

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"magitrickle/utils/iptables"
)

func (nh *Helper) cleanIPTables(ipt *iptables.IPTables) error {
	if ipt == nil {
		return nil
	}
	jumpToChainPrefix := "-j " + nh.ChainPrefix

	exists, err := ipt.GetCurrentRules()
	if err != nil {
		return fmt.Errorf("listing chains error: %w", err)
	}

	for table, chains := range exists {
		chainListToDelete := make([]string, 0)

		for chain, rules := range chains {
			if strings.HasPrefix(chain, nh.ChainPrefix) {
				chainListToDelete = append(chainListToDelete, chain)
				continue
			}

			for _, r := range rules {
				if !r.Contains(jumpToChainPrefix) {
					continue
				}

				err = ipt.Delete(table, chain, r.Args()...)
				if errors.Is(err, iptables.ErrChainNotInitialized) {
					err = ipt.RegisterChainPatch(table, chain)
					if err != nil {
						return fmt.Errorf("chain register error: %w", err)
					}
					err = ipt.Delete(table, chain, r.Args()...)
				}
				if err != nil {
					return fmt.Errorf("rule deletion error: %w", err)
				}
			}
		}

		// порядок сноса гарантирует билдер коммита: флаши умирающих
		// цепочек (125) -> свип -D прыжков с чужих (126) -> все -X (127).
		// Прыжок в умирающую цепочку живёт и внутри другой MT_-цепочки
		// (общая MT_OUTPUT несёт прыжки групп и каскадных хуков) - пара
		// F/X в порядке обхода map валила рестора занятым -X, демон умирал
		// на старте, init его не поднимал, LAN DNS стоял часами
		// (прод-Кинетик 18.12.2026).
		for _, chain := range chainListToDelete {
			err = ipt.RegisterChainDelete(table, chain)
			if err != nil {
				return fmt.Errorf("deleting chain error: %w", err)
			}
		}
	}

	err = ipt.Commit()
	if err != nil {
		return fmt.Errorf("failed to commit iptables rules: %w", err)
	}
	return nil
}

// cleanIPTablesRetries - чистка с ретраями: между снапшотом iptables-save
// и исполнением рестора прыжок в цепочку может вернуть сторонний писатель
// (ndm пересобирает фаервол, mawg переставляет каскадные хуки - гонка
// подъёма MT после kill -9, прод-Кинетик 18.12.2026). Три попытки за ~2с
// перекрывают окно гонки; дальнейшее - на совести повторных коммитов
// желаний и reconcile.
func (nh *Helper) cleanIPTablesRetries(ipt *iptables.IPTables) error {
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if err = nh.cleanIPTables(ipt); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func (nh *Helper) CleanIPTables() error {
	var errs []error
	errs = append(errs, nh.cleanIPTablesRetries(nh.IPTables4))
	errs = append(errs, nh.cleanIPTablesRetries(nh.IPTables6))
	return errors.Join(errs...)
}
