package iptables

import (
	"bytes"
	"strconv"
	"strings"
)

// Rule хранит части правила как []byte для минимизации аллокаций
type Rule [][]byte

// String реализует fmt.Stringer, возвращает правило как строку (части через пробел)
func (r Rule) String() string {
	return string(bytes.Join(r, []byte(" ")))
}

// Args возвращает правило как []string (для передачи в Append/Insert/Delete)
func (r Rule) Args() []string {
	result := make([]string, len(r))
	for i, part := range r {
		result[i] = string(part)
	}
	return result
}

// Contains проверяет, содержит ли правило подстроку
func (r Rule) Contains(substr string) bool {
	return strings.Contains(r.String(), substr)
}

// ruleEqual проверяет равенство двух правил
func ruleEqual(a, b Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// ruleFromStrings конвертирует []string в Rule ([][]byte)
func ruleFromStrings(s []string) Rule {
	r := make(Rule, len(s))
	for i, part := range s {
		r[i] = []byte(part)
	}
	return r
}

// markValueFlags - флаги, чьи значения это число или число/маска. Ядро
// отдаёт их в save как 0x-hex (например "--mark 0x4d616796"), а желания
// код строит десятичными: без канонизации снапшота строковое сравнение
// в Compile/verify всегда расходится (живой кейс owrt 17.12.2026:
// вечный -F/-A churn переопределения и \"hooks missing\" каждый тик).
var markValueFlags = map[string]bool{
	"--mark":       true,
	"--set-mark":   true,
	"--set-xmark":  true,
	"--nfmask":     true,
	"--ctmask":     true,
}

// canonicalRuleTokens - числа после mark-флагов приводятся к десятичной
// записи; остальные токены не трогаются (CIDR, имена и пр.).
func canonicalRuleTokens(rule Rule) Rule {
	out := rule
	for i := 1; i < len(rule); i++ {
		if !markValueFlags[string(rule[i-1])] {
			continue
		}
		if v, changed := canonicalNumToken(rule[i]); changed {
			if &out[0] == &rule[0] {
				out = append(Rule{}, rule...)
			}
			out[i] = v
		}
	}
	return out
}

// canonicalNumToken - "0x.." или "0x../0x.." в десятичную запись; всё
// остальное (уже десятичное, не число) возвращается как есть.
func canonicalNumToken(tok []byte) ([]byte, bool) {
	parts := bytes.Split(tok, []byte("/"))
	changed := false
	for i, p := range parts {
		if len(p) > 2 && (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
			v, err := strconv.ParseUint(string(p[2:]), 16, 64)
			if err != nil {
				return tok, false
			}
			parts[i] = []byte(strconv.FormatUint(v, 10))
			changed = true
		}
	}
	if !changed {
		return tok, false
	}
	return bytes.Join(parts, []byte("/")), true
}

// ruleWriteTo записывает правило в буфер через пробелы
func ruleWriteTo(buf *bytes.Buffer, r Rule) {
	for i, part := range r {
		if i > 0 {
			buf.WriteByte(' ')
		}
		buf.Write(part)
	}
}

type option int8

const (
	optionAppend option = iota
	optionDelete
	optionInsert
	optionFlush
	optionDeleteChain
)

type command struct {
	Option  option
	Chain   []byte
	RuleNum int
	Rule    Rule
}
