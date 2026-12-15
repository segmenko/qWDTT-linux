package profile

import (
	"path"
	"sort"
	"strings"
)

// ExpandProfileMasks раскрывает маски (* ? [abc]) в именах профилей по
// полному списку имён (profiles/ + ro-profiles/, включая disabled и
// незагружаемые — матчинг идёт по именам файлов). Результат дедуплицирован,
// порядок — как у входных имён. Ссылки wdtt:// и qwdtt:// проходят как есть.
// Второй результат — валидные маски, не давшие ни одного совпадения;
// синтаксически битый паттерн трактуется как буквальное имя.
func ExpandProfileMasks(names []string) (expanded []string, unmatched []string) {
	all := ListAllProfileNames()
	seen := make(map[string]bool)
	add := func(n string) {
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		expanded = append(expanded, n)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "wdtt://") || strings.HasPrefix(n, "qwdtt://") {
			add(n)
			continue
		}
		if !strings.ContainsAny(n, "*?[") {
			add(n)
			continue
		}
		matched := false
		badPattern := false
		for _, p := range all {
			ok, err := path.Match(n, p)
			if err != nil {
				badPattern = true
				break
			}
			if ok {
				add(p)
				matched = true
			}
		}
		switch {
		case badPattern:
			add(n)
		case !matched:
			unmatched = append(unmatched, n)
		}
	}
	return expanded, unmatched
}

// NamesInGroup возвращает имена профилей группы (загружаемых; битые
// пропускаются) в алфавитном порядке.
func NamesInGroup(group string) []string {
	var names []string
	for _, name := range ListAllProfileNames() {
		prof, err := LoadProfile(name)
		if err != nil {
			continue
		}
		for _, g := range prof.Groups {
			if g == group {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	return names
}
