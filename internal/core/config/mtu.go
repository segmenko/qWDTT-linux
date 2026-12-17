package config

import (
	"fmt"
	"strings"
)

// overrideWGMTU применяет пользовательский override MTU к WireGuard-конфигу
// на стороне родителя: заменяет строку MTU в секции [Interface] либо
// вставляет её сразу после заголовка секции. Вызывается только при
// cfg.MTU > 0; при mtu <= 0 conf возвращается без изменений (авто-режим:
// MTU сервера из конфига, fallback 1280 вставляет child).
// Применяется адаптером через netlink.LinkSetMTU при разборе конфига.
func overrideWGMTU(conf string, mtu int) string {
	if mtu <= 0 {
		return conf
	}
	lines := strings.Split(conf, "\n")
	inInterface := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inInterface = trimmed == "[Interface]"
			if inInterface {
				continue
			}
		}
		if !inInterface {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "MTU"))
		if strings.HasPrefix(trimmed, "MTU") && strings.HasPrefix(rest, "=") {
			lines[i] = fmt.Sprintf("MTU = %d", mtu)
			return strings.Join(lines, "\n")
		}
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "[Interface]" {
			out := make([]string, 0, len(lines)+1)
			out = append(out, lines[:i+1]...)
			out = append(out, fmt.Sprintf("MTU = %d", mtu))
			out = append(out, lines[i+1:]...)
			return strings.Join(out, "\n")
		}
	}
	return fmt.Sprintf("MTU = %d\n%s", mtu, conf)
}
