package stackdump

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// WriteFile - стеки всех горутин в файл. Stderr на Entware init-скрипт
// режет (> /dev/null), лог - единственное место, где клин можно
// рассмотреть после того, как он случился; прод-Кинетик 18-19.12.2026.
// Файл перезаписывается: нужен последний клин, а не история.
func WriteFile(path, reason string) (string, error) {
	if path == "" {
		path = filepath.Join(os.TempDir(), "magitrickle-stacks.txt")
	}
	buf := make([]byte, 8<<20)
	n := runtime.Stack(buf, true)
	header := fmt.Sprintf("=== %s goroutine dump: %s\n", time.Now().Format(time.RFC3339Nano), reason)
	data := append([]byte(header), buf[:n]...)
	if err := os.WriteFile(path, data, 0644); err != nil {
		// путь недоступен (нет /opt/var/log на стоковом OpenWrt) -
		// дамп важнее места: падаем в tmp
		fallback := filepath.Join(os.TempDir(), "magitrickle-stacks.txt")
		if fallback == path {
			return "", err
		}
		if err2 := os.WriteFile(fallback, data, 0644); err2 != nil {
			return "", err
		}
		return fallback, nil
	}
	return path, nil
}
