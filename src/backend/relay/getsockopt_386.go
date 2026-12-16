//go:build linux && 386

package relay

import (
	"syscall"
	"unsafe"
)

// socketcallGetsockopt - номер socketcall-вызова getsockopt (386:
// системные вызовы сети идут через socketcall(102, номер, аргументы)).
const socketcallGetsockopt = 15

// getsockoptOrigDst - getsockopt(SOL_IP, SO_ORIGINAL_DST) на 386:
// через socketcall, прямого SYS_GETSOCKOPT в нумерации 386 нет.
// socketcall(2) принимает УКАЗАТЕЛЬ на массив аргументов, а не инлайн:
// инлайн-передача читала массив с адреса, равного fd, и каждый вызов
// падал EFAULT bad address - relay закрывал все перехваченные
// соединения (живой прогон owrt 24.10 i686, 16.12.2026).
func getsockoptOrigDst(fd int, sa unsafe.Pointer, size *uintptr) error {
	args := [5]uintptr{uintptr(fd), solIP, soOriginalDst, uintptr(sa), uintptr(unsafe.Pointer(size))}
	_, _, e := syscall.Syscall(syscall.SYS_SOCKETCALL, socketcallGetsockopt, uintptr(unsafe.Pointer(&args)), 0)
	// e != 0, а не return e: Errno(0) в error-интерфейсе - НЕ nil
	// (см. getsockopt_linux.go).
	if e != 0 {
		return e
	}
	return nil
}