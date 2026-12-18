//go:build entware

package constant

const (
	AppConfigDir = "/opt/etc/magitrickle"
	AppShareDir  = "/opt/usr/share/magitrickle"
	AppStateDir  = "/opt/var/lib/magitrickle"
	// дамп в tmp: флешку роутера не изнашивать (слово владельца
	// 18.12.2026: диагностика не должна писать на /opt)
	StackDumpPath = "/tmp/magitrickle-stacks.txt"
	PIDPath       = "/opt/var/run/magitrickle.pid"
	SockPath      = "/opt/var/run/magitrickle.sock"
	PasswdFile    = "/opt/etc/passwd"
	ShadowFile    = "/opt/etc/shadow"
)
