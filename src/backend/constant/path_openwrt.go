//go:build openwrt

package constant

const (
	AppConfigDir  = "/etc/magitrickle"
	AppShareDir   = "/usr/share/magitrickle"
	AppStateDir   = "/etc/magitrickle/state"
	StackDumpPath = "/tmp/magitrickle-stacks.txt"
	PIDPath       = "/var/run/magitrickle.pid"
	SockPath      = "/var/run/magitrickle.sock"
	PasswdFile    = "/etc/passwd"
	ShadowFile    = "/etc/shadow"
)
