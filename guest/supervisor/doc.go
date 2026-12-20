// Package supervisor runs a vault's plugin daemons.
//
// The vault agent starts one supervisor for the unlocked vault. The
// supervisor starts each daemon, restarts it if it exits, and stops all of
// them on shutdown. Each daemon listens on the control and channel sockets
// named in its environment; the supervisor chooses those paths and connects
// to the control socket. It does not speak the app's vsock framing; the
// agent accepts those connections and calls [Supervisor.ControlSocket] and
// [Supervisor.ChannelSocket] to reach a daemon.
package supervisor
