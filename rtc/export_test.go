package rtc

import "net"

// SetWrap has Update put w between each socket it binds from now on and
// the network, as a host firewall sits.
func (ss *Sockets) SetWrap(w func(net.PacketConn) net.PacketConn) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.wrap = w
}
