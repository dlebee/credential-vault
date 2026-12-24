// Package nat is the internet connection of the throwaway browser's VM: a
// router inside this process. The guest gets one address, and what it opens
// is opened again from here as ordinary connections.
//
// This PC itself is out of its reach: its own addresses, loopback and the
// addresses of one link are refused, so a web page cannot touch a program that
// listens here.
package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	router = [4]byte{192, 168, 127, 1}
	guest  = [4]byte{192, 168, 127, 2}
	// GuestMAC is the address the guest's card must have.
	GuestMAC  = [6]byte{0x02, 0xcf, 0, 0, 0, 2}
	routerMAC = [6]byte{0x02, 0xcf, 0, 0, 0, 1}
)

const (
	frameMax = 1514
	maxUDP   = 256 // at a time
	idleUDP  = time.Minute
)

// Net is the router.
type Net struct {
	s    *stack.Stack
	link *channel.Endpoint
	give func([]byte)
	in   chan []byte
	ctx  context.Context
	stop context.CancelFunc
	udp  chan struct{}

	// Dial and Lookup reach the world; tests replace them.
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)
}

// New starts a router. give gets the frames for the guest.
func New(give func([]byte)) (*Net, error) {
	n := &Net{give: give, in: make(chan []byte, 1024), udp: make(chan struct{}, maxUDP), link: channel.New(1024, frameMax, tcpip.LinkAddress(routerMAC[:])),
		Dial: (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		Lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
		}}
	n.ctx, n.stop = context.WithCancel(context.Background())
	n.s = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	fail := func(e tcpip.Error) (*Net, error) { n.Close(); return nil, errors.New("nat: " + e.String()) }
	if e := n.s.CreateNIC(1, ethernet.New(n.link)); e != nil {
		return fail(e)
	}
	if e := n.s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4(router), 24)}, stack.AddressProperties{}); e != nil {
		return fail(e)
	}
	// Answer for every address the guest calls.
	if e := n.s.SetPromiscuousMode(1, true); e != nil {
		return fail(e)
	}
	if e := n.s.SetSpoofing(1, true); e != nil {
		return fail(e)
	}
	n.s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	sack := tcpip.TCPSACKEnabled(true)
	n.s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	n.s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(n.s, 0, 512, n.tcp).HandlePacket)
	n.s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(n.s, n.udpOpen).HandlePacket)
	go n.inward()
	go func() {
		for {
			p := n.link.ReadContext(n.ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			n.give(append([]byte(nil), v.AsSlice()...))
			v.Release()
			p.DecRef()
		}
	}()
	return n, nil
}

// Close ends every connection.
func (n *Net) Close() {
	n.stop()
	n.link.Close()
	n.s.Close()
}

// Take is given each frame the guest sends. It never waits.
func (n *Net) Take(frame []byte) {
	select {
	case n.in <- frame:
	default:
	}
}

func (n *Net) inward() {
	for {
		select {
		case <-n.ctx.Done():
			return
		case f := <-n.in:
			if r := dhcp(f); r != nil {
				n.give(r)
				continue
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(f)})
			n.link.InjectInbound(0, p)
			p.DecRef()
		}
	}
}

// allowed says whether the guest may talk to a.
func allowed(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() || a.As4()[0] == 0 || a.As4()[0] >= 240 || netip.PrefixFrom(netip.AddrFrom4(router), 24).Contains(a) {
		return false
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, o := range own {
		if p, err := netip.ParsePrefix(o.String()); err == nil && p.Addr().Unmap() == a {
			return false
		}
	}
	return true
}

func target(id stack.TransportEndpointID) netip.AddrPort {
	return id.Local
}

func (n *Net) tcp(r *tcp.ForwarderRequest) { // on a goroutine of its own
	to := target(r.ID())
	if !allowed(to.Addr()) {
		r.Complete(true)
		return
	}
	out, err := n.Dial(n.ctx, "tcp4", to.String())
	if err != nil {
		r.Complete(true)
		return
	}
	defer out.Close()
	var wq waiter.Queue
	ep, e := r.CreateEndpoint(&wq)
	r.Complete(e != nil)
	if e != nil {
		return
	}
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()
	stop := context.AfterFunc(n.ctx, func() { _, _ = in.Close(), out.Close() })
	defer stop()
	var wg sync.WaitGroup
	pass := func(to, from net.Conn) {
		_, err := io.Copy(to, from)
		if c, ok := to.(interface{ CloseWrite() error }); ok && err == nil {
			_ = c.CloseWrite() // this way is done; the other may go on
			return
		}
		_, _ = to.Close(), from.Close()
	}
	wg.Go(func() { pass(out, in) })
	wg.Go(func() { pass(in, out) })
	wg.Wait()
}

func (n *Net) udpOpen(r *udp.ForwarderRequest) bool {
	to := target(r.ID())
	dns := to == netip.AddrPortFrom(netip.AddrFrom4(router), 53)
	if !dns && !allowed(to.Addr()) {
		return true
	}
	select {
	case n.udp <- struct{}{}:
	default:
		return true
	}
	var wq waiter.Queue
	ep, e := r.CreateEndpoint(&wq)
	if e != nil {
		<-n.udp
		return true
	}
	in := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer func() { <-n.udp }()
		defer in.Close()
		stop := context.AfterFunc(n.ctx, func() { _ = in.Close() })
		defer stop()
		if dns {
			n.names(in)
			return
		}
		out, err := n.Dial(n.ctx, "udp4", to.String())
		if err != nil {
			return
		}
		defer out.Close()
		pass := func(to, from net.Conn) {
			defer func() { _, _ = to.Close(), from.Close() }()
			b := make([]byte, 64<<10)
			for {
				_ = from.SetReadDeadline(time.Now().Add(idleUDP))
				k, err := from.Read(b)
				if err != nil {
					return
				}
				if _, err := to.Write(b[:k]); err != nil {
					return
				}
			}
		}
		go pass(in, out)
		pass(out, in)
	}()
	return true
}

// names answers name lookups with what Windows finds.
func (n *Net) names(c net.Conn) {
	b := make([]byte, 1500)
	for {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		k, err := c.Read(b)
		if err != nil {
			return
		}
		if r := n.answer(append([]byte(nil), b[:k]...)); r != nil {
			_, _ = c.Write(r)
		}
	}
}

func (n *Net) answer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	one, err := p.Question()
	if err != nil {
		return nil
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true},
		Questions: []dnsmessage.Question{one}}
	if one.Type == dnsmessage.TypeA && one.Class == dnsmessage.ClassINET {
		ctx, stop := context.WithTimeout(n.ctx, 8*time.Second)
		as, err := n.Lookup(ctx, one.Name.String())
		stop()
		var none *net.DNSError
		if errors.As(err, &none) && none.IsNotFound {
			m.RCode = dnsmessage.RCodeNameError
		} else if err != nil {
			m.RCode = dnsmessage.RCodeServerFailure
		}
		for i, a := range as {
			if a = a.Unmap(); a.Is4() && i < 16 {
				m.Answers = append(m.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: one.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
					Body:   &dnsmessage.AResource{A: a.As4()}})
			}
		}
	}
	r, _ := m.Pack()
	return r
}

// dhcp answers a frame that asks for an address; nil when f does not.
func dhcp(f []byte) []byte {
	be := binary.BigEndian
	const ip, bootp = 14, 14 + 20 + 8
	if len(f) < bootp+244 || be.Uint16(f[12:]) != 0x0800 || f[ip] != 0x45 || f[ip+9] != 17 || be.Uint16(f[ip+22:]) != 67 ||
		f[bootp] != 1 || be.Uint32(f[bootp+236:]) != 0x63825363 {
		return nil
	}
	kind := byte(0)
	for o := f[bootp+240:]; len(o) > 2 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		if o[0] == 53 && o[1] == 1 {
			kind = o[2]
		}
		if len(o) < 2+int(o[1]) {
			break
		}
		o = o[2+int(o[1]):]
	}
	reply := map[byte]byte{1: 2, 3: 5}[kind] // discover: offer, request: yes
	if reply == 0 {
		return nil
	}
	b := make([]byte, 240)
	b[0], b[1], b[2] = 2, 1, 6
	copy(b[4:], f[bootp+4:bootp+8]) // its number
	copy(b[16:], guest[:])
	copy(b[20:], router[:])
	copy(b[28:], f[bootp+28:bootp+44])
	be.PutUint32(b[236:], 0x63825363)
	b = append(b, 53, 1, reply, 54, 4)
	b = append(b, router[:]...)
	b = append(b, 51, 4, 0, 1, 0x51, 0x80, 1, 4, 255, 255, 255, 0, 3, 4)
	b = append(b, router[:]...)
	b = append(append(b, 6, 4), router[:]...)
	b = append(b, 255)

	out := make([]byte, bootp, bootp+len(b))
	copy(out, []byte{255, 255, 255, 255, 255, 255})
	copy(out[6:], routerMAC[:])
	be.PutUint16(out[12:], 0x0800)
	h := out[ip:]
	h[0], h[8], h[9] = 0x45, 64, 17
	be.PutUint16(h[2:], uint16(28+len(b)))
	copy(h[12:], router[:])
	copy(h[16:], []byte{255, 255, 255, 255})
	sum := uint32(0)
	for i := 0; i < 20; i += 2 {
		sum += uint32(be.Uint16(h[i:]))
	}
	be.PutUint16(h[10:], ^uint16(sum+sum>>16))
	be.PutUint16(h[20:], 67)
	be.PutUint16(h[22:], 68)
	be.PutUint16(h[24:], uint16(8+len(b)))
	return append(out, b...)
}
