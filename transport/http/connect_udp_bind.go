package http

import (
	std_bufio "bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// Bound UDP proxying (draft-ietf-masque-connect-udp-listen) with host name
// registrations (draft-shkret-masque-bound-udp-ext).

const (
	capsuleTypeCompressionAssign = 0x11
	capsuleTypeCompressionAck    = 0x12
	capsuleTypeCompressionClose  = 0x13
	// Provisional values of draft-shkret-masque-bound-udp-ext.
	capsuleTypeContextError   = 0x1a3b0e01
	capsuleTypeContextAddress = 0x1a3b0e02

	bindIPVersionUncompressed = 0
	bindIPVersion4            = 4
	bindIPVersion6            = 6
	bindIPVersionHostname     = 255

	bindErrorDuplicateTarget = 0x06

	bindMaxControlCapsule = 1024
)

var connectUDPBindURL = url.URL{
	Path:    connectUDPPathPrefix + "*/*/",
	RawPath: connectUDPPathPrefix + "%2A/%2A/",
}

func (c *Client) listenPacketBind(ctx context.Context) (N.PacketConn, error) {
	var (
		hostnames     bool
		publicAddress M.Socksaddr
	)
	header := make(http.Header)
	header.Set("Connect-UDP-Bind", "?1")
	header.Set("Connect-UDP-Bind-Hostnames", "?1")
	requestURL := connectUDPBindURL
	conn, stream, err := c.openTunnel(ctx, tunnelRequest{
		protocol:    connectUDPProtocol,
		url:         &requestURL,
		destination: c.server,
		header:      header,
		checkResponse: func(response *http.Response) error {
			if !structuredTrue(response.Header.Get("Connect-UDP-Bind")) {
				return E.New("connect-udp-bind: not supported by server")
			}
			hostnames = structuredTrue(response.Header.Get("Connect-UDP-Bind-Hostnames"))
			publicAddress = parsePublicAddress(response.Header.Get("Proxy-Public-Address"))
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	if stream != nil {
		return newBindPacketConn(stream, stream, hostnames, publicAddress), nil
	}
	if !publicAddress.IsValid() {
		publicAddress = M.SocksaddrFromNet(conn.LocalAddr())
	}
	return newBindPacketConn(conn, nil, hostnames, publicAddress), nil
}

func structuredTrue(value string) bool {
	item, _, _ := strings.Cut(value, ";")
	return strings.TrimSpace(item) == "?1"
}

func parsePublicAddress(value string) M.Socksaddr {
	item, _, _ := strings.Cut(value, ",")
	item, _, _ = strings.Cut(item, ";")
	addrPort, err := netip.ParseAddrPort(strings.Trim(strings.TrimSpace(item), "\""))
	if err != nil {
		return M.Socksaddr{}
	}
	return M.SocksaddrFromNetIP(addrPort).Unwrap()
}

type bindContext struct {
	id        uint64
	target    M.Socksaddr
	address   M.Socksaddr
	errorCode uint64
	hasError  bool
	acked     bool
	closed    bool
}

type bindPacket struct {
	buffer *buf.Buffer
	source M.Socksaddr
}

type bindPacketConn struct {
	stream        io.ReadWriteCloser
	datagrams     DatagramStream
	reader        *std_bufio.Reader
	hostnames     bool
	publicAddress M.Socksaddr

	access       sync.Mutex
	nextID       uint64
	uncompressed uint64
	assigned     bool
	targets      map[M.Socksaddr]*bindContext
	contexts     map[uint64]*bindContext

	packets      chan bindPacket
	readDeadline pipe.Deadline
	ctx          context.Context
	cancel       context.CancelFunc
	closeOnce    sync.Once
	waitGroup    sync.WaitGroup
	err          error
}

func newBindPacketConn(stream io.ReadWriteCloser, datagrams DatagramStream, hostnames bool, publicAddress M.Socksaddr) *bindPacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &bindPacketConn{
		stream:        stream,
		datagrams:     datagrams,
		reader:        std_bufio.NewReader(stream),
		hostnames:     hostnames,
		publicAddress: publicAddress,
		nextID:        2,
		targets:       make(map[M.Socksaddr]*bindContext),
		contexts:      make(map[uint64]*bindContext),
		packets:       make(chan bindPacket, 64),
		readDeadline:  pipe.MakeDeadline(),
		ctx:           ctx,
		cancel:        cancel,
	}
	// The uncompressed context carries datagrams to an address until its own
	// context is acknowledged, and datagrams from senders without a context.
	c.uncompressed = c.allocateID()
	c.contexts[c.uncompressed] = &bindContext{id: c.uncompressed}
	c.waitGroup.Add(1)
	go c.loopCapsule()
	if datagrams != nil {
		c.waitGroup.Add(1)
		go c.loopDatagram()
	}
	return c
}

func (c *bindPacketConn) allocateID() uint64 {
	id := c.nextID
	c.nextID += 2
	return id
}

func (c *bindPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	destination = destination.Unwrap()
	if destination.IsDomain() {
		if !c.hostnames {
			return E.New("connect-udp-bind: server does not resolve host names: ", destination)
		}
		if len(destination.Fqdn) > 253 {
			return E.New("connect-udp-bind: host name too long: ", destination)
		}
	} else if !destination.IsIP() {
		return E.New("connect-udp-bind: invalid destination: ", destination)
	}
	c.access.Lock()
	var capsules []byte
	if !c.assigned {
		capsules = appendUncompressedAssignCapsule(capsules, c.uncompressed)
		c.assigned = true
	}
	target := c.targets[destination]
	if target == nil {
		target = &bindContext{id: c.allocateID(), target: destination}
		c.targets[destination] = target
		c.contexts[target.id] = target
		capsules = appendAssignCapsule(capsules, target.id, destination)
	}
	if target.closed {
		c.access.Unlock()
		return nil
	}
	contextID := target.id
	var address M.Socksaddr
	if !target.acked && destination.IsIP() && c.uncompressed != 0 {
		contextID = c.uncompressed
		address = destination
	}
	if c.datagrams != nil && capsules == nil && c.contexts[contextID].acked {
		c.access.Unlock()
		datagram := appendBindDatagram(nil, contextID, address, buffer.Bytes())
		err := c.datagrams.SendDatagram(datagram)
		if !errors.Is(err, ErrDatagramUnsupported) {
			return err
		}
		c.access.Lock()
	}
	capsules = appendDatagramCapsule(capsules, contextID, address, buffer.Bytes())
	_, err := c.stream.Write(capsules)
	c.access.Unlock()
	return err
}

func (c *bindPacketConn) loopCapsule() {
	defer c.waitGroup.Done()
	for {
		err := c.readCapsule()
		if err != nil {
			c.closeWithError(err)
			return
		}
	}
}

func (c *bindPacketConn) readCapsule() error {
	capsuleType, _, err := ReadVarint(c.reader)
	if err != nil {
		return err
	}
	length, _, err := ReadVarint(c.reader)
	if err != nil {
		return err
	}
	if length > MaxCapsuleLength {
		return E.New("capsule too large: ", length)
	}
	switch capsuleType {
	case CapsuleTypeDatagram:
		buffer := buf.NewSize(int(length))
		_, err = buffer.ReadFullFrom(c.reader, int(length))
		if err != nil {
			buffer.Release()
			return err
		}
		return c.handleDatagram(buffer)
	case capsuleTypeCompressionAssign, capsuleTypeCompressionAck, capsuleTypeCompressionClose,
		capsuleTypeContextError, capsuleTypeContextAddress:
		if length > bindMaxControlCapsule {
			return E.New("capsule too large: ", length)
		}
		body := make([]byte, length)
		_, err = io.ReadFull(c.reader, body)
		if err != nil {
			return err
		}
		return c.handleControl(capsuleType, body)
	default:
		_, err = c.reader.Discard(int(length))
		return err
	}
}

func (c *bindPacketConn) loopDatagram() {
	defer c.waitGroup.Done()
	for {
		datagram, err := c.datagrams.ReceiveDatagram(c.ctx)
		if err != nil {
			c.closeWithError(err)
			return
		}
		buffer := buf.NewSize(len(datagram))
		buffer.Write(datagram)
		err = c.handleDatagram(buffer)
		if err != nil {
			c.closeWithError(err)
			return
		}
	}
}

func (c *bindPacketConn) handleDatagram(buffer *buf.Buffer) error {
	contextID, contextLength, valid := DecodeVarint(buffer.Bytes())
	if !valid {
		buffer.Release()
		return E.New("malformed datagram capsule")
	}
	buffer.Advance(contextLength)
	c.access.Lock()
	var source M.Socksaddr
	if contextID == c.uncompressed {
		var addressLength int
		source, addressLength = decodeBindAddress(buffer.Bytes())
		if addressLength > 0 {
			buffer.Advance(addressLength)
		}
	} else if target := c.contexts[contextID]; target != nil {
		source = target.target
	}
	c.access.Unlock()
	if !source.IsValid() {
		buffer.Release()
		return nil
	}
	select {
	case c.packets <- bindPacket{buffer, source}:
		return nil
	case <-c.ctx.Done():
		buffer.Release()
		return c.ctx.Err()
	}
}

func (c *bindPacketConn) handleControl(capsuleType uint64, body []byte) error {
	contextID, contextLength, valid := DecodeVarint(body)
	if !valid {
		return E.New("malformed capsule: ", capsuleType)
	}
	body = body[contextLength:]
	c.access.Lock()
	defer c.access.Unlock()
	target := c.contexts[contextID]
	switch capsuleType {
	case capsuleTypeCompressionAssign:
		return c.handleAssign(contextID, body)
	case capsuleTypeCompressionAck:
		if target != nil {
			target.acked = true
		}
	case capsuleTypeCompressionClose:
		if target == nil {
			return nil
		}
		delete(c.contexts, contextID)
		target.closed = true
		if contextID == c.uncompressed {
			c.uncompressed = 0
		}
		if target.hasError && target.errorCode == bindErrorDuplicateTarget && target.address.IsValid() {
			// The name resolved to an address another context already reaches.
			for _, other := range c.contexts {
				if other.target == target.address || other.address == target.address {
					c.targets[target.target] = other
					break
				}
			}
		}
	case capsuleTypeContextError:
		errorCode, _, valid := DecodeVarint(body)
		if valid && target != nil {
			target.errorCode = errorCode
			target.hasError = true
		}
	case capsuleTypeContextAddress:
		address, addressLength := decodeBindAddress(body)
		if addressLength > 0 && target != nil {
			target.address = address
		}
	}
	return nil
}

func (c *bindPacketConn) handleAssign(contextID uint64, body []byte) error {
	if contextID%2 == 0 {
		return E.New("connect-udp-bind: server assigned client context ID ", contextID)
	}
	address, addressLength := decodeBindAddress(body)
	if addressLength == 0 || addressLength != len(body) || c.contexts[contextID] != nil {
		_, err := c.stream.Write(appendIDCapsule(nil, capsuleTypeCompressionClose, contextID))
		return err
	}
	assigned := &bindContext{id: contextID, target: address, acked: true}
	c.contexts[contextID] = assigned
	if existing := c.targets[address]; existing == nil || existing.closed {
		c.targets[address] = assigned
	}
	_, err := c.stream.Write(appendIDCapsule(nil, capsuleTypeCompressionAck, contextID))
	return err
}

func (c *bindPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	for {
		select {
		case packet := <-c.packets:
			if packet.buffer.Len() > buffer.FreeLen() {
				packet.buffer.Release()
				continue
			}
			buffer.Write(packet.buffer.Bytes())
			packet.buffer.Release()
			return packet.source, nil
		case <-c.ctx.Done():
			return M.Socksaddr{}, c.err
		case <-c.readDeadline.Wait():
			return M.Socksaddr{}, os.ErrDeadlineExceeded
		}
	}
}

func (c *bindPacketConn) closeWithError(err error) {
	c.closeOnce.Do(func() {
		c.err = err
		c.cancel()
		c.stream.Close()
		go func() {
			c.waitGroup.Wait()
			for {
				select {
				case packet := <-c.packets:
					packet.buffer.Release()
				default:
					return
				}
			}
		}()
	})
}

func (c *bindPacketConn) Close() error {
	c.closeWithError(net.ErrClosed)
	return nil
}

func (c *bindPacketConn) LocalAddr() net.Addr {
	return c.publicAddress
}

func (c *bindPacketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *bindPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *bindPacketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *bindPacketConn) Upstream() any {
	return c.stream
}

var _ N.PacketConn = (*bindPacketConn)(nil)

func appendVarint(b []byte, value uint64) []byte {
	var varint [8]byte
	return append(b, varint[:PutVarint(varint[:], value)]...)
}

func appendCapsuleHeader(b []byte, capsuleType uint64, length int) []byte {
	return appendVarint(appendVarint(b, capsuleType), uint64(length))
}

func appendBindAddress(b []byte, address M.Socksaddr) []byte {
	if address.Addr.Is4() {
		b = append(b, bindIPVersion4)
	} else {
		b = append(b, bindIPVersion6)
	}
	b = append(b, address.Addr.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, address.Port)
}

func bindAddressLength(address M.Socksaddr) int {
	if address.Addr.Is4() {
		return 1 + 4 + 2
	}
	return 1 + 16 + 2
}

func decodeBindAddress(b []byte) (M.Socksaddr, int) {
	if len(b) == 0 {
		return M.Socksaddr{}, 0
	}
	var addressLength int
	switch b[0] {
	case bindIPVersion4:
		addressLength = 4
	case bindIPVersion6:
		addressLength = 16
	default:
		return M.Socksaddr{}, 0
	}
	if len(b) < 1+addressLength+2 {
		return M.Socksaddr{}, 0
	}
	addr, _ := netip.AddrFromSlice(b[1 : 1+addressLength])
	port := binary.BigEndian.Uint16(b[1+addressLength:])
	return M.Socksaddr{Addr: addr, Port: port}.Unwrap(), 1 + addressLength + 2
}

func appendAssignCapsule(b []byte, contextID uint64, target M.Socksaddr) []byte {
	if target.IsDomain() {
		b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, VarintLen(contextID)+1+1+len(target.Fqdn)+2)
		b = appendVarint(b, contextID)
		b = append(b, bindIPVersionHostname, byte(len(target.Fqdn)))
		b = append(b, target.Fqdn...)
		return binary.BigEndian.AppendUint16(b, target.Port)
	}
	b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, VarintLen(contextID)+bindAddressLength(target))
	b = appendVarint(b, contextID)
	return appendBindAddress(b, target)
}

func appendUncompressedAssignCapsule(b []byte, contextID uint64) []byte {
	b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, VarintLen(contextID)+1)
	b = appendVarint(b, contextID)
	return append(b, bindIPVersionUncompressed)
}

func appendIDCapsule(b []byte, capsuleType uint64, contextID uint64) []byte {
	b = appendCapsuleHeader(b, capsuleType, VarintLen(contextID))
	return appendVarint(b, contextID)
}

func appendBindDatagram(b []byte, contextID uint64, address M.Socksaddr, payload []byte) []byte {
	b = appendVarint(b, contextID)
	if address.IsValid() {
		b = appendBindAddress(b, address)
	}
	return append(b, payload...)
}

func appendDatagramCapsule(b []byte, contextID uint64, address M.Socksaddr, payload []byte) []byte {
	length := VarintLen(contextID) + len(payload)
	if address.IsValid() {
		length += bindAddressLength(address)
	}
	b = appendCapsuleHeader(b, CapsuleTypeDatagram, length)
	return appendBindDatagram(b, contextID, address, payload)
}
