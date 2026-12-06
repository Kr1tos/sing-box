package main

import (
	std_bufio "bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	sHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func writeCapsule(writer io.Writer, capsuleType uint64, body []byte) error {
	capsule := appendVarint(nil, capsuleType)
	capsule = appendVarint(capsule, uint64(len(body)))
	_, err := writer.Write(append(capsule, body...))
	return err
}

// startConnectUDPBindServer accepts one bound UDP tunnel, echoes datagrams on
// the context they arrive on, resolves "localhost" and refuses other names.
func startConnectUDPBindServer(t *testing.T) (M.Socksaddr, <-chan string, <-chan error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()
	})
	assigns := make(chan string, 16)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := std_bufio.NewReader(conn)
		request, err := http.ReadRequest(reader)
		if err != nil {
			serverErr <- err
			return
		}
		if request.RequestURI != "/.well-known/masque/udp/%2A/%2A/" ||
			request.Header.Get("Upgrade") != "connect-udp" ||
			request.Header.Get("Capsule-Protocol") != "?1" ||
			request.Header.Get("Connect-UDP-Bind") != "?1" ||
			request.Header.Get("Connect-UDP-Bind-Hostnames") != "?1" {
			serverErr <- E.New("unexpected request: ", request.RequestURI)
			return
		}
		serverErr <- nil
		_, err = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n" +
			"Connect-UDP-Bind: ?1\r\nConnect-UDP-Bind-Hostnames: ?1\r\nProxy-Public-Address: \"192.0.2.1:4242\"\r\n\r\n"))
		if err != nil {
			return
		}
		for {
			capsuleType, err := readVarintErr(reader)
			if err != nil {
				return
			}
			length, err := readVarintErr(reader)
			if err != nil {
				return
			}
			body := make([]byte, length)
			_, err = io.ReadFull(reader, body)
			if err != nil {
				return
			}
			switch capsuleType {
			case 0x00:
				writeCapsule(conn, 0x00, body)
			case 0x11:
				contextID := []byte{body[0]}
				switch body[1] {
				case 0:
					assigns <- "uncompressed"
				case 4:
					assigns <- M.SocksaddrFrom(M.AddrFromIP(body[2:6]), binary.BigEndian.Uint16(body[6:8])).String()
				case 255:
					name := string(body[3 : 3+body[2]])
					assigns <- name
					if name != "localhost" {
						writeCapsule(conn, 0x1a3b0e01, append(contextID, 0x01))
						writeCapsule(conn, 0x13, contextID)
						continue
					}
					address := append(append(contextID, 4, 127, 0, 0, 1), body[3+body[2]:]...)
					writeCapsule(conn, 0x1a3b0e02, address)
				}
				writeCapsule(conn, 0x2a, []byte("unknown"))
				writeCapsule(conn, 0x12, contextID)
			}
		}
	}()
	return M.SocksaddrFromNet(listener.Addr()), assigns, serverErr
}

func readVarintErr(reader *std_bufio.Reader) (uint64, error) {
	value, _, err := sHTTP.ReadVarint(reader)
	return value, err
}

func TestHTTPOutboundConnectUDPBind(t *testing.T) {
	server, assigns, serverErr := startConnectUDPBindServer(t)
	client, err := sHTTP.NewClient(sHTTP.ClientOptions{
		Server:         server,
		Version:        1,
		ConnectUDPBind: true,
	})
	require.NoError(t, err)
	defer client.Close()
	netPacketConn, err := client.ListenPacket(context.Background(), M.Socksaddr{})
	require.NoError(t, err)
	defer netPacketConn.Close()
	packetConn := bufio.NewPacketConn(netPacketConn)
	require.NoError(t, <-serverErr)
	require.Equal(t, "192.0.2.1:4242", netPacketConn.LocalAddr().String())

	pingPong := func(destination M.Socksaddr, payload string) {
		require.NoError(t, packetConn.WritePacket(buf.As([]byte(payload)), destination))
		packetConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buffer := buf.New()
		defer buffer.Release()
		source, err := packetConn.ReadPacket(buffer)
		require.NoError(t, err)
		require.Equal(t, payload, string(buffer.Bytes()))
		require.Equal(t, destination, source)
	}
	address := M.ParseSocksaddrHostPort("127.0.0.1", testPort)
	name := M.ParseSocksaddrHostPort("localhost", testPort)
	pingPong(address, "first")
	require.Equal(t, "uncompressed", <-assigns)
	require.Equal(t, address.String(), <-assigns)
	pingPong(address, "second")
	pingPong(name, "name")
	require.Equal(t, "localhost", <-assigns)

	require.NoError(t, packetConn.WritePacket(buf.As([]byte("dropped")), M.ParseSocksaddrHostPort("refused.example", testPort)))
	require.Equal(t, "refused.example", <-assigns)
	pingPong(name, "after refusal")

	packetConn.SetReadDeadline(time.Now())
	_, err = packetConn.ReadPacket(buf.New())
	require.True(t, E.IsTimeout(err))
}
