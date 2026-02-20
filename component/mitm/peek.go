package mitm

import (
	"encoding/binary"
	"net"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/sniffer"
)

func LooksLikeTLSClientHello(conn *N.BufferedConn) bool {
	if conn == nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	b, err := conn.Peek(3)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || len(b) < 3 {
		return false
	}
	// TLS record type 0x16 handshake, version 0x03.xx
	return b[0] == 0x16 && b[1] == 0x03
}

func PeekTLSServerName(conn *N.BufferedConn) (string, bool) {
	if conn == nil {
		return "", false
	}
	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	header, err := conn.Peek(5)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		if _, ok := err.(*net.OpError); ok {
			_ = conn.Close()
		}
		return "", false
	}
	if len(header) < 5 {
		return "", false
	}
	if header[0] != 0x16 || header[1] != 0x03 {
		return "", false
	}
	recordLen := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLen <= 0 {
		return "", false
	}
	total := 5 + recordLen

	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	b, err := conn.Peek(total)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return "", false
	}
	host, err := sniffer.SniffTLS(b)
	if err != nil || host == nil || *host == "" {
		return "", false
	}
	return *host, true
}
