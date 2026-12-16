package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

type socksTarget struct {
	atyp byte
	addr []byte
	port uint16
}

func (p endpoint) socksTarget(ctx context.Context, target string) (socksTarget, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return socksTarget{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return socksTarget{}, errors.New("expected a port from 1 to 65535")
	}
	s := socksTarget{port: uint16(port)}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			s.atyp, s.addr = 1, ip.AsSlice()
		} else {
			addr := ip.As16()
			s.atyp, s.addr = 4, addr[:]
		}
		return s, nil
	}
	if host == "" || len(host) > 255 {
		return socksTarget{}, errors.New("invalid SOCKS5 target hostname")
	}
	if p.protocol == "socks5h" {
		s.atyp = 3
		s.addr = append([]byte{byte(len(host))}, host...)
		return s, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return socksTarget{}, fmt.Errorf("resolve target for SOCKS5: %w", err)
	}
	if len(ips) == 0 {
		return socksTarget{}, errors.New("resolve target for SOCKS5: no addresses")
	}
	ip := ips[0].Unmap()
	if ip.Is4() {
		s.atyp, s.addr = 1, ip.AsSlice()
	} else {
		addr := ip.As16()
		s.atyp, s.addr = 4, addr[:]
	}
	return s, nil
}

func (p endpoint) socksConnect(ctx context.Context, target string) (tunnel, error) {
	dst, err := p.socksTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	addresses, err := resolveProxyAddresses(ctx, p.addr)
	if err != nil {
		return nil, err
	}
	raw, err := raceAddresses(ctx, addresses, tcp, func(conn *net.TCPConn) { conn.Close() })
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	err = p.socksHandshake(raw, dst)
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return raw, nil
}

func (p endpoint) socksHandshake(conn net.Conn, dst socksTarget) error {
	plain, err := p.credentialBytes(true, true)
	if err != nil {
		return err
	}
	if plain != nil {
		defer clear(plain)
	}
	methods := []byte{0x00}
	if len(plain) > 0 {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{5, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	var selected [2]byte
	if _, err := io.ReadFull(conn, selected[:]); err != nil {
		return fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	if selected[0] != 5 {
		return errors.New("invalid SOCKS5 proxy response")
	}
	switch selected[1] {
	case 0x00:
	case 0x02:
		if len(plain) == 0 {
			return errors.New("SOCKS5 proxy requires a username and password, run ssh-ferry auth set or set PROXY_AUTH for this proxy")
		}
		if err := socksAuth(conn, plain); err != nil {
			return err
		}
	case 0xff:
		if len(plain) == 0 {
			return errors.New("SOCKS5 proxy requires a username and password, run ssh-ferry auth set or set PROXY_AUTH for this proxy")
		}
		return errors.New("SOCKS5 proxy rejected all offered authentication methods")
	default:
		return fmt.Errorf("SOCKS5 proxy selected unsupported authentication method 0x%02x", selected[1])
	}
	request := make([]byte, 0, 7+len(dst.addr))
	request = append(request, 5, 1, 0, dst.atyp)
	request = append(request, dst.addr...)
	request = append(request, byte(dst.port>>8), byte(dst.port))
	if _, err := conn.Write(request); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT: %w", err)
	}
	return readSocksReply(conn)
}

func socksAuth(conn net.Conn, plain []byte) error {
	user, pass, ok := bytes.Cut(plain, []byte(":"))
	if !ok || len(user) == 0 || len(pass) == 0 || len(user) > 255 || len(pass) > 255 {
		return errors.New("SOCKS5 username and password must each be 1-255 bytes")
	}
	request := make([]byte, 0, 3+len(user)+len(pass))
	request = append(request, 1, byte(len(user)))
	request = append(request, user...)
	request = append(request, byte(len(pass)))
	request = append(request, pass...)
	if _, err := conn.Write(request); err != nil {
		return fmt.Errorf("SOCKS5 authentication: %w", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("SOCKS5 authentication: %w", err)
	}
	if reply[0] != 1 {
		return errors.New("invalid SOCKS5 authentication response")
	}
	if reply[1] != 0 {
		return errors.New("SOCKS5 authentication failed, check proxy credentials")
	}
	return nil
}

func readSocksReply(conn net.Conn) error {
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT: %w", err)
	}
	if head[0] != 5 || head[2] != 0 {
		return errors.New("invalid SOCKS5 proxy response")
	}
	if head[1] != 0 {
		return socksReplyError(head[1])
	}
	var addrLen int
	switch head[3] {
	case 1:
		addrLen = 4
	case 4:
		addrLen = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return fmt.Errorf("SOCKS5 CONNECT: %w", err)
		}
		addrLen = int(length[0])
	default:
		return errors.New("invalid SOCKS5 address type")
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT: %w", err)
	}
	return nil
}

func socksReplyError(code byte) error {
	message := "general failure"
	switch code {
	case 2:
		message = "connection not allowed by ruleset"
	case 3:
		message = "network unreachable"
	case 4:
		message = "host unreachable"
	case 5:
		message = "connection refused"
	case 6:
		message = "TTL expired"
	case 7:
		message = "command not supported"
	case 8:
		message = "address type not supported"
	}
	return fmt.Errorf("SOCKS5 proxy: %s", message)
}
