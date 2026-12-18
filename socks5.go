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
	"time"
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

func (p endpoint) socksConnect(ctx context.Context, target string, logger traceLogger) (tunnel, error) {
	dst, err := p.socksTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	targetMode := "ip"
	if p.protocol == "socks5h" && dst.atyp == 3 {
		targetMode = "remote_domain"
	} else if p.protocol == "socks5" && (dst.atyp == 1 || dst.atyp == 4) {
		targetMode = "local_resolved"
	}
	addresses, err := resolveProxyAddresses(ctx, p.addr)
	if err != nil {
		return nil, err
	}
	logger.logf(2, "proxy dns addr=%s candidates=%v", p.addr, addresses)
	raw, err := raceAddressesTrace(ctx, p.protocol, logger, addresses, tcp, func(conn *net.TCPConn) { conn.Close() })
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 proxy dial (%s): %w", p.addr, err)
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	hsStart := time.Now()
	method, stage, err := p.socksHandshake(raw, dst, target)
	if !stop() {
		if stage == "connect_target" {
			err = fmt.Errorf("SOCKS5 CONNECT via %s to target %s timed out: %w", p.addr, target, ctx.Err())
		} else {
			err = fmt.Errorf("SOCKS5 proxy handshake (%s) timed out: %w", p.addr, ctx.Err())
		}
	}
	if err != nil {
		logger.logf(2, "socks5 stage=%s target_mode=%s elapsed=%s err=%v", stage, targetMode, time.Since(hsStart).Round(time.Microsecond), err)
		raw.Close()
		return nil, err
	}
	logger.logf(2, "socks5 target_mode=%s auth_method=0x%02x elapsed=%s", targetMode, method, time.Since(hsStart).Round(time.Microsecond))
	return raw, nil
}

func (p endpoint) socksHandshake(conn net.Conn, dst socksTarget, target string) (byte, string, error) {
	stage := "handshake"
	plain, err := p.credentialBytes(true)
	if err != nil {
		return 0, stage, err
	}
	if plain != nil {
		defer clear(plain)
	}
	methods := []byte{0x00}
	if p.RequireAuth {
		methods = []byte{0x02}
	} else if len(plain) > 0 {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{5, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return 0, stage, fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	var selected [2]byte
	if _, err := io.ReadFull(conn, selected[:]); err != nil {
		return 0, stage, fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	if selected[0] != 5 {
		return 0, stage, errors.New("invalid SOCKS5 proxy response")
	}
	switch selected[1] {
	case 0x00:
		if p.RequireAuth {
			return 0, stage, errors.New("SOCKS5 proxy selected anonymous access despite required authentication")
		}
	case 0x02:
		if len(plain) == 0 {
			return 0, stage, errors.New("SOCKS5 proxy requires a username and password, run ssh-ferry key NAME for this proxy")
		}
		if err := socksAuth(conn, plain); err != nil {
			return 0, stage, err
		}
	case 0xff:
		if len(plain) == 0 {
			return 0, stage, errors.New("SOCKS5 proxy requires a username and password, run ssh-ferry key NAME for this proxy")
		}
		return 0, stage, errors.New("SOCKS5 proxy rejected all offered authentication methods")
	default:
		return 0, stage, fmt.Errorf("SOCKS5 proxy selected unsupported authentication method 0x%02x", selected[1])
	}
	stage = "connect_target"
	request := make([]byte, 0, 7+len(dst.addr))
	request = append(request, 5, 1, 0, dst.atyp)
	request = append(request, dst.addr...)
	request = append(request, byte(dst.port>>8), byte(dst.port))
	if _, err := conn.Write(request); err != nil {
		return 0, stage, fmt.Errorf("SOCKS5 CONNECT: %w", err)
	}
	if err := readSocksReply(conn); err != nil {
		return 0, stage, fmt.Errorf("SOCKS5 proxy %s failed to reach target %s: %w", p.addr, target, err)
	}
	return selected[1], stage, nil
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
	defer clear(request)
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
