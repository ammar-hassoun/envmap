package main

// A WebSocket client (RFC 6455), just the part emsh needs: dial, send text,
// read text/binary, answer pings, close.
//
// Written here rather than imported, so the client of a privileged-access
// product depends on the Go standard library and golang.org/x alone: every
// line between a person's keyboard and a production shell is in this
// repository or in Go itself.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	opCont   = 0x0
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

// wsMaxMessage bounds one message, so a misbehaving server cannot make
// emsh allocate without limit.
const wsMaxMessage = 32 << 20

type wsConn struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
	// set once a close frame has been sent or received
	closed      bool
	CloseCode   int
	CloseReason string
}

// CloseError is what Read returns when the server closed the socket.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("closed (%d): %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("closed (%d)", e.Code)
}

// wsDial opens a socket at u (ws:// or wss://) with the given headers.
func wsDial(u *url.URL, header http.Header, tlsConf *tls.Config, timeout time.Duration) (*wsConn, error) {
	host := u.Host
	secure := u.Scheme == "wss"
	if u.Port() == "" {
		if secure {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	raw, err := dialMaybeProxy(host, secure, timeout)
	if err != nil {
		return nil, err
	}
	var c net.Conn = raw
	if secure {
		conf := tlsConf.Clone()
		if conf == nil {
			conf = &tls.Config{}
		}
		if conf.ServerName == "" {
			conf.ServerName = u.Hostname()
		}
		tc := tls.Client(raw, conf)
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		_ = tc.SetDeadline(time.Time{})
		c = tc
	}
	keyRaw := make([]byte, 16)
	if _, err := rand.Read(keyRaw); err != nil {
		c.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyRaw)
	path := u.RequestURI()
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	b.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&b, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", key)
	for k, vs := range header {
		for _, v := range vs {
			if strings.ContainsAny(k+v, "\r\n") {
				c.Close()
				return nil, errors.New("a header cannot hold a line break")
			}
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(c, b.String()); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(c, 64<<10)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		c.Close()
		return nil, &httpError{Status: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		c.Close()
		return nil, errors.New("the server's WebSocket answer did not match the request")
	}
	_ = c.SetDeadline(time.Time{})
	return &wsConn{conn: c, r: br}, nil
}

type httpError struct {
	Status int
	Body   string
}

func (e *httpError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Body)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// dialMaybeProxy connects to host, through an HTTP(S)_PROXY when the
// environment names one for it (a CONNECT tunnel), as net/http would.
func dialMaybeProxy(host string, secure bool, timeout time.Duration) (net.Conn, error) {
	scheme := "http"
	if secure {
		scheme = "https"
	}
	req := &http.Request{URL: &url.URL{Scheme: scheme, Host: host}}
	proxy, err := http.ProxyFromEnvironment(req)
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if err != nil || proxy == nil {
		return d.Dial("tcp", host)
	}
	phost := proxy.Host
	if proxy.Port() == "" {
		if proxy.Scheme == "https" {
			phost = net.JoinHostPort(proxy.Hostname(), "443")
		} else {
			phost = net.JoinHostPort(proxy.Hostname(), "80")
		}
	}
	c, err := d.Dial("tcp", phost)
	if err != nil {
		return nil, err
	}
	if proxy.Scheme == "https" {
		tc := tls.Client(c, &tls.Config{ServerName: proxy.Hostname()})
		if err := tc.Handshake(); err != nil {
			c.Close()
			return nil, err
		}
		c = tc
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", host, host)
	if u := proxy.User; u != nil {
		p, _ := u.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.Username() + ":" + p))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(c, b.String()); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil, fmt.Errorf("the proxy %s refused the tunnel: %s", proxy.Host, resp.Status)
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// Bytes past the proxy's answer belong to the tunnel; a proxy that
		// sends any before we speak is misbehaving, so refuse rather than
		// guess.
		c.Close()
		return nil, errors.New("the proxy sent data before the tunnel opened")
	}
	return c, nil
}

func (w *wsConn) writeFrame(op byte, payload []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed && op != opClose {
		return io.ErrClosedPipe
	}
	head := make([]byte, 0, 14)
	head = append(head, 0x80|op)
	n := len(payload)
	switch {
	case n < 126:
		head = append(head, 0x80|byte(n))
	case n <= 0xFFFF:
		head = append(head, 0x80|126, byte(n>>8), byte(n))
	default:
		head = append(head, 0x80|127)
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		head = append(head, l[:]...)
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	head = append(head, mask[:]...)
	buf := make([]byte, len(head)+n)
	copy(buf, head)
	for i := 0; i < n; i++ {
		buf[len(head)+i] = payload[i] ^ mask[i%4]
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := w.conn.Write(buf)
	return err
}

// WriteText sends one text message.
func (w *wsConn) WriteText(s string) error { return w.writeFrame(opText, []byte(s)) }

// Read returns the next data message: its opcode (text or binary) and bytes.
// A close from the server is returned as *CloseError.
func (w *wsConn) Read() (byte, []byte, error) {
	var msg []byte
	var msgOp byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7F)
		switch n {
		case 126:
			var l [2]byte
			if _, err := io.ReadFull(w.r, l[:]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(l[:]))
		case 127:
			var l [8]byte
			if _, err := io.ReadFull(w.r, l[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(l[:])
		}
		if n > wsMaxMessage || uint64(len(msg))+n > wsMaxMessage {
			return 0, nil, errors.New("the server sent a message too large to take")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case opPing:
			_ = w.writeFrame(opPong, payload)
			continue
		case opPong:
			continue
		case opClose:
			code, reason := 1005, ""
			if len(payload) >= 2 {
				code = int(binary.BigEndian.Uint16(payload[:2]))
				reason = string(payload[2:])
			}
			w.CloseCode, w.CloseReason = code, reason
			w.wmu.Lock()
			already := w.closed
			w.closed = true
			w.wmu.Unlock()
			if !already {
				_ = w.writeFrame(opClose, payload[:min(2, len(payload))])
			}
			return 0, nil, &CloseError{Code: code, Reason: reason}
		case opText, opBinary:
			msg = append(msg[:0], payload...)
			msgOp = op
		case opCont:
			msg = append(msg, payload...)
		default:
			return 0, nil, fmt.Errorf("the server sent an unknown frame (%d)", op)
		}
		if fin {
			return msgOp, msg, nil
		}
	}
}

// Close sends a normal close and shuts the connection.
func (w *wsConn) Close() error {
	w.wmu.Lock()
	already := w.closed
	w.closed = true
	w.wmu.Unlock()
	if !already {
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], 1000)
		_ = w.writeFrame(opClose, p[:])
	}
	return w.conn.Close()
}
