package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"paqet/internal/conf"
	"paqet/internal/tnet"
)

type PType = byte

const (
	MAGIC   byte = 0x50
	VERSION byte = 0x01

	PPING PType = 0x01
	PPONG PType = 0x02
	PTCPF PType = 0x03
	PTCP  PType = 0x04
	PUDP  PType = 0x05
	// PTCPA is PTCP that the server answers with a PACK once the outbound
	// dial has succeeded or failed (opt-in; servers older than v1.1 reject it).
	PTCPA PType = 0x06
	PACK  PType = 0x07
	// PTCPX is PTCP with a server-side exit tag; the server always answers
	// with a PACK (status 0 ok, 1 dial failed, 2 unknown exit, 3 destination
	// denied, 4 stream limit). Opt-in; servers older than v1.2 reject it.
	PTCPX PType = 0x08
	// PEXITS asks the server for its authorized exit list; the answer is a
	// PEXITL whose body is a JSON document (<= maxBodyLen).
	PEXITS PType = 0x09
	PEXITL PType = 0x0A
	// PAUTH authenticates a transport session to a server account. It is sent
	// as a control stream before any proxy stream; the server answers PACK
	// (AckOK on success, AckUnauthorized/AckDisabled/AckExpired/AckQuota
	// otherwise).
	// Opt-in and wire-compatible: servers without accounts ignore it only if
	// accounts are disabled; legacy clients never send it.
	PAUTH PType = 0x0B
	// PCLOSE (no body) ends an authenticated connection. The client opens a
	// control stream for it on clean shutdown, only after a successful PAUTH,
	// waits briefly for the PACK and then closes the connection. The server
	// frees the account's session slot before it answers AckOK, and ends the
	// connection's streams. Without an answer (a server that does not know PCLOSE
	// or has accounts switched off) the client closes all the same.
	PCLOSE PType = 0x0C
	// PACCT (no body) asks for the usage, remaining quota and expiry of the
	// account that this connection has authenticated as. The answer is a PACCTL
	// whose body is a JSON document. A server that does not know PACCT, or a
	// connection without an account, gets the stream closed without an answer.
	PACCT  PType = 0x0D
	PACCTL PType = 0x0E
)

// PACK status codes.
const (
	AckOK           byte = 0
	AckDialFailed   byte = 1
	AckUnknown      byte = 2
	AckDenied       byte = 3
	AckBusy         byte = 4
	AckUnauthorized byte = 5
	AckDisabled     byte = 6
	AckExpired      byte = 7
	AckQuota        byte = 8
)

const (
	headerLen    = 5 // MAGIC, VERSION, TYPE, LENGTH(2)
	maxHostLen   = 253
	maxTCPFCount = 64
	maxBodyLen   = 4096
	maxPort      = 0xFFFF
)

const (
	bFIN = 1 << 0
	bSYN = 1 << 1
	bRST = 1 << 2
	bPSH = 1 << 3
	bACK = 1 << 4
	bURG = 1 << 5
	bECE = 1 << 6
	bCWR = 1 << 7
	bNS  = 1 << 8
)

type Proto struct {
	Type PType
	Addr *tnet.Addr
	TCPF []conf.TCPF
	// Status is the PACK result: 0 = connected, non-zero = dial failed.
	Status byte
	// Tag is the exit tag of a PTCPX; Body is the raw PEXITL or PACCTL document.
	Tag  string
	Body []byte
	// AccountID and Token carry PAUTH credentials. Tokens are never logged.
	AccountID string
	Token     string
}

func encodeTCPF(f conf.TCPF) uint16 {
	var v uint16
	if f.FIN {
		v |= bFIN
	}
	if f.SYN {
		v |= bSYN
	}
	if f.RST {
		v |= bRST
	}
	if f.PSH {
		v |= bPSH
	}
	if f.ACK {
		v |= bACK
	}
	if f.URG {
		v |= bURG
	}
	if f.ECE {
		v |= bECE
	}
	if f.CWR {
		v |= bCWR
	}
	if f.NS {
		v |= bNS
	}
	return v
}

func decodeTCPF(v uint16) conf.TCPF {
	return conf.TCPF{
		FIN: v&bFIN != 0, SYN: v&bSYN != 0, RST: v&bRST != 0,
		PSH: v&bPSH != 0, ACK: v&bACK != 0, URG: v&bURG != 0,
		ECE: v&bECE != 0, CWR: v&bCWR != 0, NS: v&bNS != 0,
	}
}

func readFull(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (p *Proto) Write(w io.Writer) error {
	body := make([]byte, 0, 64)

	switch p.Type {
	case PPING, PPONG, PCLOSE, PACCT:
		// no body

	case PACK:
		body = append(body, p.Status)

	case PEXITS:
		// no body

	case PEXITL, PACCTL:
		body = append(body, p.Body...)

	case PAUTH:
		if len(p.AccountID) == 0 || len(p.AccountID) > 64 {
			return errors.New("protocol: account id must be 1-64 bytes")
		}
		if len(p.Token) > 255 {
			return errors.New("protocol: account token too long")
		}
		body = append(body, byte(len(p.AccountID)))
		body = append(body, p.AccountID...)
		body = append(body, byte(len(p.Token)))
		body = append(body, p.Token...)

	case PTCPX:
		if p.Addr == nil {
			return errors.New("protocol: address required")
		}
		if len(p.Tag) == 0 || len(p.Tag) > 32 {
			return errors.New("protocol: exit tag must be 1-32 bytes")
		}
		host := []byte(p.Addr.Host)
		if len(host) > maxHostLen {
			return fmt.Errorf("protocol: host length %d exceeds max %d", len(host), maxHostLen)
		}
		if p.Addr.Port < 0 || p.Addr.Port > maxPort {
			return fmt.Errorf("protocol: port %d out of range", p.Addr.Port)
		}
		body = append(body, byte(len(p.Tag)))
		body = append(body, p.Tag...)
		body = append(body, byte(len(host)))
		body = append(body, host...)
		body = binary.BigEndian.AppendUint16(body, uint16(p.Addr.Port))

	case PTCP, PTCPA, PUDP:
		if p.Addr == nil {
			return errors.New("protocol: address required")
		}
		host := []byte(p.Addr.Host)
		if len(host) > maxHostLen {
			return fmt.Errorf("protocol: host length %d exceeds max %d", len(host), maxHostLen)
		}
		if p.Addr.Port < 0 || p.Addr.Port > maxPort {
			return fmt.Errorf("protocol: port %d out of range", p.Addr.Port)
		}
		body = append(body, byte(len(host)))
		body = append(body, host...)
		body = binary.BigEndian.AppendUint16(body, uint16(p.Addr.Port))

	case PTCPF:
		if len(p.TCPF) > maxTCPFCount {
			return fmt.Errorf("protocol: tcpf count %d exceeds max %d", len(p.TCPF), maxTCPFCount)
		}
		body = append(body, byte(len(p.TCPF)))
		for _, f := range p.TCPF {
			body = binary.BigEndian.AppendUint16(body, encodeTCPF(f))
		}

	default:
		return errors.New("protocol: unknown message type")
	}

	if len(body) > maxBodyLen {
		return fmt.Errorf("protocol: body length %d exceeds max %d", len(body), maxBodyLen)
	}

	buf := make([]byte, 0, headerLen+len(body))
	buf = append(buf, MAGIC, VERSION, p.Type)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(body)))
	buf = append(buf, body...)

	_, err := w.Write(buf)
	return err
}

func (p *Proto) Read(r io.Reader) error {
	hdr, err := readFull(r, headerLen)
	if err != nil {
		return err
	}
	if hdr[0] != MAGIC {
		return fmt.Errorf("protocol: bad magic byte 0x%02x (want 0x%02x)", hdr[0], MAGIC)
	}
	if hdr[1] != VERSION {
		return fmt.Errorf("protocol: unsupported version 0x%02x (want 0x%02x)", hdr[1], VERSION)
	}
	p.Type = hdr[2]
	p.Addr, p.TCPF, p.Status, p.Tag, p.Body, p.AccountID, p.Token = nil, nil, 0, "", nil, "", ""

	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if n > maxBodyLen {
		return fmt.Errorf("protocol: body length %d exceeds max %d", n, maxBodyLen)
	}
	body, err := readFull(r, n)
	if err != nil {
		return err
	}

	switch p.Type {
	case PPING, PPONG, PCLOSE, PACCT:
		return nil

	case PEXITS:
		return nil

	case PEXITL, PACCTL:
		p.Body = body
		return nil

	case PAUTH:
		if len(body) < 2 {
			return errors.New("protocol: truncated auth body")
		}
		il := int(body[0])
		if il == 0 || il > 64 || 1+il >= len(body) {
			return fmt.Errorf("protocol: bad account id length %d", il)
		}
		p.AccountID = string(body[1 : 1+il])
		tl := int(body[1+il])
		rest := body[2+il:]
		if tl != len(rest) {
			return fmt.Errorf("protocol: bad token length %d", tl)
		}
		p.Token = string(rest)
		return nil

	case PTCPX:
		if len(body) < 1 {
			return errors.New("protocol: truncated exit body")
		}
		tl := int(body[0])
		if tl == 0 || tl > 32 || 1+tl+1 > len(body) {
			return fmt.Errorf("protocol: bad exit tag length %d", tl)
		}
		p.Tag = string(body[1 : 1+tl])
		rest := body[1+tl:]
		hl := int(rest[0])
		if hl > maxHostLen || 1+hl+2 != len(rest) {
			return fmt.Errorf("protocol: bad host length %d", hl)
		}
		p.Addr = &tnet.Addr{Host: string(rest[1 : 1+hl]), Port: int(binary.BigEndian.Uint16(rest[1+hl:]))}
		return nil

	case PACK:
		if len(body) != 1 {
			return errors.New("protocol: bad ack body")
		}
		p.Status = body[0]
		return nil

	case PTCP, PTCPA, PUDP:
		if len(body) < 3 {
			return errors.New("protocol: truncated address body")
		}
		hl := int(body[0])
		if hl > maxHostLen || 1+hl+2 != len(body) {
			return fmt.Errorf("protocol: bad host length %d", hl)
		}
		host := string(body[1 : 1+hl])
		port := int(binary.BigEndian.Uint16(body[1+hl:]))
		p.Addr = &tnet.Addr{Host: host, Port: port}
		return nil

	case PTCPF:
		if len(body) < 1 {
			return errors.New("protocol: truncated tcpf body")
		}
		c := int(body[0])
		if c > maxTCPFCount || 1+c*2 != len(body) {
			return fmt.Errorf("protocol: bad tcpf count %d", c)
		}
		p.TCPF = make([]conf.TCPF, c)
		for i := range p.TCPF {
			p.TCPF[i] = decodeTCPF(binary.BigEndian.Uint16(body[1+i*2:]))
		}
		return nil

	default:
		return errors.New("protocol: unknown message type")
	}
}
