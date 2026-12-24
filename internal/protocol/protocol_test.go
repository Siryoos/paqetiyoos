package protocol

import (
	"bytes"
	"testing"

	"paqet/internal/tnet"
)

func TestRoundTrip(t *testing.T) {
	cases := []Proto{
		{Type: PPING}, {Type: PPONG}, {Type: PCLOSE},
		{Type: PTCP, Addr: &tnet.Addr{Host: "example.com", Port: 443}},
		{Type: PTCPA, Addr: &tnet.Addr{Host: "10.0.0.1", Port: 80}},
		{Type: PUDP, Addr: &tnet.Addr{Host: "::1", Port: 53}},
		{Type: PACK, Status: 0}, {Type: PACK, Status: 1},
		{Type: PTCPX, Tag: "gb2", Addr: &tnet.Addr{Host: "example.com", Port: 443}},
		{Type: PEXITS}, {Type: PEXITL, Body: []byte(`{"exits":[]}`)},
		{Type: PACCT}, {Type: PACCTL, Body: []byte(`{"up":1}`)},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		if err := c.Write(&buf); err != nil {
			t.Fatal(err)
		}
		var got Proto
		if err := got.Read(&buf); err != nil {
			t.Fatalf("%d: %v", c.Type, err)
		}
		if got.Type != c.Type || got.Status != c.Status || got.Tag != c.Tag || string(got.Body) != string(c.Body) || (c.Addr != nil && *got.Addr != *c.Addr) {
			t.Fatalf("mismatch: %+v vs %+v", got, c)
		}
	}
}

// Old servers must reject, not misparse, a PACK/PTCPA they don't know:
// header is identical, only the type byte differs.
func TestHeaderStableForLegacyTypes(t *testing.T) {
	var buf bytes.Buffer
	(&Proto{Type: PPING}).Write(&buf)
	if !bytes.Equal(buf.Bytes(), []byte{0x50, 0x01, 0x01, 0, 0}) {
		t.Fatalf("legacy ping encoding changed: %x", buf.Bytes())
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte{0x50, 1, 4, 0, 6, 1, 'a', 0, 80})
	f.Add([]byte{0x50, 1, 7, 0, 1, 0})
	f.Add([]byte{0x50, 1, 0x0D, 0, 0})
	f.Add([]byte{0x50, 1, 0x0E, 0, 2, '{', '}'})
	f.Fuzz(func(t *testing.T, b []byte) {
		var p Proto
		_ = p.Read(bytes.NewReader(b)) // must not panic
	})
}

func TestAuthRoundTrip(t *testing.T) {
	in := Proto{Type: PAUTH, AccountID: "tenant-a", Token: "sealed-token-value"}
	var b bytes.Buffer
	if err := in.Write(&b); err != nil {
		t.Fatal(err)
	}
	var out Proto
	if err := out.Read(&b); err != nil {
		t.Fatal(err)
	}
	if out.Type != PAUTH || out.AccountID != in.AccountID || out.Token != in.Token {
		t.Fatalf("roundtrip mismatch: %+v", out)
	}
	if err := (&Proto{Type: PAUTH, AccountID: "", Token: "x"}).Write(&bytes.Buffer{}); err == nil {
		t.Fatal("empty account id must be rejected")
	}
	if err := (&Proto{Type: PAUTH, AccountID: "a", Token: string(make([]byte, 256))}).Write(&bytes.Buffer{}); err == nil {
		t.Fatal("oversized token must be rejected")
	}
	// Truncated / mismatched token length.
	raw := []byte{MAGIC, VERSION, PAUTH, 0, 4, 1, 'a', 5, 'x'}
	var p Proto
	if err := p.Read(bytes.NewReader(raw)); err == nil {
		t.Fatal("bad token length must fail")
	}
}
