package server

import (
	"encoding/json"

	"paqet/internal/accounts"
	"paqet/internal/flog"
	"paqet/internal/protocol"
	"paqet/internal/tnet"
)

// handleAuth processes a PAUTH control stream. The server binds the account
// identity to the transport connection so every subsequent stream is
// attributed and limited. Tokens are never logged.
func (s *Server) handleAuth(strm tnet.Strm, p *protocol.Proto, cs *connState) {
	mgr := s.accountsMgr()
	if mgr == nil || !mgr.Enabled() {
		if mgr != nil {
			mgr.AuthOK.Add(1)
		}
		s.ack(strm, protocol.AckOK)
		return
	}
	if cs != nil {
		if cur := cs.session(); cur != nil {
			if cur.AccountID() == p.AccountID {
				s.ack(strm, protocol.AckOK)
			} else {
				s.ack(strm, protocol.AckDenied)
			}
			return
		}
	}
	sess, err := mgr.Authenticate(p.AccountID, p.Token)
	if err != nil {
		flog.Warnf("stream %d: account authentication failed for account=%q: %v", strm.SID(), p.AccountID, err)
		s.ack(strm, ackFor(err))
		return
	}
	if cs != nil {
		cs.setSession(sess)
		mgr.RegisterCloser(sess, cs.closer())
	}
	s.ack(strm, protocol.AckOK)
	flog.Infof("stream %d: account authenticated account=%q", strm.SID(), p.AccountID)
}

type exitInfo struct {
	Tag     string `json:"tag"`
	Label   string `json:"label"`
	Country string `json:"country"`
	Kind    string `json:"kind"`
}

func exitsDoc(list []exitInfo) []byte {
	out := struct {
		Exits []exitInfo `json:"exits"`
	}{Exits: list}
	if out.Exits == nil {
		out.Exits = []exitInfo{}
	}
	b, _ := json.Marshal(out)
	return b
}

func sendExitsEmpty(strm tnet.Strm) {
	r := protocol.Proto{Type: protocol.PEXITL, Body: exitsDoc(nil)}
	if err := r.Write(strm); err != nil {
		flog.Debugf("exit list: %v", err)
	}
}

// handleExits answers PEXITS for callers without a bound connection state.
func (s *Server) handleExits(strm tnet.Strm) {
	s.handleExitsState(strm, nil)
}

// handleExitsState answers PEXITS, filtering by the account's allow-list.
func (s *Server) handleExitsState(strm tnet.Strm, sess *accounts.Session) {
	list := make([]exitInfo, 0, len(s.cfg.Exits))
	for _, e := range s.cfg.Exits {
		if sess != nil && !sess.ExitAllowed(e.Tag) {
			continue
		}
		list = append(list, exitInfo{e.Tag, e.Label, e.Country, e.Kind})
	}
	r := protocol.Proto{Type: protocol.PEXITL, Body: exitsDoc(list)}
	if err := r.Write(strm); err != nil {
		flog.Errorf("exit list: %v", err)
	}
}
