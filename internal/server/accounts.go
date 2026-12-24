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
	if !mgr.Enabled() {
		// Lets a client that is already configured for an account connect.
		s.ack(strm, protocol.AckOK)
		return
	}
	if err := cs.bind(mgr, p.AccountID, p.Token); err != nil {
		flog.Warnf("stream %d: account authentication failed for account=%q: %v", strm.SID(), p.AccountID, err)
		s.ack(strm, ackFor(err))
		return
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

// exitList returns the configured exits that sess may use (nil = all).
func (s *Server) exitList(sess *accounts.Session) []exitInfo {
	list := make([]exitInfo, 0, len(s.cfg.Exits))
	for _, e := range s.cfg.Exits {
		if sess.ExitAllowed(e.Tag) {
			list = append(list, exitInfo{e.Tag, e.Label, e.Country, e.Kind})
		}
	}
	return list
}

// handleExits answers PEXITS. The list is empty for a peer that still has to
// authenticate.
func (s *Server) handleExits(strm tnet.Strm, sess *accounts.Session) {
	list := []exitInfo{}
	if sess != nil || !s.accountsMgr().Require() {
		list = s.exitList(sess)
	}
	body, _ := json.Marshal(map[string]any{"exits": list})
	r := protocol.Proto{Type: protocol.PEXITL, Body: body}
	if err := r.Write(strm); err != nil {
		flog.Errorf("exit list: %v", err)
	}
}

// handleAccount answers PACCT with the state of the peer's own account. The
// request names no account, so there is nothing to ask about anybody else's.
func (s *Server) handleAccount(strm tnet.Strm, sess *accounts.Session) {
	if sess == nil {
		return
	}
	body, _ := json.Marshal(sess.Allowance())
	r := protocol.Proto{Type: protocol.PACCTL, Body: body}
	if err := r.Write(strm); err != nil {
		flog.Debugf("account state: %v", err)
	}
}
