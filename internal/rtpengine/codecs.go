package rtpengine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
)

// Codec is one codec of Config.Codecs at one server.
type Codec struct {
	Name  string
	State string // untested, supported or unsupported
}

const (
	codecUntested    = "untested"
	codecSupported   = "supported"
	codecUnsupported = "unsupported"
)

// validCodec is the token of RFC 4566 §9, without characters that mean
// something to rtpengine.
func validCodec(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return s != ""
}

// testCodecs finds out which codecs the server can transcode. It returns false
// if a test gave no result; the next ping tests those again.
func (c *Client) testCodecs(ctx context.Context, s *server) bool {
	done := true
	var yes, no []string
	for _, name := range c.cfg.Codecs {
		s.mu.Lock()
		state := s.codecs[name]
		s.mu.Unlock()
		if state != "" {
			continue
		}
		ok, err := c.testCodec(ctx, s, name)
		if err != nil {
			if ctx.Err() == nil {
				c.log.Warn("codec not tested", "server", s.addr, "codec", name, "err", err)
			}
			done = false
			continue
		}
		state = codecUnsupported
		if ok {
			state = codecSupported
			yes = append(yes, name)
		} else {
			no = append(no, name)
		}
		s.mu.Lock()
		s.codecs[name] = state
		s.mu.Unlock()
	}
	if len(yes) > 0 {
		c.log.Info("rtpengine can transcode", "server", s.addr, "codecs", yes)
	}
	if len(no) > 0 {
		c.log.Warn("rtpengine cannot transcode, not used", "server", s.addr, "codecs", no)
	}
	return done
}

// testCodec makes a call that never gets media and asks for the codec to be
// added to an offer without it. The ng protocol has no command for this.
// ref: rtpengine 13.2.1.1 docs/ng_control_protocol.md — with "transcode", "only
// codecs that are supported for both decoding and encoding can be added".
func (c *Client) testCodec(ctx context.Context, s *server, name string) (bool, error) {
	family := "IP4"
	if s.addr.Addr().Unmap().Is6() {
		family = "IP6"
	}
	host := s.addr.Addr().Unmap().String()
	offered, payload := "PCMU", 0 // RFC 3551 §6
	if strings.EqualFold(name, "PCMU") {
		offered, payload = "PCMA", 8
	}
	// Port 9 is discard (RFC 863); nothing is sent before media comes in.
	body := fmt.Sprintf("v=0\r\no=- 1 1 IN %s %s\r\ns=-\r\nc=IN %s %s\r\nt=0 0\r\nm=audio 9 RTP/AVP %d\r\na=rtpmap:%d %s/8000\r\n",
		family, host, family, host, payload, payload, offered)
	id := "codec-test-" + rand.Text()
	defer func() {
		// However the test ended: the server may have made the call.
		if _, err := c.command(context.WithoutCancel(ctx), s, dict{"command": "delete", "call-id": id, "delete delay": 0}, "ok"); err != nil {
			c.log.Warn("codec test not deleted at rtpengine", "server", s.addr, "call", id, "err", err)
		}
	}()
	r, err := c.command(ctx, s, dict{"command": "offer", "call-id": id, "from-tag": "test", "sdp": body,
		"ICE": "remove", "codec": dict{"transcode": []string{name}}}, "ok")
	if err != nil {
		return false, err
	}
	out, _ := r["sdp"].(string)
	if !strings.HasPrefix(out, "v=0") {
		return false, errors.New("no sdp in the reply")
	}
	for _, line := range strings.Split(out, "\n") {
		// RFC 4566 §6 — a=rtpmap:<payload type> <encoding name>/<clock rate>
		v, ok := strings.CutPrefix(line, "a=rtpmap:")
		_, v, ok2 := strings.Cut(v, " ")
		enc, _, _ := strings.Cut(v, "/")
		if ok && ok2 && strings.EqualFold(enc, name) {
			return true, nil
		}
	}
	return false, nil
}
