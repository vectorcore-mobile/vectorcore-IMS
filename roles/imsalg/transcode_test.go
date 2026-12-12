package imsalg

import (
	"context"
	"log/slog"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"vectorcore-ims/internal/rtpengine"
	"vectorcore-ims/internal/sdp"
)

// coder answers like an rtpengine that can transcode PCMU, G722 and AMR-WB.
type coder struct {
	mu    sync.Mutex
	got   []string // command and codecs to add
	tags  []string // to-tag of each command, "-" for none
	offer string   // codec lines of the last offer, before additions
}

var (
	cmdRE  = regexp.MustCompile(`7:command\d+:(offer|answer|delete)`)
	connRE = regexp.MustCompile(`(?m)^c=IN IP4 [0-9.]+`)
	addRE  = regexp.MustCompile(`9:transcodel(.*?)ee`)
	toRE   = regexp.MustCompile(`6:to-tag(\d+):`)
	ptRE   = regexp.MustCompile(`m=audio \d+ RTP/AVP ([0-9 ]+)`)
)

func (e *coder) Exchange(_ context.Context, _ netip.AddrPort, b []byte) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := string(b)
	if strings.Contains(s, "7:command4:ping") {
		return []byte("d6:result4:ponge"), nil
	}
	cmd := cmdRE.FindStringSubmatch(s)[1]
	var add []string
	if m := addRE.FindStringSubmatch(s); m != nil {
		for rest := m[1]; rest != ""; {
			size, text, _ := strings.Cut(rest, ":")
			n, _ := strconv.Atoi(size)
			add, rest = append(add, text[:n]), text[n:]
		}
	}
	probe := strings.Contains(s, "codec-test-")
	if !probe {
		e.got = append(e.got, strings.TrimSpace(cmd+" "+strings.Join(add, ",")))
		tag := "-"
		if m := toRE.FindStringSubmatchIndex(s); m != nil {
			n, _ := strconv.Atoi(s[m[2]:m[3]])
			tag = s[m[1] : m[1]+n]
		}
		e.tags = append(e.tags, tag)
	}
	if cmd == "delete" {
		return []byte("d6:result2:oke"), nil
	}
	body := s[strings.Index(s, "v=0"):]
	body = body[:strings.LastIndex(body, "\r\n")+2]
	body = connRE.ReplaceAllString(body, "c=IN IP4 198.18.9.9")
	if cmd == "offer" {
		e.offer = body
		known := map[string]string{"PCMU": "0 PCMU/8000", "G722": "9 G722/8000", "AMR-WB": "120 AMR-WB/16000"}
		for _, n := range add {
			if v, ok := known[n]; ok {
				pt, _, _ := strings.Cut(v, " ")
				body = ptRE.ReplaceAllString(body, "${0} "+pt) + "a=rtpmap:" + v + "\r\n"
			}
		}
	} else {
		body = e.offer // the codecs of the offerer
	}
	return []byte("d6:result2:ok3:sdp" + strconv.Itoa(len(body)) + ":" + body + "e"), nil
}

func (e *coder) take() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := strings.Join(e.got, " | ")
	e.got = nil
	return out
}

func (e *coder) takeTags() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.tags
	e.tags = nil
	return out
}

func desc(list string) string {
	names := map[string]string{"0": "PCMU/8000", "9": "G722/8000", "104": "AMR-WB/16000", "106": "EVS/16000", "120": "AMR-WB/16000", "96": "telephone-event/16000", "97": "telephone-event/8000"}
	b := "v=0\r\no=- 1 1 IN IP4 198.18.1.1\r\ns=-\r\nc=IN IP4 198.18.1.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP " + list + "\r\n"
	for _, pt := range strings.Fields(list) {
		b += "a=rtpmap:" + pt + " " + names[pt] + "\r\n"
	}
	return b
}

func TestTranscoding(t *testing.T) {
	type step struct {
		answer             bool
		from, to, body     string
		sent, codecs, used string
	}
	for name, steps := range map[string][]step{
		"a codec matches": {
			{false, "p", "", "106 104 96", "offer PCMU,G722", "106 104 96 0 9", ""},
			{true, "p", "f", "104 0 96", "offer | answer", "104 96", ""}, // ours removed
			{false, "f", "p", "104 96", "offer", "104 96", ""},           // T.2 I)
		},
		"EVS alone matches": {
			{false, "p", "", "106 104 96", "offer PCMU,G722", "106 104 96 0 9", ""},
			{true, "p", "f", "106 96", "offer | answer", "106 96", ""},
		},
		"no codec matches": {
			{false, "p", "", "104 96", "offer PCMU,G722", "104 96 0 9", ""},
			{true, "p", "f", "0 97", "answer", "104 96", "AMR-WB PCMU"},
			{false, "f", "p", "0 97", "offer AMR-WB", "0 97 120", ""}, // T.2 H)
			{true, "f", "p", "120", "answer", "0 97", "PCMU AMR-WB"},
			{false, "p", "f", "104 96", "offer PCMU", "104 96 0", ""}, // T.2 G)
			{true, "p", "f", "104 96", "offer | answer", "104 96", ""},
			{false, "p", "f", "104 96", "offer", "104 96", ""}, // over
		},
		"only tones match": {
			{false, "p", "", "104 97", "offer PCMU,G722", "104 97 0 9", ""},
			{true, "p", "f", "0 97", "answer", "104 97", "AMR-WB PCMU"},
		},
		"nothing offered can be transcoded": { // T.2 E)
			{false, "p", "", "106 96", "offer", "106 96", ""},
			{true, "p", "f", "106 96", "answer", "106 96", ""},
		},
		"second fork": {
			{false, "p", "", "104 96", "offer PCMU,G722", "104 96 0 9", ""},
			{true, "p", "f1", "0 97", "answer", "104 96", "AMR-WB PCMU"},
			{true, "p", "f2", "104 96", "offer | answer", "104 96", ""},
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			all := []string{"AMR-WB", "EVS", "PCMU", "G722"}
			e := &coder{}
			c, err := rtpengine.New(rtpengine.Config{Servers: []netip.AddrPort{netip.MustParseAddrPort("198.18.9.9:2223")},
				Timeout: time.Second, Retransmit: 100 * time.Millisecond, PingInterval: time.Hour, Codecs: all}, e, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c.Start(ctx)
			synctest.Wait()
			x, call := NewTranscoding(), c.NewCall("a")
			offeredTo := map[string]string{} // the to-tag of each side's last offer
			for i, s := range steps {
				var used [2]string
				body := []byte(desc(s.body))
				media, err := sdp.Parse(body)
				if err != nil {
					t.Fatal(err)
				}
				out, err := call.Do(rtpengine.Media{Answer: s.answer, From: s.from, To: s.to, Trans: strconv.Itoa(i), SDP: body}, func(tn *rtpengine.Turn) (b []byte, err error) {
					if s.answer {
						b, used, err = x.Answer(tn, body, media, s.from, s.to)
						return b, err
					}
					return x.Offer(tn, body, media, s.from, s.to, all)
				})
				if err != nil {
					t.Fatalf("%s, step %d: %v", name, i, err)
				}
				if g := e.take(); g != s.sent {
					t.Errorf("%s, step %d: sent %q, want %q", name, i, g, s.sent)
				}
				tags := e.takeTags()
				if !s.answer {
					offeredTo[s.from] = s.to
				} else if strings.HasPrefix(s.sent, "offer |") {
					// The offer sent again keeps the tags it had (swap-14).
					want := offeredTo[s.from]
					if want == "" {
						want = "-"
					}
					if tags[0] != want {
						t.Errorf("%s, step %d: offer sent again with to-tag %q, want %q", name, i, tags[0], want)
					}
				}
				if g := ptRE.FindStringSubmatch(string(out))[1]; g != s.codecs {
					t.Errorf("%s, step %d: codecs %q, want %q", name, i, g, s.codecs)
				}
				if g := strings.TrimSpace(used[0] + " " + used[1]); g != s.used {
					t.Errorf("%s, step %d: transcodes %q, want %q", name, i, g, s.used)
				}
			}
			cancel()
		})
	}
}

func TestNoCodecsForEncrypted(t *testing.T) {
	media, _ := sdp.Parse([]byte(strings.Replace(desc("104 96"), "RTP/AVP", "RTP/SAVP", 1)))
	if tr := NewTranscoding().wanted(media, "p", "", []string{"PCMU"}); tr.Add != nil { // T.2 F)
		t.Error("codecs added to encrypted media")
	}
}
