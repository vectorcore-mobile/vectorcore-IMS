package lrf

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Position is a location from the GMLC: an ellipsoid point with an
// uncertainty circle (TS 23.032 §5.2), the only shape it returns today.
type Position struct {
	Lat, Lon float64 // WGS 84, decimal degrees
	Radius   float64 // metres
	Time     time.Time
}

// maxAnswerBytes bounds an MLP answer; one position is well under 4 KiB.
const maxAnswerBytes = 64 << 10

// locate asks the GMLC for the position of an MSISDN with the Emergency
// Location Immediate Service (OMA MLP 3.5 §5.2.3.3, eme_lir/eme_lia), over
// HTTP POST (§5.6). ref: vectorcore-GMLC 82b681c internal/mlp (what it
// accepts and returns).
func locate(ctx context.Context, client *http.Client, g GMLC, msisdn string) (Position, error) {
	ctx, cancel := context.WithTimeout(ctx, g.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.URL, bytes.NewReader(emeLIR(g, msisdn)))
	if err != nil {
		return Position{}, err
	}
	req.Header.Set("Content-Type", "text/xml")
	resp, err := client.Do(req)
	if err != nil {
		return Position{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes+1))
	if err != nil {
		return Position{}, err
	}
	if len(body) > maxAnswerBytes {
		return Position{}, errors.New("gmlc: answer too large")
	}
	return parseEmeLIA(body)
}

// emeLIR is the request. resp_req LOW_DELAY: a location for routing an
// emergency call is asked with "a QoS with low delay and low horizontal
// accuracy" (TS 23.271 §9.1.5A.1 step 3, for the CS domain in North
// America; used here by analogy). resp_timer (MLP §5.3.107, whole seconds) is
// our timeout, rounded down, so the GMLC answers before we give up.
func emeLIR(g GMLC, msisdn string) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<svc_init ver="3.5.0"><hdr ver="3.5.0"><client><id>`)
	_ = xml.EscapeText(&b, []byte(g.ClientID))
	b.WriteString(`</id><pwd>`)
	_ = xml.EscapeText(&b, []byte(g.Password))
	b.WriteString(`</pwd></client></hdr><eme_lir ver="3.5.0" res_type="SYNC"><msids><msid type="MSISDN">`)
	_ = xml.EscapeText(&b, []byte(msisdn))
	b.WriteString(`</msid></msids><eqop><resp_req type="LOW_DELAY"/><resp_timer>`)
	b.WriteString(strconv.Itoa(int(g.Timeout / time.Second)))
	b.WriteString(`</resp_timer></eqop></eme_lir></svc_init>`)
	return b.Bytes()
}

// The answer (MLP §5.6.2.2 svc_result; §5.2.3.3.2 eme_lia; §5.2.3.7 gem),
// as far as it is read.
type svcResult struct {
	EmeLia *struct {
		EmePos []struct {
			Pd *struct {
				Time  string `xml:"time"`
				Shape struct {
					CircularArea *struct {
						X      string `xml:"coord>X"`
						Y      string `xml:"coord>Y"`
						Radius string `xml:"radius"`
					} `xml:"CircularArea"`
				} `xml:"shape"`
			} `xml:"pd"`
			PosErr *mlpResult `xml:"poserr>result"`
		} `xml:"eme_pos"`
		Result *mlpResult `xml:"result"`
	} `xml:"eme_lia"`
}

type mlpResult struct {
	ResID string `xml:"resid,attr"`
	Text  string `xml:",chardata"`
}

func (r mlpResult) err() error {
	return fmt.Errorf("gmlc: result %s %s", r.ResID, strings.TrimSpace(r.Text))
}

// parseEmeLIA reads the first eme_pos of an answer.
func parseEmeLIA(b []byte) (Position, error) {
	var gem struct {
		XMLName xml.Name
		Result  mlpResult `xml:"result"`
	}
	if err := xml.Unmarshal(b, &gem); err != nil {
		return Position{}, fmt.Errorf("gmlc: %w", err)
	}
	if gem.XMLName.Local == "gem" {
		return Position{}, gem.Result.err()
	}
	var r svcResult
	if err := xml.Unmarshal(b, &r); err != nil || gem.XMLName.Local != "svc_result" || r.EmeLia == nil {
		return Position{}, errors.New("gmlc: not an eme_lia")
	}
	if r.EmeLia.Result != nil {
		return Position{}, r.EmeLia.Result.err()
	}
	if len(r.EmeLia.EmePos) == 0 {
		return Position{}, errors.New("gmlc: no eme_pos")
	}
	p := r.EmeLia.EmePos[0]
	if p.PosErr != nil {
		return Position{}, p.PosErr.err()
	}
	if p.Pd == nil || p.Pd.Shape.CircularArea == nil {
		return Position{}, errors.New("gmlc: no CircularArea")
	}
	c := p.Pd.Shape.CircularArea
	var pos Position
	var err1, err2, err3 error
	pos.Lat, err1 = dmsh(c.X, 'N', 'S', 90)
	pos.Lon, err2 = dmsh(c.Y, 'E', 'W', 180)
	pos.Radius, err3 = strconv.ParseFloat(strings.TrimSpace(c.Radius), 64)
	if err := errors.Join(err1, err2, err3); err != nil || pos.Radius < 0 || pos.Radius != pos.Radius {
		return Position{}, fmt.Errorf("gmlc: bad CircularArea: %v", err)
	}
	// MLP §5.3.133 time, UTC offset ignored: it is only shown.
	pos.Time, _ = time.Parse("20060102150405", strings.TrimSpace(p.Pd.Time))
	return pos, nil
}

// dmshPattern is MLP's "degrees minutes seconds hemisphere" coordinate
// (§5.3.144: in WGS 84, X is the latitude), e.g. "30 16 28.308N".
var dmshPattern = regexp.MustCompile(`^(\d{1,3}) (\d{1,2}) (\d{1,2}(?:\.\d+)?)([NSEW])$`)

func dmsh(s string, pos, neg byte, limit float64) (float64, error) {
	m := dmshPattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil || (m[4][0] != pos && m[4][0] != neg) {
		return 0, fmt.Errorf("coordinate %q", s)
	}
	d, _ := strconv.ParseFloat(m[1], 64)
	mi, _ := strconv.ParseFloat(m[2], 64)
	sec, _ := strconv.ParseFloat(m[3], 64)
	if mi >= 60 || sec >= 60 {
		return 0, fmt.Errorf("coordinate %q", s)
	}
	v := d + mi/60 + sec/3600
	if v > limit {
		return 0, fmt.Errorf("coordinate %q", s)
	}
	if m[4][0] == neg {
		v = -v
	}
	return v, nil
}
