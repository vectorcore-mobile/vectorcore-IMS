package lrf

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"time"
)

// pidfLO is a PIDF-LO (RFC 4119) with the GMLC's position as a Circle
// (RFC 5491 §5.2.3: EPSG 4326, radius in metres, EPSG 9001).
//
// With a device ID (a URN, RFC 4479 deviceID_t: the phone's +sip.instance)
// the location is a <device> (RFC 5491 rule 8: a <device> is read first);
// without one, a <tuple>, as in RFC 5491 §5.2.3's own example, since a
// <device> needs a URN we do not have. No <method>: optional (RFC 4119
// §2.2.3), and the GMLC does not say how it positioned the phone.
func pidfLO(entity, deviceID string, p Position) []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	when := p.Time
	if when.IsZero() {
		when = time.Now()
	}
	stamp := when.UTC().Format(time.RFC3339)
	geo := fmt.Sprintf(`<gp:geopriv>
      <gp:location-info>
        <gs:Circle srsName="urn:ogc:def:crs:EPSG::4326">
          <gml:pos>%.6f %.6f</gml:pos>
          <gs:radius uom="urn:ogc:def:uom:EPSG::9001">%.1f</gs:radius>
        </gs:Circle>
      </gp:location-info>
      <gp:usage-rules/>
    </gp:geopriv>`, p.Lat, p.Lon, p.Radius)
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf"
    xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model"
    xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
    xmlns:gml="http://www.opengis.net/gml"
    xmlns:gs="http://www.opengis.net/pidflo/1.0"
    entity="` + esc(entity) + `">
`)
	if deviceID != "" {
		b.WriteString(`  <dm:device id="network">
    ` + geo + `
    <dm:deviceID>` + esc(deviceID) + `</dm:deviceID>
    <dm:timestamp>` + stamp + `</dm:timestamp>
  </dm:device>
`)
	} else {
		b.WriteString(`  <tuple id="network">
    <status>
    ` + geo + `
    </status>
    <timestamp>` + stamp + `</timestamp>
  </tuple>
`)
	}
	b.WriteString("</presence>\n")
	return bytes.ReplaceAll(b.Bytes(), []byte("\n"), []byte("\r\n"))
}
