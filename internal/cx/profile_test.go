package cx

import "testing"

// A profile in the shape of TS 29.228 Annex E: one identity barred, an iFC
// with a REGISTER trigger for the TAS and one for calls.
const profile = `<?xml version="1.0" encoding="UTF-8"?>
<IMSSubscription>
  <PrivateID>001010000000001@ims.example.net</PrivateID>
  <ServiceProfile>
    <PublicIdentity>
      <Identity>sip:001010000000001@ims.example.net</Identity>
      <BarringIndication>1</BarringIndication>
    </PublicIdentity>
    <PublicIdentity>
      <Identity>tel:+15550100</Identity>
      <Extension><IdentityType>0</IdentityType><Extension><DisplayName>Alice</DisplayName></Extension></Extension>
    </PublicIdentity>
    <InitialFilterCriteria>
      <Priority>10</Priority>
      <TriggerPoint>
        <ConditionTypeCNF>0</ConditionTypeCNF>
        <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>REGISTER</Method>
          <Extension><RegistrationType>0</RegistrationType><RegistrationType>1</RegistrationType></Extension></SPT>
      </TriggerPoint>
      <ApplicationServer>
        <ServerName>sip:tas.ims.example.net:5060</ServerName>
        <DefaultHandling>0</DefaultHandling>
        <Extension><IncludeRegisterRequest/></Extension>
      </ApplicationServer>
    </InitialFilterCriteria>
    <InitialFilterCriteria>
      <Priority>20</Priority>
      <TriggerPoint>
        <ConditionTypeCNF>1</ConditionTypeCNF>
        <SPT><Group>0</Group><Method>INVITE</Method></SPT>
        <SPT><ConditionNegated>true</ConditionNegated><Group>1</Group><SIPHeader><Header>Accept-Contact</Header><Content>sms</Content></SIPHeader></SPT>
        <SPT><Group>1</Group><SessionCase>1</SessionCase></SPT>
      </TriggerPoint>
      <ApplicationServer><ServerName>sip:tas.ims.example.net</ServerName><DefaultHandling>1</DefaultHandling></ApplicationServer>
      <ProfilePartIndicator>0</ProfilePartIndicator>
    </InitialFilterCriteria>
  </ServiceProfile>
</IMSSubscription>
`

func TestProfile(t *testing.T) {
	p, err := ParseProfile([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	if p.PrivateID != "001010000000001@ims.example.net" || len(p.Services) != 1 {
		t.Fatalf("%+v", p)
	}
	s := p.Services[0]
	if len(s.Identities) != 2 || !s.Identities[0].Barred || s.Identities[0].Type != -1 ||
		s.Identities[1].Barred || s.Identities[1].Type != 0 || s.Identities[1].DisplayName != "Alice" {
		t.Errorf("identities: %+v", s.Identities)
	}
	if len(s.Filters) != 2 {
		t.Fatalf("filters: %+v", s.Filters)
	}
	reg := s.Filters[0]
	if reg.Priority != 10 || reg.Trigger.CNF || reg.Server.Name != "sip:tas.ims.example.net:5060" || !reg.Server.IncludeRequest ||
		reg.Server.IncludeResponse || reg.ProfilePart != -1 {
		t.Errorf("REGISTER filter: %+v", reg)
	}
	if spt := reg.Trigger.SPTs[0]; spt.Kind != "Method" || spt.Value != "REGISTER" || len(spt.RegistrationTypes) != 2 {
		t.Errorf("REGISTER trigger: %+v", spt)
	}
	call := s.Filters[1]
	if !call.Trigger.CNF || len(call.Trigger.SPTs) != 3 || call.Server.DefaultHandling != SessionTerminated || call.ProfilePart != 0 {
		t.Errorf("call filter: %+v", call)
	}
	h := call.Trigger.SPTs[1]
	if !h.Negated || h.Kind != "SIPHeader" || h.Value != "Accept-Contact" || h.Content != "sms" || !h.HasContent || h.Groups[0] != 1 {
		t.Errorf("header trigger: %+v", h)
	}
	if c := call.Trigger.SPTs[2]; c.Kind != "SessionCase" || c.Case != TerminatingRegistered {
		t.Errorf("session case: %+v", c)
	}
	for name, bad := range map[string]string{
		"not xml":        "<IMSSubscription",
		"no profile":     "<IMSSubscription><PrivateID>a</PrivateID></IMSSubscription>",
		"two conditions": `<IMSSubscription><ServiceProfile><PublicIdentity><Identity>sip:a@x</Identity></PublicIdentity><InitialFilterCriteria><Priority>1</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF><SPT><Group>0</Group><Method>INVITE</Method><RequestURI>x</RequestURI></SPT></TriggerPoint><ApplicationServer><ServerName>sip:as</ServerName></ApplicationServer></InitialFilterCriteria></ServiceProfile></IMSSubscription>`,
		"bad case":       `<IMSSubscription><ServiceProfile><PublicIdentity><Identity>sip:a@x</Identity></PublicIdentity><InitialFilterCriteria><Priority>1</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF><SPT><Group>0</Group><SessionCase>9</SessionCase></SPT></TriggerPoint><ApplicationServer><ServerName>sip:as</ServerName></ApplicationServer></InitialFilterCriteria></ServiceProfile></IMSSubscription>`,
		"no priority":    `<IMSSubscription><ServiceProfile><PublicIdentity><Identity>sip:a@x</Identity></PublicIdentity><InitialFilterCriteria><ApplicationServer><ServerName>sip:as</ServerName></ApplicationServer></InitialFilterCriteria></ServiceProfile></IMSSubscription>`,
		"trailing":       profile + "<x/>",
	} {
		if _, err := ParseProfile([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzProfile(f *testing.F) {
	f.Add([]byte(profile))
	f.Add([]byte("<IMSSubscription><ServiceProfile><PublicIdentity><Identity>sip:a@x</Identity></PublicIdentity></ServiceProfile></IMSSubscription>"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseProfile(b)
		if err != nil {
			return
		}
		for _, s := range p.Services {
			if len(s.Identities) == 0 {
				t.Fatal("service profile without identities")
			}
			for _, fl := range s.Filters {
				if fl.Server.Name == "" || fl.Trigger != nil && len(fl.Trigger.SPTs) == 0 {
					t.Fatal("unusable filter accepted")
				}
			}
		}
	})
}
