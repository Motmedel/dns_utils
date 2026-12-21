package client

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestRecordJSONCompatibility(t *testing.T) {
	const domain = "example.com"
	const spfRaw = "v=spf1 -all"
	const dmarcRaw = "v=DMARC1; p=reject"

	client, stop := startTestDnsServer(t, txtHandler([][]string{{spfRaw}, {dmarcRaw}}))
	defer stop()
	spf, err := client.GetSpfRecord(t.Context(), domain)
	if err != nil {
		t.Fatal(err)
	}
	dmarc, err := client.GetDmarcRecord(t.Context(), domain)
	if err != nil {
		t.Fatal(err)
	}

	dkimClient, stopDKIM := startTestDnsServer(t, txtHandler([][]string{{validDkimRecordString}}))
	defer stopDKIM()
	dkim, err := dkimClient.GetDkimRecord(t.Context(), domain, "selector1")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		record any
		want   map[string]any
	}{
		{spf, map[string]any{"domain": domain, "raw": spfRaw}},
		{dmarc, map[string]any{"domain": domain, "raw": dmarcRaw, "p": "reject"}},
		{dkim, map[string]any{
			"domain": domain, "raw": validDkimRecordString, "selector": "selector1",
			"version": float64(1), "public_key_data": strings.TrimPrefix(validDkimRecordString, "v=DKIM1; p="),
		}},
	} {
		data, err := json.Marshal(tc.record)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%T JSON = %v, want %v", tc.record, got, tc.want)
		}
	}
}
