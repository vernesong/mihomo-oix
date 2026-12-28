package dns

import "testing"

func TestManagedDNSReplyContract(t *testing.T) {
	for _, vector := range dnsContractCases(t) {
		t.Run(vector.Name, func(t *testing.T) {
			query, err := contractMessage(t, vector.Query)
			if err != nil {
				t.Fatal(err)
			}
			reply, err := contractMessage(t, vector.Response)
			verdict := "failure"
			if err == nil && acceptOIXReply(query, reply, false) {
				verdict = "positive"
				if isNegativeResponse(reply, query.Question[0]) {
					verdict = "negative"
				}
				ips := msgToIP(reply)
				if len(ips) != vector.Addresses {
					t.Errorf("returned %d addresses, want %d", len(ips), vector.Addresses)
				}
				if vector.Expected != "" && (len(ips) != 1 || ips[0].String() != vector.Expected) {
					t.Errorf("wrong address selected from mixed response")
				}
			}
			if verdict != vector.Verdict {
				t.Fatalf("verdict=%s want=%s", verdict, vector.Verdict)
			}
		})
	}
}
