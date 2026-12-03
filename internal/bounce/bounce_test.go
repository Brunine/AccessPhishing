package bounce

import (
	"strings"
	"testing"
)

// ndrFull is a minimal RFC 3464-style NDR: a Message-ID header, a
// Final-Recipient field, and a failure status in the body.
const ndrFull = "From: MAILER-DAEMON@example.net\r\n" +
	"Message-ID: <ndr-42@mail.example.net>\r\n" +
	"Subject: Undelivered Mail Returned to Sender\r\n" +
	"\r\n" +
	"Final-Recipient: RFC822; Victim@Example.COM\r\n" +
	"Action: failed\r\n" +
	"Status: 5.1.1\r\n"

func TestParseNDRFinalRecipientAndMessageID(t *testing.T) {
	email, id, ok := ParseNDR(ndrFull)
	if !ok {
		t.Fatal("want ok=true for an NDR with a Final-Recipient")
	}
	if email != "victim@example.com" {
		t.Fatalf("recipient email: want victim@example.com, got %q", email)
	}
	if id != "ndr-42@mail.example.net" {
		t.Fatalf("message id: want ndr-42@mail.example.net, got %q", id)
	}
}

func TestParseNDROriginalRecipientVariant(t *testing.T) {
	// Original-Recipient without the rfc822; prefix — the alternate spelling
	// the parser must also accept (case-insensitive).
	raw := "Message-ID: <o-1@bounce.example>\r\n" +
		"\r\n" +
		"original-recipient: Jane.Doe@Corp.Example\r\n"
	email, _, ok := ParseNDR(raw)
	if !ok {
		t.Fatal("want ok=true for an Original-Recipient NDR")
	}
	if email != "jane.doe@corp.example" {
		t.Fatalf("recipient email: want jane.doe@corp.example, got %q", email)
	}
}

func TestParseNDRFallbackFirstEmailInBody(t *testing.T) {
	// No Final/Original-Recipient: the parser falls back to the first
	// email-shaped token in the raw text (headers included — the best-effort
	// fallback). This fixture deliberately keeps email-shaped text out of
	// the headers so the fallback target is deterministic.
	raw := "From: MAILER-DAEMON (Mail Delivery System)\r\n" +
		"Subject: Returned mail\r\n" +
		"\r\n" +
		"could not reach admin@corp.example for 48 hours\r\n"
	email, _, ok := ParseNDR(raw)
	if !ok {
		t.Fatal("want ok=true for the body-email fallback")
	}
	if email != "admin@corp.example" {
		t.Fatalf("recipient email: want admin@corp.example, got %q", email)
	}
}

func TestParseNDRMessageIDFallbackIsDeterministic(t *testing.T) {
	raw := "Subject: failure\r\n\r\nFinal-Recipient: rfc822; u@x.example\r\n"
	_, id1, ok1 := ParseNDR(raw)
	if !ok1 {
		t.Fatal("want ok=true")
	}
	if !strings.HasPrefix(id1, "ndr:u@x.example:") {
		t.Fatalf("fallback id shape: %q", id1)
	}
	_, id2, _ := ParseNDR(raw)
	if id1 != id2 {
		t.Fatalf("fallback id must be deterministic: %q vs %q", id1, id2)
	}
	_, id3, _ := ParseNDR(raw + " ") // different raw -> different hash
	if id1 == id3 {
		t.Fatalf("different raw must yield a different fallback id: %q", id3)
	}
}

func TestParseNDRNoRecipient(t *testing.T) {
	_, _, ok := ParseNDR("Subject: quarterly newsletter\r\n\r\nno addresses here\r\n")
	if ok {
		t.Fatal("want ok=false when no recipient can be extracted")
	}
}

func TestParseNDREmpty(t *testing.T) {
	_, _, ok := ParseNDR("")
	if ok {
		t.Fatal("want ok=false for an empty NDR")
	}
}
