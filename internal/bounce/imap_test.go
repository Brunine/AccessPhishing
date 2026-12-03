package bounce

import "testing"

func TestIMAPConfigEnabled(t *testing.T) {
	if (IMAPConfig{}).Enabled() {
		t.Fatal("empty config must be disabled")
	}
	if !(IMAPConfig{Host: "mail.example.com"}).Enabled() {
		t.Fatal("a host alone must enable the poller")
	}
}

func TestIMAPConfigAddr(t *testing.T) {
	cases := []struct {
		name string
		cfg  IMAPConfig
		want string
	}{
		{"implicit IMAPS port", IMAPConfig{Host: "mail.example.com", UseTLS: true}, "mail.example.com:993"},
		{"implicit plaintext port", IMAPConfig{Host: "mail.example.com"}, "mail.example.com:143"},
		{"explicit port wins", IMAPConfig{Host: "mail.example.com", Port: 1234, UseTLS: true}, "mail.example.com:1234"},
	}
	for _, tc := range cases {
		if got := tc.cfg.addr(); got != tc.want {
			t.Errorf("%s: want %q, got %q", tc.name, tc.want, got)
		}
	}
}

func TestIMAPConfigMailbox(t *testing.T) {
	if got := (IMAPConfig{}).mailbox(); got != "INBOX" {
		t.Fatalf("default mailbox: want INBOX, got %q", got)
	}
	if got := (IMAPConfig{Mailbox: "Junk"}).mailbox(); got != "Junk" {
		t.Fatalf("configured mailbox: want Junk, got %q", got)
	}
}
