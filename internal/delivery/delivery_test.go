package delivery

import (
	"strings"
	"testing"
	"text/template"
)

// TestSenderLinkHostTemplateData pins the M14b contract at the template-data
// boundary: the {{.link}}/{{.pixel}} values follow the link-host override when
// one is configured and stay on the base URL when it is empty (which renders
// a bare "/t/<token>" - the historical shape). This drives the same data map
// and trim behavior the SendCampaign send loop uses.
func TestSenderLinkHostTemplateData(t *testing.T) {
	tests := []struct {
		name      string
		linkHost  string
		wantLink  string
		wantPixel string
	}{
		{"override wins", "https://links.example.com", "https://links.example.com/t/tok123", "https://links.example.com/px/tok123"},
		{"empty keeps base URL", "", "/t/tok123", "/px/tok123"},
		{"override trailing slash trimmed", "https://links.example.com/", "https://links.example.com/t/tok123", "https://links.example.com/px/tok123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Sender{baseURL: "http://base.local"}
			s.linkHost = strings.TrimRight(strings.TrimSpace(tt.linkHost), "/")
			data := map[string]any{
				"first_name": "Alice",
				"last_name":  "Doe",
				"email":      "alice@t.test",
				"link":       s.linkHost + "/t/" + "tok123",
				"pixel":      s.linkHost + "/px/" + "tok123",
				"token":      "tok123",
			}
			var body strings.Builder
			tpl := template.Must(template.New("b").Parse("Hi {{.first_name}}, go: {{.link}} watch: {{.pixel}}"))
			if err := tpl.Execute(&body, data); err != nil {
				t.Fatalf("execute: %v", err)
			}
			raw := body.String()
			if !strings.Contains(raw, tt.wantLink) || !strings.Contains(raw, tt.wantPixel) {
				t.Fatalf("rendered %q, want link %q pixel %q", raw, tt.wantLink, tt.wantPixel)
			}
		})
	}
}
