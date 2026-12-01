package candidate

import "testing"

func TestCanImport(t *testing.T) {
	cases := []struct {
		status Status
		want   bool
	}{
		{StatusSuggested, true},
		{StatusScored, true},
		{StatusSelected, true},
		{StatusRejected, false},
		{StatusImported, false},
	}
	for _, c := range cases {
		t.Run(string(c.status), func(t *testing.T) {
			if got := (Candidate{Status: c.status}).CanImport(); got != c.want {
				t.Errorf("CanImport(%s) = %v, want %v", c.status, got, c.want)
			}
		})
	}
}
