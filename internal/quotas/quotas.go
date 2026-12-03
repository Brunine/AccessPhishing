// Package quotas implements per-tenant resource quotas/limits (M13d).
//
// The model is HYBRID: usage is always observable through the API, but
// rejections only happen when the process-level gate (PF_QUOTAS_ENFORCE,
// default off) is on — so a deployment ships in report-only mode and an
// operator opts into hard enforcement. A tenant with no quota row for a
// resource is UNCAPPED; quotas are never auto-provisioned.
//
// The v1 resource set is fixed and CHECK-constrained in migration 0025. Every
// table name that reaches SQL comes from the validated enum here, never from
// user input.
package quotas

import "fmt"

// Resource is one of the fixed, CHECK-constrained quota resources. Its string
// value is the stored resource key and, for every v1 resource, also the backing
// table name — but SQL only ever sees a table name via table(), never raw
// string concatenation of a Resource value.
type Resource string

// The v1 13-resource set. Excluded on purpose (not quota-capped): domain
// candidates, LLM drafts, OSINT results.
const (
	Campaigns       Resource = "campaigns"
	Contacts        Resource = "contacts"
	Recipients      Resource = "recipients"
	Templates       Resource = "templates"
	SendingProfiles Resource = "sending_profiles"
	Domains         Resource = "domains"
	Engines         Resource = "engines"
	APIKeys         Resource = "api_keys"
	Users           Resource = "users"
	Engagements     Resource = "engagements"
	Clients         Resource = "clients"
	AppProfiles     Resource = "app_profiles"
	DNSCredentials  Resource = "dns_credentials"
)

// All is the stable enum order used wherever quotas are listed (the quota GET
// returns Status items in exactly this order). It is also the authoritative
// validation set.
var All = []Resource{
	Campaigns,
	Contacts,
	Recipients,
	Templates,
	SendingProfiles,
	Domains,
	Engines,
	APIKeys,
	Users,
	Engagements,
	Clients,
	AppProfiles,
	DNSCredentials,
}

// Valid reports whether r is one of the known v1 resources.
func (r Resource) Valid() bool {
	switch r {
	case Campaigns, Contacts, Recipients, Templates, SendingProfiles, Domains,
		Engines, APIKeys, Users, Engagements, Clients, AppProfiles, DNSCredentials:
		return true
	default:
		return false
	}
}

// table maps a validated Resource to its backing table name. It panics on an
// unknown resource: every caller validates first (Valid or the DB CHECK), so a
// panic here means a programming error, never user input reaching SQL. Keeping
// the table names in a switch — not deriving them from the Resource string —
// guarantees only these literal identifiers are ever interpolated into a query.
func (r Resource) table() string {
	switch r {
	case Campaigns:
		return "campaigns"
	case Contacts:
		return "contacts"
	case Recipients:
		return "recipients"
	case Templates:
		return "templates"
	case SendingProfiles:
		return "sending_profiles"
	case Domains:
		return "domains"
	case Engines:
		return "engines"
	case APIKeys:
		return "api_keys"
	case Users:
		return "users"
	case Engagements:
		return "engagements"
	case Clients:
		return "clients"
	case AppProfiles:
		return "app_profiles"
	case DNSCredentials:
		return "dns_credentials"
	default:
		panic("quotas: table() called with unvalidated resource " + string(r))
	}
}

// Status is one resource's usage for a tenant. Limit is nil when the resource
// is uncapped (no quota row); otherwise it is the configured cap.
type Status struct {
	Resource Resource `json:"resource"`
	Used     int      `json:"used"`
	Limit    *int     `json:"limit"`
}

// ErrQuotaExceeded is returned by Guard.Check when a tenant has reached a
// resource's cap and enforcement is on. It carries the machine-readable triple
// so the HTTP layer can render it into the problem+json detail.
type ErrQuotaExceeded struct {
	Resource Resource
	Used     int
	Limit    int
}

func (e *ErrQuotaExceeded) Error() string {
	return fmt.Sprintf("quota exceeded for %s: used %d of %d", e.Resource, e.Used, e.Limit)
}
