// Package protocol defines the messages exchanged between agent and server.
// Every request is initiated by the agent.
package protocol

const (
	PathEnroll  = "/v1/enroll"    // server-authenticated TLS, one-time token
	PathCheckin = "/v1/checkin"   // mTLS
	PathRenew   = "/v1/renew"     // mTLS
	PathBlobs   = "/v1/blobs/"    // mTLS, followed by a SHA-256 in hex
	PathCA      = "/v1/ca"        // public: the CA certificate bundle
	PathRelease = "/v1/releases/" // public: <version>/<file>, verified by signature
)

const (
	DriftAlert     = "alert"
	DriftOverwrite = "overwrite"
)

// Result statuses.
const (
	StatusApplied        = "applied"
	StatusValidated      = "validated" // dry run passed
	StatusInvalid        = "validation_failed"
	StatusRolledBack     = "rolled_back"
	StatusRollbackFailed = "rollback_failed"
	StatusError          = "error"
)

type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	CSR      string `json:"csr"` // PEM
}

type CertResponse struct {
	AgentID     string `json:"agent_id"`
	Certificate string `json:"certificate"` // PEM
	CA          string `json:"ca"`          // PEM bundle
}

type RenewRequest struct {
	CSR string `json:"csr"`
}

type CheckinRequest struct {
	Hostname        string            `json:"hostname"`
	OS              string            `json:"os"`
	OSVersion       string            `json:"os_version"`
	Arch            string            `json:"arch"`
	Init            string            `json:"init"`
	AgentVersion    string            `json:"agent_version"`
	ServiceVersions map[string]string `json:"service_versions"`
	Files           map[string]string `json:"files"` // path -> SHA-256 on disk, "" if missing
	Drift           []Drift           `json:"drift,omitempty"`
	Results         []Result          `json:"results,omitempty"`
	Revision        string            `json:"revision"` // last desired-state revision seen
	WaitSeconds     int               `json:"wait_seconds"`
}

type CheckinResponse struct {
	Revision    string    `json:"revision"`
	Services    []Service `json:"services"`
	PollSeconds int       `json:"poll_seconds"`
	Renew       bool      `json:"renew,omitempty"` // renew the certificate now
	Update      *Update   `json:"update,omitempty"`
}

// Update names the agent version the host should run. The agent trusts only the
// signed manifest for it.
type Update struct {
	Version        string `json:"version"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
}

type Service struct {
	Name        string   `json:"name"`
	DriftPolicy string   `json:"drift_policy"`
	DryRun      bool     `json:"dry_run"`
	ClearCache  string   `json:"clear_cache_id,omitempty"` // a new non-empty ID requests one cache clear
	HealthTCP   []string `json:"health_tcp,omitempty"`
	Files       []File   `json:"files"`
}

type File struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Version int    `json:"version"`
	Absent  bool   `json:"absent,omitempty"` // explicit removal; omission never deletes
}

type Result struct {
	Service string            `json:"service"`
	Status  string            `json:"status"`
	Message string            `json:"message,omitempty"`
	Hashes  map[string]string `json:"hashes,omitempty"`
	Time    string            `json:"time"`
}

type Drift struct {
	Service string `json:"service"`
	Path    string `json:"path"`
	Want    string `json:"want"`
	Got     string `json:"got"`
}
