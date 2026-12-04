package api

import "github.com/jt13890/config-manager/internal/shared/protocol"

// Document kinds.
const (
	kUser       = "user"
	kSession    = "session" // id: token hash
	kToken      = "token"   // id: token hash
	kGroup      = "group"
	kHost       = "host"
	kConfig     = "config"
	kVersion    = "version"    // id: <config>/<number, zero padded>
	kSecret     = "secret"     // id: <scope>/<target>/<name>
	kDeployment = "deployment" // id: <host>/<time>-<random>
	kAudit      = "audit"      // id: <time>-<random>
	kSetting    = "setting"
)

const (
	scopeGroup = "group"
	scopeHost  = "host"
)

type User struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	Password    string `json:"password_hash"`
	TOTP        string `json:"totp,omitempty"`         // sealed
	TOTPPending string `json:"totp_pending,omitempty"` // sealed, awaiting confirmation
	TOTPCounter int64  `json:"totp_counter,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
	// Subject ties an identity provider account to issuer and subject. Such
	// accounts have no password; their role comes from the provider.
	Subject string `json:"subject,omitempty"`
}

type Session struct {
	User    string `json:"user"`
	Expires int64  `json:"expires"`
}

type Token struct {
	ID        string `json:"id"` // prefix of the hash, safe to show
	Group     string `json:"group"`
	Expires   int64  `json:"expires"`
	Used      int64  `json:"used,omitempty"`
	CreatedBy string `json:"created_by"`
}

// Settings can be set on a group and overridden on a host.
type Settings struct {
	Vars         map[string]string   `json:"vars,omitempty"`
	DriftPolicy  string              `json:"drift_policy,omitempty"`
	DryRun       *bool               `json:"dry_run,omitempty"`
	HealthTCP    map[string][]string `json:"health_tcp,omitempty"` // by service
	AgentVersion string              `json:"agent_version,omitempty"`
	// AllowDowngrade lets AgentVersion be older than what is installed.
	AllowDowngrade bool `json:"allow_downgrade,omitempty"`
}

type Group struct {
	Name string `json:"name"`
	Settings
}

type Host struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Group    string `json:"group"`
	Settings
	Hold       bool              `json:"hold,omitempty"` // never update the agent
	Revoked    bool              `json:"revoked,omitempty"`
	ClearCache map[string]string `json:"clear_cache,omitempty"` // service -> request id
	Enrolled   int64             `json:"enrolled"`
	CAGen      string            `json:"ca_generation"`
	CertExpiry int64             `json:"cert_expiry"`

	LastSeen    int64                      `json:"last_seen,omitempty"`
	Report      *protocol.CheckinRequest   `json:"report,omitempty"` // last check-in, without results
	LastResults map[string]protocol.Result `json:"last_results,omitempty"`
	RenderError map[string]string          `json:"render_error,omitempty"`
}

type Config struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Path    string `json:"path"`
	Scope   string `json:"scope"`  // group or host
	Target  string `json:"target"` // group name or host id
	Latest  int    `json:"latest"`
	Deleted bool   `json:"deleted,omitempty"` // unassigned; history is kept
}

// Version is immutable.
type Version struct {
	Config   string `json:"config"`
	Number   int    `json:"number"`
	Content  string `json:"content"`
	Template bool   `json:"template"`
	Absent   bool   `json:"absent,omitempty"` // remove the file from hosts
	Author   string `json:"author"`
	Comment  string `json:"comment,omitempty"`
	Time     string `json:"time"`
}

type Secret struct {
	Scope  string `json:"scope"`
	Target string `json:"target"`
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"` // sealed
}

type Deployment struct {
	Host     string `json:"host"`
	Hostname string `json:"hostname"`
	protocol.Result
}

type Audit struct {
	Time   string `json:"time"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type Setting struct {
	AgentVersion   string `json:"agent_version,omitempty"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
}
