// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/preflight"
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/sigstore"

	"encoding/json"
	"time"
)

type Host struct {
	ID                 string            `json:"id"`
	NodeKeyHash        string            `json:"node_key_hash,omitempty"`
	RelayTokenHash     string            `json:"relay_token_hash,omitempty"`
	HostIdentifier     string            `json:"host_identifier"`
	Hostname           string            `json:"hostname"`
	Platform           string            `json:"platform"` // linux | windows | darwin
	OSName             string            `json:"os_name"`
	OSVersion          string            `json:"os_version"`
	AgentVersion       string            `json:"agent_version"`
	HardwareModel      string            `json:"hardware_model,omitempty"`
	CPU                string            `json:"cpu,omitempty"`
	MemoryBytes        int64             `json:"memory_bytes,omitempty"`
	Group              string            `json:"group"`
	Tags               []string          `json:"tags"`
	IP                 string            `json:"ip"`
	EnrolledAt         time.Time         `json:"enrolled_at"`
	LastSeen           time.Time         `json:"last_seen"`
	LastConfigAt       time.Time         `json:"last_config_at"`
	RealtimeSensor     bool              `json:"realtime_sensor"`        // Tetragon relay attached
	AgentKind          string            `json:"agent_kind,omitempty"`   // native (SENTINEL agent) | osquery
	AgentStatus        map[string]any    `json:"agent_status,omitempty"` // native agent telemetry
	AgentStatusAt      time.Time         `json:"agent_status_at,omitempty"`
	InventoryCheckedAt time.Time         `json:"inventory_checked_at,omitempty"`
	AgentCommands      []AgentCommand    `json:"agent_commands,omitempty"`
	AttestAK           string            `json:"attest_ak,omitempty"`   // TPM attestation key (PEM), pinned at the first quote
	Attestation        *HostAttestation  `json:"attestation,omitempty"` // last TPM / IMA attestation
	AgentTamperAlerted bool              `json:"agent_tamper_alerted,omitempty"`
	AgentLog           []AgentLogLine    `json:"agent_log,omitempty"` // agent warnings and errors (osquery status log)
	Preflight          *preflight.Report `json:"preflight,omitempty"` // eBPF sensor readiness (relay)
	RealtimeLastSeen   time.Time         `json:"realtime_last_seen"`
	RealtimeVersion    string            `json:"realtime_version,omitempty"`
	Criticality        int               `json:"criticality"` // 1..4 business criticality of the asset
	Owner              string            `json:"owner,omitempty"`
	Meta               map[string]string `json:"meta,omitempty"`
	HealthAlertID      string            `json:"health_alert_id,omitempty"` // open "agent silent" alert (PCI 10.7.2)
	Virtual            bool              `json:"virtual,omitempty"`         // e.g. monitored payment page
}

type EnrollSecret struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Secret    string    `json:"secret"`
	Group     string    `json:"group"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	Revoked   bool      `json:"revoked"`
}

type User struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	Name       string    `json:"name"`
	Email      string    `json:"email"`
	Role       string    `json:"role"` // admin | analyst | auditor
	PassHash   string    `json:"pass_hash"`
	CreatedAt  time.Time `json:"created_at"`
	LastLogin  time.Time `json:"last_login"`
	Disabled   bool      `json:"disabled"`
	MustChange bool      `json:"must_change"`
	FailCount  int       `json:"fail_count"`
	LockedTill time.Time `json:"locked_till"`

	PasswordChangedAt time.Time `json:"password_changed_at"`
	PassHistory       []string  `json:"pass_history,omitempty"` // last 4 hashes (PCI DSS 8.3.7)
	MFAEnabled        bool      `json:"mfa_enabled"`
	Scope             []string  `json:"scope,omitempty"`       // tenant (MSSP): host groups visible to the account; empty = all
	MFASecret         string    `json:"mfa_secret,omitempty"`  // AES-GCM sealed TOTP secret
	MFAPending        string    `json:"mfa_pending,omitempty"` // sealed secret awaiting confirmation
	MFALastStep       int64     `json:"mfa_last_step,omitempty"`
	DisabledReason    string    `json:"disabled_reason,omitempty"`
	SSOSubject        string    `json:"sso_subject,omitempty"`   // issuer|sub of the federated identity
	SSOGroups         []string  `json:"sso_groups,omitempty"`    // groups seen at the last SSO login
	BreakGlass        bool      `json:"break_glass,omitempty"`   // password login kept when SSO is enforced
	DirectoryDN       string    `json:"directory_dn,omitempty"`  // account of the corporate directory (AD/LDAP)
	DirectorySID      string    `json:"directory_sid,omitempty"` // objectSid (AD)
}

type PathSpec struct {
	Path        string `json:"path"`        // osquery glob syntax: % = one level, %% = recursive
	Category    string `json:"category"`    // label shown in the console
	Criticality int    `json:"criticality"` // 1 low .. 4 critical
}

type Profile struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Description    string         `json:"description"`
	Platform       string         `json:"platform"` // linux | windows | darwin
	Paths          []PathSpec     `json:"paths"`
	Excludes       []string       `json:"excludes"`
	Registry       []string       `json:"registry,omitempty"`    // Windows registry keys (LIKE patterns)
	Groups         []string       `json:"groups"`                // host groups; "*" = all
	Realtime       bool           `json:"realtime"`              // push kernel-level (eBPF) policy
	Enforce        bool           `json:"enforce"`               // block writes from non allow-listed binaries
	AllowedWriters []string       `json:"allowed_writers"`       // binaries allowed to write when enforcing
	Frameworks     []string       `json:"frameworks"`            // pci, dora, iso27001, swift
	CaptureContent bool           `json:"capture_content"`       // keep versions of text files and show diffs
	NoDiff         []string       `json:"nodiff,omitempty"`      // globs never captured (secrets)
	LogPaths       []string       `json:"log_paths,omitempty"`   // audit logs protected against truncation (PCI 10.3.4)
	Inventories    []DirInventory `json:"inventories,omitempty"` // expected content of sensitive directories
	Enabled        bool           `json:"enabled"`
	Builtin        bool           `json:"builtin"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

type RuleMatch struct {
	Path    string `json:"path,omitempty"`    // glob (*, **)
	Action  string `json:"action,omitempty"`  // created|modified|deleted|attributes|moved|read|any
	Process string `json:"process,omitempty"` // glob on executable
	User    string `json:"user,omitempty"`
	Group   string `json:"group,omitempty"`
	Source  string `json:"source,omitempty"`
}

type Rule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Match       RuleMatch `json:"match"`
	Effect      string    `json:"effect"` // alert | suppress | escalate
	Severity    string    `json:"severity,omitempty"`
	RiskBoost   int       `json:"risk_boost"`
	Mitre       []string  `json:"mitre,omitempty"`
	Enabled     bool      `json:"enabled"`
	Builtin     bool      `json:"builtin"`
	Hits        int       `json:"hits"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Change struct {
	ID          string    `json:"id"`
	Ref         string    `json:"ref"`    // CHG0012345, OPS-123
	Source      string    `json:"source"` // servicenow | jira | manual
	Title       string    `json:"title"`
	Description string    `json:"description,omitempty"`
	Requester   string    `json:"requester"`
	Approver    string    `json:"approver"`
	State       string    `json:"state"` // approved | pending | rejected | closed
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	Hosts       string    `json:"hosts"` // glob on hostname or group:<name>
	Paths       string    `json:"paths"` // glob(s), comma separated
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Matched     int       `json:"matched"`
	Link        string    `json:"link,omitempty"`
	Recurrence  string    `json:"recurrence,omitempty"` // "" | daily | weekly | monthly_nth
	RecurDays   []int     `json:"recur_days,omitempty"` // weekly: 1=Mon..7=Sun ; monthly_nth: weekday
	RecurNth    int       `json:"recur_nth,omitempty"`  // monthly_nth: 1..4, -1 = last (e.g. 2nd Tuesday = Patch Tuesday)
	RecurUntil  time.Time `json:"recur_until,omitempty"`
	AutoPromote bool      `json:"auto_promote"` // promote covered changes into the signed baseline
}

type Event struct {
	ID          string             `json:"id"`
	Archived    bool               `json:"archived,omitempty"` // read back from the archive
	TS          time.Time          `json:"ts"`
	Received    time.Time          `json:"received"`
	HostID      string             `json:"host_id"`
	Hostname    string             `json:"hostname"`
	Group       string             `json:"group"`
	Source      string             `json:"source"` // osquery | ntfs | audit | ebpf | registry | baseline
	Path        string             `json:"path"`
	OldPath     string             `json:"old_path,omitempty"`
	Action      string             `json:"action"` // created|modified|deleted|attributes|moved|read|truncated
	RawAction   string             `json:"raw_action,omitempty"`
	Category    string             `json:"category"`
	ProfileID   string             `json:"profile_id,omitempty"`
	Criticality int                `json:"criticality"`
	SHA256      string             `json:"sha256,omitempty"`
	PrevSHA256  string             `json:"prev_sha256,omitempty"`
	Size        int64              `json:"size,omitempty"`
	Mode        string             `json:"mode,omitempty"`
	UID         string             `json:"uid,omitempty"`
	User        string             `json:"user,omitempty"`
	Process     string             `json:"process,omitempty"`
	PID         int64              `json:"pid,omitempty"`
	ParentProc  string             `json:"parent_process,omitempty"`
	Cmdline     string             `json:"cmdline,omitempty"`
	Container   string             `json:"container,omitempty"`
	Pod         *PodInfo           `json:"pod,omitempty"`            // Kubernetes / container context of the writer
	ProcessSHA  string             `json:"process_sha256,omitempty"` // fingerprint of the writing executable
	Identity    *UserIdentity      `json:"identity,omitempty"`       // account and logon session of the author (native agent)
	Directory   *DirectoryIdentity `json:"directory,omitempty"`      // what the corporate directory says about the author
	Changes     []string           `json:"changes,omitempty"`        // what changed (content, mode, owner, acl, streams, flags, xattrs, label, caps, link, nlink…)
	Meta        *FileMeta          `json:"meta,omitempty"`           // advanced metadata after the change
	PrevMeta    *FileMeta          `json:"prev_meta,omitempty"`      // … and before
	Findings    []Finding          `json:"findings,omitempty"`       // security conclusions of the agent
	Package     *PackageCheck      `json:"package,omitempty"`        // comparison with the installing package
	Signature   *SignatureCheck    `json:"signature,omitempty"`      // Authenticode
	Ransom      *RansomEvidence    `json:"ransomware,omitempty"`
	Blocked     bool               `json:"blocked,omitempty"`
	Authorized  bool               `json:"authorized"`
	ChangeRef   string             `json:"change_ref,omitempty"`
	OffHours    bool               `json:"off_hours"`
	Risk        int                `json:"risk"`
	Severity    string             `json:"severity"`
	Rules       []string           `json:"rules,omitempty"`
	Mitre       []string           `json:"mitre,omitempty"`
	AlertID     string             `json:"alert_id,omitempty"`
	Suppressed  bool               `json:"suppressed,omitempty"`
	Reasons     []string           `json:"reasons,omitempty"`
	Reputation  string             `json:"reputation,omitempty"` // trusted | malicious
	VersionID   string             `json:"version_id,omitempty"` // captured content version
	DiffSummary string             `json:"diff_summary,omitempty"`
	Inode       int64              `json:"inode,omitempty"`
	// database objects: definitions sent by the agent (stored as versions)
	content, prevContent string
}

type Note struct {
	TS     time.Time `json:"ts"`
	Author string    `json:"author"`
	Text   string    `json:"text"`
}

type Analysis struct {
	Verdict     string    `json:"verdict"` // suspicious | likely_benign | malicious | needs_review
	Confidence  int       `json:"confidence"`
	Summary     string    `json:"summary"`
	Hypotheses  []string  `json:"hypotheses"`
	Actions     []string  `json:"actions"`
	Mitre       []string  `json:"mitre"`
	Context     []string  `json:"context"` // context collected automatically by the agent
	GeneratedBy string    `json:"generated_by"`
	GeneratedAt time.Time `json:"generated_at"`
	// on-premise AI investigation
	Evidence       []string  `json:"evidence,omitempty"`
	AITrace        []AIStep  `json:"ai_trace,omitempty"`
	AIModel        string    `json:"ai_model,omitempty"`
	AIAt           time.Time `json:"ai_at,omitempty"`
	AIMillis       int64     `json:"ai_ms,omitempty"`
	AIError        string    `json:"ai_error,omitempty"`
	AIDisagreement string    `json:"ai_disagreement,omitempty"`
}

type Alert struct {
	ID          string    `json:"id"`
	Seq         int       `json:"seq"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	HostID      string    `json:"host_id"`
	Hostname    string    `json:"hostname"`
	Group       string    `json:"group"`
	Title       string    `json:"title"`
	Path        string    `json:"path"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"`
	Risk        int       `json:"risk"`
	Status      string    `json:"status"` // new | acknowledged | investigating | resolved | false_positive | authorized
	Assignee    string    `json:"assignee,omitempty"`
	EventIDs    []string  `json:"event_ids"`
	Count       int       `json:"count"`
	Mitre       []string  `json:"mitre,omitempty"`
	Rules       []string  `json:"rules,omitempty"`
	Analysis    *Analysis `json:"analysis,omitempty"`
	Notes       []Note    `json:"notes,omitempty"`
	AckAt       time.Time `json:"ack_at,omitempty"`
	ResolvedAt  time.Time `json:"resolved_at,omitempty"`
	Resolution  string    `json:"resolution,omitempty"`
	TicketRef   string    `json:"ticket_ref,omitempty"`
	Investigate []string  `json:"investigate,omitempty"` // distributed query ids
	Kind        string    `json:"kind,omitempty"`        // "" (FIM) | health | payment_page | csp
	Incident    *Incident `json:"incident,omitempty"`
}

// Incident tracks DORA major ICT-related incident reporting (RTS JC 2024/33).
type Incident struct {
	Major              bool      `json:"major"`
	Criteria           []string  `json:"criteria"`
	DetectedAt         time.Time `json:"detected_at"`
	ClassifiedAt       time.Time `json:"classified_at"`
	ClassifiedBy       string    `json:"classified_by"`
	InitialDue         time.Time `json:"initial_due"`
	InitialSentAt      time.Time `json:"initial_sent_at,omitempty"`
	IntermediateDue    time.Time `json:"intermediate_due,omitempty"`
	IntermediateSentAt time.Time `json:"intermediate_sent_at,omitempty"`
	FinalDue           time.Time `json:"final_due,omitempty"`
	FinalSentAt        time.Time `json:"final_sent_at,omitempty"`
	Reference          string    `json:"reference,omitempty"`
}

type BaselineItem struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   string `json:"mode"`
	UID    string `json:"uid"`
	GID    string `json:"gid"`
	Mtime  int64  `json:"mtime"`
}

type DriftItem struct {
	Path    string        `json:"path"`
	Kind    string        `json:"kind"` // modified | added | removed | metadata
	Before  string        `json:"before,omitempty"`
	After   string        `json:"after,omitempty"`
	Current *BaselineItem `json:"current,omitempty"`
}

// Promotion records an accepted change folded into a new baseline version.
type Promotion struct {
	Path          string        `json:"path"`
	Item          *BaselineItem `json:"item,omitempty"` // nil = removed from the baseline
	Justification string        `json:"justification"`
	Ticket        string        `json:"ticket,omitempty"`
	By            string        `json:"by"`
	At            time.Time     `json:"at"`
}

type Baseline struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	HostID         string         `json:"host_id"`
	Hostname       string         `json:"hostname"`
	ProfileID      string         `json:"profile_id"`
	CreatedAt      time.Time      `json:"created_at"`
	CreatedBy      string         `json:"created_by"`
	Status         string         `json:"status"` // collecting | signed | error
	Items          []BaselineItem `json:"items"`
	Manifest       []byte         `json:"manifest,omitempty"`
	ManifestSHA256 string         `json:"manifest_sha256"`
	Signature      string         `json:"signature"`
	KeyFingerprint string         `json:"key_fingerprint"`
	QueryID        string         `json:"query_id"`
	Parts          []string       `json:"parts,omitempty"`       // pending collection queries
	PartErrors     []string       `json:"part_errors,omitempty"` // paths that could not be collected
	DriftParts     []string       `json:"drift_parts,omitempty"` // pending drift queries
	DriftRows      []BaselineItem `json:"drift_rows,omitempty"`  // drift collection buffer
	LastCheckAt    time.Time      `json:"last_check_at,omitempty"`
	LastCheckQuery string         `json:"last_check_query,omitempty"`
	Drift          []DriftItem    `json:"drift,omitempty"`
	Error          string         `json:"error,omitempty"`
	Version        int            `json:"version"`
	ParentID       string         `json:"parent_id,omitempty"`
	ParentSHA256   string         `json:"parent_sha256,omitempty"`
	Superseded     bool           `json:"superseded,omitempty"`
	Promotions     []Promotion    `json:"promotions,omitempty"`      // accepted in this version
	PendingPromote []Promotion    `json:"pending_promote,omitempty"` // queued auto-promotions
	Golden         bool           `json:"golden,omitempty"`          // reference build for its profile and group
	GoldenBy       string         `json:"golden_by,omitempty"`
	GoldenExclude  []string       `json:"golden_exclude,omitempty"` // host-specific paths ignored in comparisons
	Auto           bool           `json:"auto,omitempty"`           // created automatically at enrolment
}

type DistQuery struct {
	ID        string            `json:"id"`
	HostID    string            `json:"host_id"`
	SQL       string            `json:"sql"`
	Purpose   string            `json:"purpose"` // baseline | drift | investigate | live | carve
	RefID     string            `json:"ref_id,omitempty"`
	Label     string            `json:"label,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	CreatedBy string            `json:"created_by"`
	Status    string            `json:"status"` // pending | sent | done | error | expired
	SentAt    time.Time         `json:"sent_at,omitempty"`
	DoneAt    time.Time         `json:"done_at,omitempty"`
	Rows      []json.RawMessage `json:"rows,omitempty"`
	Error     string            `json:"error,omitempty"`
}

type Carve struct {
	ID         string    `json:"id"`
	SessionID  string    `json:"session_id"`
	RequestID  string    `json:"request_id"`
	CarveID    string    `json:"carve_id"`
	HostID     string    `json:"host_id"`
	Hostname   string    `json:"hostname"`
	Path       string    `json:"path"`
	BlockCount int       `json:"block_count"`
	BlockSize  int       `json:"block_size"`
	CarveSize  int64     `json:"carve_size"`
	Received   int       `json:"received"`
	Status     string    `json:"status"` // pending | receiving | complete | error
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
	SHA256     string    `json:"sha256,omitempty"`
	Purpose    string    `json:"purpose,omitempty"` // "" forensic | content
	RefID      string    `json:"ref_id,omitempty"`  // event or baseline id
	Files      int       `json:"files,omitempty"`
}

// FileVersion is a captured content version of a monitored text file.
type FileVersion struct {
	ID         string    `json:"id"`
	HostID     string    `json:"host_id"`
	Hostname   string    `json:"hostname"`
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	CapturedAt time.Time `json:"captured_at"`
	EventID    string    `json:"event_id,omitempty"`
	PrevID     string    `json:"prev_id,omitempty"`
	Binary     bool      `json:"binary"`
	Redacted   int       `json:"redacted"` // number of masked secret values
	Added      int       `json:"added"`
	Removed    int       `json:"removed"`
	Findings   []string  `json:"findings,omitempty"`   // suspicious content spotted by the agent
	Restorable bool      `json:"restorable,omitempty"` // an exact copy is kept (sealed) for rollback
}

// HashEntry is a file reputation (known-good or known-bad fingerprint).
type HashEntry struct {
	SHA256  string    `json:"sha256"`
	Verdict string    `json:"verdict"` // trusted | malicious
	Label   string    `json:"label"`
	Source  string    `json:"source"`
	AddedAt time.Time `json:"added_at"`
	AddedBy string    `json:"added_by"`
}

// Approval implements the four-eyes principle for sensitive operations.
type Approval struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Summary     string    `json:"summary"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Body        string    `json:"body"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	Status      string    `json:"status"` // pending | approved | rejected | expired | failed
	DecidedBy   string    `json:"decided_by,omitempty"`
	DecidedAt   time.Time `json:"decided_at,omitempty"`
	Comment     string    `json:"comment,omitempty"`
	Result      string    `json:"result,omitempty"`
}

// PaymentPage is an e-commerce/online-banking payment page monitored for
// script and HTTP header tampering (PCI DSS 6.4.3 / 11.6.1).
type PaymentPage struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	URL         string            `json:"url"`
	IntervalMin int               `json:"interval_min"`
	Enabled     bool              `json:"enabled"`
	HostID      string            `json:"host_id"` // virtual host carrying events/alerts
	ReportToken string            `json:"report_token"`
	Headers     map[string]string `json:"headers"` // authorized security header values
	Scripts     []PageScript      `json:"scripts"`
	LastScanAt  time.Time         `json:"last_scan_at"`
	LastStatus  string            `json:"last_status"`
	LastError   string            `json:"last_error,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	CreatedBy   string            `json:"created_by"`
	CSPReports  int               `json:"csp_reports"`
	Runtime     bool              `json:"runtime"`    // also analyse in a real headless browser
	CardTest    bool              `json:"card_test"`  // type a test card number to catch skimmers
	Origins     []PageOrigin      `json:"origins"`    // network destinations observed at runtime
	RuntimeAt   time.Time         `json:"runtime_at"` //
	RuntimeErr  string            `json:"runtime_error,omitempty"`
	GuardMin    int               `json:"guard_min"` // distinct client sessions before a guard alert
	GuardAt     time.Time         `json:"guard_at"`  // last report from the in-page guard
}

// PageOrigin is a network destination contacted by a payment page.
type PageOrigin struct {
	Origin    string    `json:"origin"`
	Types     []string  `json:"types"` // script, xhr, fetch, beacon, image, websocket, form…
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Status    string    `json:"status"` // pending | authorized | rejected
	Source    string    `json:"source"` // browser | guard | csp-report
	Sightings int       `json:"sightings"`
	Note      string    `json:"note,omitempty"`
}

type PageScript struct {
	Key           string    `json:"key"` // src URL or inline:<sha>
	Src           string    `json:"src,omitempty"`
	Inline        bool      `json:"inline"`
	SHA256        string    `json:"sha256"`
	SRI           string    `json:"sri,omitempty"`
	SRIValid      *bool     `json:"sri_valid,omitempty"`
	Size          int       `json:"size"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	Present       bool      `json:"present"`
	Status        string    `json:"status"` // pending | authorized | rejected
	Justification string    `json:"justification,omitempty"`
	AuthorizedBy  string    `json:"authorized_by,omitempty"`
	AuthorizedAt  time.Time `json:"authorized_at,omitempty"`
	AuthorizedSHA string    `json:"authorized_sha,omitempty"`
	Source        string    `json:"source,omitempty"`  // scan | browser | guard | csp-report
	Runtime       bool      `json:"runtime,omitempty"` // seen only at execution time (absent from served HTML)
	Sightings     int       `json:"sightings,omitempty"`
}

// Seal is the signed daily fingerprint of an event segment (PCI DSS 10.3.4).
type Seal struct {
	Day       string    `json:"day"`
	File      string    `json:"file"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	SealedAt  time.Time `json:"sealed_at"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
	Signature string    `json:"signature"`
	// SLH-DSA-SHA2-128s (FIPS 205) over Hash: resists a quantum adversary
	PQSignature string `json:"pq_signature,omitempty"`
}

type Webhook struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Kind        string `json:"kind"` // generic | teams | slack
	MinSeverity string `json:"min_severity"`
	Enabled     bool   `json:"enabled"`
}

type Settings struct {
	OrgName             string                 `json:"org_name"`
	RiskThreshold       int                    `json:"risk_threshold"`
	BusinessStart       int                    `json:"business_start"` // hour, local
	BusinessEnd         int                    `json:"business_end"`
	BusinessDays        []int                  `json:"business_days"` // 1=Mon..7=Sun
	Timezone            string                 `json:"timezone"`
	AggregateMins       int                    `json:"aggregate_minutes"`
	RetentionDays       int                    `json:"retention_days"`
	ArchiveCompressDays int                    `json:"archive_compress_days,omitempty"` // sealed segments compressed after N days (7)
	Webhooks            []Webhook              `json:"webhooks"`
	SyslogAddr          string                 `json:"syslog_addr"`  // host:port
	SyslogProto         string                 `json:"syslog_proto"` // udp | tcp
	ITSMToken           string                 `json:"itsm_token"`
	AutoInvestigate     bool                   `json:"auto_investigate"`
	LLMEndpoint         string                 `json:"llm_endpoint"` // OpenAI-compatible, on-premise
	LLMModel            string                 `json:"llm_model"`
	LLMKey              string                 `json:"llm_key"`                         // sealed at rest
	SigstoreTrustedRoot string                 `json:"sigstore_trusted_root,omitempty"` // trusted_root.json of a private instance ("" = public instance)
	SigstoreIdentities  []sigstore.Identity    `json:"sigstore_identities,omitempty"`   // accepted CI signers
	SigstoreKeys        []SigstoreKey          `json:"sigstore_keys,omitempty"`         // declared signing keys
	ProvenancePaths     string                 `json:"provenance_paths,omitempty"`      // globs where binaries need a known provenance
	TSAURL              string                 `json:"tsa_url,omitempty"`               // RFC 3161 time-stamping authority for the seals
	TSACAPEM            string                 `json:"tsa_ca_pem,omitempty"`            // its root (PEM): tokens are then "trusted"
	AttestHours         int                    `json:"attest_hours,omitempty"`          // TPM attestation of Linux agents every N hours (0 = on demand)
	NoRollbackCopy      bool                   `json:"no_rollback_copy,omitempty"`      // do not keep the exact (sealed) copy of captured versions
	ContentLanguage     string                 `json:"content_language,omitempty"`      // fr | en: texts written by the on-premise AI
	LLMProvider         string                 `json:"llm_provider"`                    // openai (Ollama, vLLM, llama.cpp, LocalAI…) | azure
	LLMCA               string                 `json:"llm_ca,omitempty"`                // PEM of the internal CA of the inference server
	LLMTimeoutSec       int                    `json:"llm_timeout_sec"`
	LLMMaxSteps         int                    `json:"llm_max_steps"`
	LLMConcurrency      int                    `json:"llm_concurrency"`
	LLMMinSeverity      string                 `json:"llm_min_severity"` // automatic investigation threshold
	LLMHostChecks       bool                   `json:"llm_host_checks"`  // allow read-only live checks on endpoints
	LLMPseudonymize     bool                   `json:"llm_pseudonymize"`
	LiveQuery           bool                   `json:"live_query"`
	UpdatedAt           time.Time              `json:"updated_at"`
	SchemaVersion       int                    `json:"schema_version"`
	SyslogCA            string                 `json:"syslog_ca,omitempty"` // PEM, for syslog over TLS (RFC 5425)
	HealthMinutes       int                    `json:"health_minutes"`      // agent silence before a 10.7.2 alert
	RequireMFA          bool                   `json:"require_mfa"`         // PCI DSS 8.4.2
	FourEyes            bool                   `json:"four_eyes"`           // segregation of duties
	AutoPromote         bool                   `json:"auto_promote"`        // fold approved changes into baselines
	ContentMaxKB        int                    `json:"content_max_kb"`      // max size of captured text files
	KeepSuppressed      bool                   `json:"keep_suppressed"`
	SSO                 SSOSettings            `json:"sso"`
	AgentPolicies       map[string]AgentPolicy `json:"agent_policies,omitempty"` // native agents, per group ("*" = default)
	SCMExceptions       []SCMException         `json:"scm_exceptions,omitempty"` // accepted deviations from the configuration benchmark
	Directory           DirectorySettings      `json:"directory"`                // Active Directory / LDAP / LDAPS
	AutoBaseline        bool                   `json:"auto_baseline"`            // signed baseline at first enrolment
	BrowserPath         string                 `json:"browser_path"`             // Chromium for runtime page analysis
	BrowserProxy        string                 `json:"browser_proxy"`            // egress proxy used by that browser
	Collectors          []Collector            `json:"collectors"`               // DMZ report collectors (pulled)
}

type AuditEntry struct {
	Seq      int64     `json:"seq"`
	TS       time.Time `json:"ts"`
	Actor    string    `json:"actor"`
	IP       string    `json:"ip,omitempty"`
	Action   string    `json:"action"`
	Target   string    `json:"target,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// AgentLogLine is a warning or error reported by an agent about itself.
type AgentLogLine struct {
	At       time.Time `json:"at"`
	Severity int       `json:"severity"` // 1 warning, 2 error, 3 fatal
	Message  string    `json:"message"`
	Where    string    `json:"where,omitempty"`
}

// UserIdentity is the account and logon session behind a change, as the
// native agent reports it (see agent.Identity).
type UserIdentity struct {
	Account    string `json:"account,omitempty"`
	ID         string `json:"id,omitempty"`
	Kind       string `json:"kind,omitempty"` // local | domain | directory | entra | system | service | unknown
	Domain     string `json:"domain,omitempty"`
	UPN        string `json:"upn,omitempty"`
	Human      string `json:"human,omitempty"`
	HumanKind  string `json:"human_kind,omitempty"`
	Elevation  string `json:"elevation,omitempty"`
	Logon      string `json:"logon,omitempty"`
	Session    string `json:"session,omitempty"`
	Remote     string `json:"remote,omitempty"`
	RemoteHost string `json:"remote_host,omitempty"`
	TTY        string `json:"tty,omitempty"`
	Service    string `json:"service,omitempty"`
	LogonTime  int64  `json:"logon_time,omitempty"`
	Auth       string `json:"auth,omitempty"`
	LogonSrv   string `json:"logon_server,omitempty"`
}

// FileMeta is the advanced metadata of a file (native agent).
type FileMeta struct {
	Mode    string  `json:"mode,omitempty"`
	UID     string  `json:"uid,omitempty"`
	GID     string  `json:"gid,omitempty"`
	Owner   string  `json:"owner,omitempty"`
	ACL     string  `json:"acl,omitempty"`
	Streams string  `json:"streams,omitempty"`
	Flags   string  `json:"flags,omitempty"`
	Xattrs  string  `json:"xattrs,omitempty"`
	Label   string  `json:"label,omitempty"`
	Caps    string  `json:"caps,omitempty"`
	Link    string  `json:"link,omitempty"`
	Nlink   uint32  `json:"nlink,omitempty"`
	Mtime   int64   `json:"mtime_ns,omitempty"`
	Ctime   int64   `json:"ctime_ns,omitempty"`
	Btime   int64   `json:"btime_ns,omitempty"`
	Entropy float64 `json:"entropy,omitempty"`
	Magic   string  `json:"magic,omitempty"`
}

// Finding is a security conclusion drawn by the agent on one change.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

type PackageCheck struct {
	Manager string `json:"manager"`
	Package string `json:"package,omitempty"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

type SignatureCheck struct {
	Status string `json:"status"`
	Signer string `json:"signer,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type RansomEvidence struct {
	Files       int      `json:"files"`
	HighEntropy int      `json:"high_entropy"`
	Extensions  int      `json:"extensions"`
	Notes       int      `json:"notes"`
	Renamed     int      `json:"renamed"`
	Deleted     int      `json:"deleted"`
	Decoys      int      `json:"decoys"`
	Dirs        int      `json:"dirs"`
	WindowSec   int      `json:"window_s"`
	Trigger     string   `json:"trigger"`
	Sample      []string `json:"sample"`
	Response    string   `json:"response"`
	Result      string   `json:"result,omitempty"`
}

// DirInventory is the expected content of a sensitive directory: any other
// file is reported, and a required file that disappears too.
type DirInventory struct {
	Dir         string   `json:"dir"`
	Allowed     []string `json:"allowed"`  // name patterns allowed (glob); empty = only the required files
	Required    []string `json:"required"` // names that must be present
	Description string   `json:"description,omitempty"`
}

// PodInfo is the container / Kubernetes context of the writer of a file.
type PodInfo struct {
	Runtime   string `json:"runtime"`
	Pod       string `json:"pod,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	UID       string `json:"uid,omitempty"`
}
