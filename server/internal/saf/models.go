// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"encoding/json"
	"time"
)

type Host struct {
	ID               string            `json:"id"`
	NodeKeyHash      string            `json:"node_key_hash,omitempty"`
	RelayTokenHash   string            `json:"relay_token_hash,omitempty"`
	HostIdentifier   string            `json:"host_identifier"`
	Hostname         string            `json:"hostname"`
	Platform         string            `json:"platform"` // linux | windows | darwin
	OSName           string            `json:"os_name"`
	OSVersion        string            `json:"os_version"`
	AgentVersion     string            `json:"agent_version"`
	HardwareModel    string            `json:"hardware_model,omitempty"`
	CPU              string            `json:"cpu,omitempty"`
	MemoryBytes      int64             `json:"memory_bytes,omitempty"`
	Group            string            `json:"group"`
	Tags             []string          `json:"tags"`
	IP               string            `json:"ip"`
	EnrolledAt       time.Time         `json:"enrolled_at"`
	LastSeen         time.Time         `json:"last_seen"`
	LastConfigAt     time.Time         `json:"last_config_at"`
	RealtimeSensor   bool              `json:"realtime_sensor"` // Tetragon relay attached
	RealtimeLastSeen time.Time         `json:"realtime_last_seen"`
	RealtimeVersion  string            `json:"realtime_version,omitempty"`
	Criticality      int               `json:"criticality"` // 1..4 business criticality of the asset
	Owner            string            `json:"owner,omitempty"`
	Meta             map[string]string `json:"meta,omitempty"`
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
}

type PathSpec struct {
	Path        string `json:"path"`        // osquery glob syntax: % = one level, %% = recursive
	Category    string `json:"category"`    // label shown in the console
	Criticality int    `json:"criticality"` // 1 low .. 4 critical
}

type Profile struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Platform       string     `json:"platform"` // linux | windows | darwin
	Paths          []PathSpec `json:"paths"`
	Excludes       []string   `json:"excludes"`
	Registry       []string   `json:"registry,omitempty"` // Windows registry keys (LIKE patterns)
	Groups         []string   `json:"groups"`             // host groups; "*" = all
	Realtime       bool       `json:"realtime"`           // push kernel-level (eBPF) policy
	Enforce        bool       `json:"enforce"`            // block writes from non allow-listed binaries
	AllowedWriters []string   `json:"allowed_writers"`    // binaries allowed to write when enforcing
	Frameworks     []string   `json:"frameworks"`         // pci, dora, iso27001, swift
	Enabled        bool       `json:"enabled"`
	Builtin        bool       `json:"builtin"`
	UpdatedAt      time.Time  `json:"updated_at"`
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
}

type Event struct {
	ID          string    `json:"id"`
	TS          time.Time `json:"ts"`
	Received    time.Time `json:"received"`
	HostID      string    `json:"host_id"`
	Hostname    string    `json:"hostname"`
	Group       string    `json:"group"`
	Source      string    `json:"source"` // osquery | ntfs | audit | ebpf | registry | baseline
	Path        string    `json:"path"`
	OldPath     string    `json:"old_path,omitempty"`
	Action      string    `json:"action"` // created|modified|deleted|attributes|moved|read|truncated
	RawAction   string    `json:"raw_action,omitempty"`
	Category    string    `json:"category"`
	ProfileID   string    `json:"profile_id,omitempty"`
	Criticality int       `json:"criticality"`
	SHA256      string    `json:"sha256,omitempty"`
	PrevSHA256  string    `json:"prev_sha256,omitempty"`
	Size        int64     `json:"size,omitempty"`
	Mode        string    `json:"mode,omitempty"`
	UID         string    `json:"uid,omitempty"`
	User        string    `json:"user,omitempty"`
	Process     string    `json:"process,omitempty"`
	PID         int64     `json:"pid,omitempty"`
	ParentProc  string    `json:"parent_process,omitempty"`
	Cmdline     string    `json:"cmdline,omitempty"`
	Container   string    `json:"container,omitempty"`
	Blocked     bool      `json:"blocked,omitempty"`
	Authorized  bool      `json:"authorized"`
	ChangeRef   string    `json:"change_ref,omitempty"`
	OffHours    bool      `json:"off_hours"`
	Risk        int       `json:"risk"`
	Severity    string    `json:"severity"`
	Rules       []string  `json:"rules,omitempty"`
	Mitre       []string  `json:"mitre,omitempty"`
	AlertID     string    `json:"alert_id,omitempty"`
	Suppressed  bool      `json:"suppressed,omitempty"`
	Reasons     []string  `json:"reasons,omitempty"`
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
	Path   string `json:"path"`
	Kind   string `json:"kind"` // modified | added | removed | metadata
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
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
	Parts          []string       `json:"parts,omitempty"`        // pending collection queries
	PartErrors     []string       `json:"part_errors,omitempty"`  // paths that could not be collected
	DriftParts     []string       `json:"drift_parts,omitempty"`  // pending drift queries
	DriftRows      []BaselineItem `json:"drift_rows,omitempty"`   // drift collection buffer
	LastCheckAt    time.Time      `json:"last_check_at,omitempty"`
	LastCheckQuery string         `json:"last_check_query,omitempty"`
	Drift          []DriftItem    `json:"drift,omitempty"`
	Error          string         `json:"error,omitempty"`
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
}

type Webhook struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Kind        string `json:"kind"` // generic | teams | slack
	MinSeverity string `json:"min_severity"`
	Enabled     bool   `json:"enabled"`
}

type Settings struct {
	OrgName         string    `json:"org_name"`
	RiskThreshold   int       `json:"risk_threshold"`
	BusinessStart   int       `json:"business_start"` // hour, local
	BusinessEnd     int       `json:"business_end"`
	BusinessDays    []int     `json:"business_days"` // 1=Mon..7=Sun
	Timezone        string    `json:"timezone"`
	AggregateMins   int       `json:"aggregate_minutes"`
	RetentionDays   int       `json:"retention_days"`
	Webhooks        []Webhook `json:"webhooks"`
	SyslogAddr      string    `json:"syslog_addr"`  // host:port
	SyslogProto     string    `json:"syslog_proto"` // udp | tcp
	ITSMToken       string    `json:"itsm_token"`
	AutoInvestigate bool      `json:"auto_investigate"`
	LLMEndpoint     string    `json:"llm_endpoint"` // OpenAI-compatible, on-premise
	LLMModel        string    `json:"llm_model"`
	LLMKey          string    `json:"llm_key"`
	LiveQuery       bool      `json:"live_query"`
	UpdatedAt       time.Time `json:"updated_at"`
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
