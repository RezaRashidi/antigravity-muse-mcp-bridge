// Package store provides SQLite-backed task queue, message, artifact, upload, session, and audit persistence.
package store

import (
	"encoding/json"
	"time"
)

const (
	StatusQueued     = "queued"
	StatusRunning    = "running"
	StatusNeedsInput = "needs_input"
	StatusDone       = "done"
	StatusFailed     = "failed"
	StatusCanceled   = "canceled"

	PriorityLow    = 0
	PriorityNormal = 1
	PriorityHigh   = 2
	PriorityUrgent = 3

	NotifyModeNever  = "never"
	NotifyModeAuto   = "auto"
	NotifyModeAlways = "always"

	NotifyStatusPending = "pending"
	NotifyStatusSending = "sending"
	NotifyStatusSent    = "sent"
	NotifyStatusSkipped = "skipped"
	NotifyStatusFailed  = "failed"
)

// IsMediaKind reports whether kind normally produces media output files and requires artifact_ids on done unless no_artifact=true.
func IsMediaKind(kind string) bool {
	switch kind {
	case "media_task", "generate_image", "edit_image", "generate_video", "text_to_speech":
		return true
	default:
		return false
	}
}

// ParsePriority maps string/numeric priority names to 0..3 (default PriorityNormal=1).
func ParsePriority(raw string) (int, bool) {
	switch raw {
	case "", "normal", "1":
		return PriorityNormal, true
	case "low", "0":
		return PriorityLow, true
	case "high", "2":
		return PriorityHigh, true
	case "urgent", "3":
		return PriorityUrgent, true
	default:
		return PriorityNormal, false
	}
}

// AllowedMuseKinds lists the 9 task templates supported by Muse's worker.
var AllowedMuseKinds = map[string]bool{
	"generate_image": true,
	"edit_image":     true,
	"generate_video": true,
	"text_to_speech": true,
	"transcribe":     true,
	"research":       true,
	"code_task":      true,
	"browser_task":   true,
	"document_task":  true,
}

// AllowedAgyKinds lists the task templates supported by Antigravity on the server.
var AllowedAgyKinds = map[string]bool{
	"code_task":  true,
	"research":   true,
	"review":     true,
	"media_task": true,
	"general":    true,
}

// Task represents one async job exchanged between Muse and Antigravity.
type Task struct {
	ID                    string          `json:"task_id"`
	ParentTaskID          string          `json:"parent_task_id,omitempty"`
	RootTaskID            string          `json:"root_task_id,omitempty"`
	HopCount              int             `json:"hop_count"`
	IdempotencyKey        string          `json:"idempotency_key,omitempty"`
	FromRole              string          `json:"from"`
	ToRole                string          `json:"to"`
	Kind                  string          `json:"kind"`
	Status                string          `json:"status"`
	Priority              int             `json:"priority"`
	DeadlineAt            string          `json:"deadline_at,omitempty"`
	Prompt                string          `json:"prompt"`
	Params                json.RawMessage `json:"params,omitempty"`
	ProjectKey            string          `json:"project_key,omitempty"`
	GitBranch             string          `json:"git_branch,omitempty"`
	Model                 string          `json:"model,omitempty"`
	ArtifactIDs           []string        `json:"artifact_ids,omitempty"`
	AgyConversationID     string          `json:"agy_conversation_id,omitempty"`
	NotifyMode            string          `json:"notify_mode,omitempty"`
	OriginConversationID  string          `json:"origin_conversation_id,omitempty"`
	ResultFetchedAt       string          `json:"-"`
	ArchivedAt            string          `json:"archived_at,omitempty"`
	RequiresHumanApproval bool            `json:"requires_human_approval,omitempty"`
	HumanApproved         *bool           `json:"human_approved,omitempty"`
	Question              string          `json:"question,omitempty"`
	ClaimedBy             string          `json:"claimed_by,omitempty"`
	LeaseExpiresAt        int64           `json:"lease_expires_at,omitempty"`
	DispatchAttempts      int             `json:"-"`
	NextDispatchAt        int64           `json:"-"`
	RunGen                int             `json:"-"`
	StartedAt             string          `json:"started_at,omitempty"`
	Summary               string          `json:"summary,omitempty"`
	ResultArtifactIDs     []string        `json:"result_artifact_ids,omitempty"`
	ResultMetadata        json.RawMessage `json:"result_metadata,omitempty"`
	ErrorMsg              string          `json:"error,omitempty"`
	CreatedAt             string          `json:"created_at"`
	UpdatedAt             string          `json:"updated_at"`
}

// TaskSummary is a compact list_tasks representation without multi-KB prompt/summary/metadata blobs.
type TaskSummary struct {
	ID                    string   `json:"task_id"`
	ParentTaskID          string   `json:"parent_task_id,omitempty"`
	FromRole              string   `json:"from"`
	ToRole                string   `json:"to"`
	Kind                  string   `json:"kind"`
	Status                string   `json:"status"`
	Priority              int      `json:"priority"`
	DeadlineAt            string   `json:"deadline_at,omitempty"`
	PromptPreview         string   `json:"prompt_preview,omitempty"`
	SummaryPreview        string   `json:"summary_preview,omitempty"`
	ProjectKey            string   `json:"project_key,omitempty"`
	GitBranch             string   `json:"git_branch,omitempty"`
	Model                 string   `json:"model,omitempty"`
	RequiresHumanApproval bool     `json:"requires_human_approval,omitempty"`
	ResultArtifactIDs     []string `json:"result_artifact_ids,omitempty"`
	ErrorMsg              string   `json:"error,omitempty"`
	ArchivedAt            string   `json:"archived_at,omitempty"`
	CreatedAt             string   `json:"created_at"`
	UpdatedAt             string   `json:"updated_at"`
}

// TaskMessage is a follow-up message or progress note attached to a task.
type TaskMessage struct {
	ID          int64    `json:"id"`
	TaskID      string   `json:"task_id"`
	FromRole    string   `json:"from"`
	Body        string   `json:"body"`
	ArtifactIDs []string `json:"artifact_ids,omitempty"`
	CreatedAt   string   `json:"created_at"`
}

// Artifact stores metadata for an uploaded or generated media/document file.
type Artifact struct {
	ID        string `json:"artifact_id"`
	OwnerRole string `json:"owner_role"`
	TaskID    string `json:"task_id,omitempty"`
	Filename  string `json:"filename"`
	MimeType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	DiskPath  string `json:"-"`
	CreatedAt string `json:"created_at"`
}

// UploadSession tracks an in-progress resumable chunked upload.
type UploadSession struct {
	ID             string `json:"upload_id"`
	OwnerRole      string `json:"owner_role"`
	TaskID         string `json:"task_id,omitempty"`
	Filename       string `json:"filename"`
	MimeType       string `json:"mime_type"`
	TotalSize      int64  `json:"total_size"`
	ReceivedBytes  int64  `json:"received_bytes"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	SHAState       []byte `json:"-"`
	TempPath       string `json:"-"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// AuditEntry records a security-relevant operation.
type AuditEntry struct {
	ID        int64  `json:"id"`
	ActorRole string `json:"actor_role"`
	ActorID   string `json:"actor_id"`
	RemoteIP  string `json:"remote_ip"`
	Action    string `json:"action"`
	TaskID    string `json:"task_id,omitempty"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	CreatedAt string `json:"created_at"`
}

// TopicItem is a minimal open-task view for list_topics (no chat text or full prompts).
type TopicItem struct {
	ID         string `json:"task_id"`
	FromRole   string `json:"from"`
	ToRole     string `json:"to"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	Priority   int    `json:"priority"`
	DeadlineAt string `json:"deadline_at,omitempty"`
	Title      string `json:"title"`
	ArchivedAt string `json:"archived_at,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

// MetricsSnapshot summarizes queue, delivery, error, and storage health for admin /metrics.
type MetricsSnapshot struct {
	TasksByStatus        map[string]int64 `json:"tasks_by_status"`
	TotalTasks           int64            `json:"total_tasks"`
	AvgDeliverySec       float64          `json:"avg_delivery_sec"`
	ArtifactCount        int64            `json:"artifact_count"`
	ArtifactDiskBytes    int64            `json:"artifact_disk_bytes"`
	ActiveUploads        int64            `json:"active_uploads"`
	AuditDrops           int64            `json:"audit_drops"`
	PendingNotifications int64            `json:"pending_notifications"`
	FailedNotifications  int64            `json:"failed_notifications"`
}

// TaskNotification tracks a durable transactional-outbox completion notification for Antigravity.
type TaskNotification struct {
	ID             int64  `json:"id"`
	TaskID         string `json:"task_id"`
	RunGen         int    `json:"run_gen"`
	Event          string `json:"event"`
	TargetRole     string `json:"target_role"`
	Status         string `json:"status"`
	Attempts       int    `json:"attempts"`
	NextAttemptAt  int64  `json:"next_attempt_at"`
	LeaseExpiresAt int64  `json:"lease_expires_at"`
	NotifiedConvID string `json:"notified_conv_id,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// CreateTaskInput holds validated fields for creating a new task.
type CreateTaskInput struct {
	ParentTaskID         string
	IdempotencyKey       string
	FromRole             string
	ToRole               string
	Kind                 string
	Priority             int
	PrioritySet          bool
	DeadlineAt           string
	NotifyMode           string
	NotifyModeSet        bool
	OriginConversationID string
	Prompt               string
	Params               json.RawMessage
	ProjectKey           string
	GitBranch            string
	Model                string
	ArtifactIDs          []string
	MaxHops              int
	MaxQueued            int
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func isTerminalStatus(st string) bool {
	return st == StatusDone || st == StatusFailed || st == StatusCanceled
}
