package ws

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/middleware"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"gorm.io/gorm"
)

// WebSocket event type constants for P2.
const (
	EventPersonalSummaryStatus = "PERSONAL_SUMMARY_STATUS"
	EventMetaSummaryUpdated    = "META_SUMMARY_UPDATED"
	EventMemberSubmitted       = "MEMBER_SUBMITTED"
)

// connWrapper adds a write mutex to a websocket connection.
type connWrapper struct {
	conn    *websocket.Conn
	mu      sync.Mutex
	spaceID string
	userID  string
}

func (cw *connWrapper) writeJSON(v interface{}) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.conn.WriteJSON(v)
}

func (cw *connWrapper) writeMessage(msgType int, data []byte) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.conn.WriteMessage(msgType, data)
}

// Hub manages WebSocket subscriptions per task_id with space & participant isolation.
type Hub struct {
	mu           sync.RWMutex
	subs         map[int64]map[*connWrapper]bool
	conns        map[*connWrapper]bool
	db           *gorm.DB
	originPolicy *middleware.OriginPolicy
}

// NewHub creates a new WebSocket hub initialized with the CORS_ALLOWED_ORIGINS
// origin policy from the environment (same-origin allowed by default).
func NewHub(db *gorm.DB) *Hub {
	return &Hub{
		subs:         make(map[int64]map[*connWrapper]bool),
		conns:        make(map[*connWrapper]bool),
		db:           db,
		originPolicy: middleware.NewOriginPolicyFromEnv(),
	}
}

// SetOriginPolicy configures the allowed cross-origin browser origins for
// WebSocket upgrades. Same-origin and non-browser (empty Origin) requests
// remain permitted. Wildcard "*" is honored only outside prod/production.
func (h *Hub) SetOriginPolicy(allowedOrigins []string, appEnv string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.originPolicy = middleware.NewOriginPolicy(allowedOrigins, appEnv)
}

func (h *Hub) checkOrigin(r *http.Request) bool {
	h.mu.RLock()
	policy := h.originPolicy
	h.mu.RUnlock()
	if policy == nil {
		policy = middleware.NewOriginPolicyFromEnv()
	}
	return policy.CheckWebSocketOrigin(r)
}

type wsMessage struct {
	Action  string  `json:"action"`
	TaskIDs []int64 `json:"task_ids,omitempty"`
}

// canSubscribeTask verifies that taskID belongs to spaceID (not soft-deleted)
// AND that userID is either the task creator or an explicit participant in
// summary_participant.
func (h *Hub) canSubscribeTask(taskID int64, spaceID, userID string) bool {
	if h == nil || h.db == nil || taskID <= 0 || spaceID == "" || userID == "" {
		return false
	}
	var count int64
	err := h.db.Raw(`
SELECT COUNT(1)
FROM summary_task t
WHERE t.id = ?
  AND t.space_id = ?
  AND t.deleted_at IS NULL
  AND (
    t.creator_id = ?
    OR EXISTS (
      SELECT 1 FROM summary_participant p
      WHERE p.task_id = t.id AND p.user_id = ?
    )
  )
`, taskID, spaceID, userID, userID).Scan(&count).Error
	return err == nil && count > 0
}

// HandleWS is the gin handler for WebSocket connections.
func (h *Hub) HandleWS(c *gin.Context) {
	spaceID := strings.TrimSpace(middleware.GetSpaceID(c))
	userID := strings.TrimSpace(middleware.GetUserID(c))
	if spaceID == "" || userID == "" {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"code":    40300,
			"message": "space and user context required",
		})
		return
	}

	upgrader := websocket.Upgrader{
		CheckOrigin: h.checkOrigin,
	}
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Printf("[ws] upgrade error: %v", err)
		return
	}

	cw := &connWrapper{conn: conn, spaceID: spaceID, userID: userID}

	h.mu.Lock()
	h.conns[cw] = true
	h.mu.Unlock()

	defer func() {
		h.removeConn(cw)
		conn.Close()
	}()

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			break
		}

		var msg wsMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			_ = cw.writeJSON(gin.H{"error": "invalid JSON"})
			continue
		}

		switch msg.Action {
		case "subscribe":
			allowed := make([]int64, 0, len(msg.TaskIDs))
			seen := make(map[int64]struct{}, len(msg.TaskIDs))
			for _, tid := range msg.TaskIDs {
				if _, dup := seen[tid]; dup {
					continue
				}
				seen[tid] = struct{}{}
				if h.canSubscribeTask(tid, cw.spaceID, cw.userID) {
					allowed = append(allowed, tid)
				}
			}
			if len(allowed) > 0 {
				h.mu.Lock()
				for _, tid := range allowed {
					if h.subs[tid] == nil {
						h.subs[tid] = make(map[*connWrapper]bool)
					}
					h.subs[tid][cw] = true
				}
				h.mu.Unlock()
			}
			// Intentionally omit denied_task_ids to avoid leaking task existence
			// or authorization status across spaces/users.
			_ = cw.writeJSON(gin.H{"action": "subscribed", "task_ids": allowed})

		case "unsubscribe":
			h.mu.Lock()
			for _, tid := range msg.TaskIDs {
				if h.subs[tid] != nil {
					delete(h.subs[tid], cw)
					if len(h.subs[tid]) == 0 {
						delete(h.subs, tid)
					}
				}
			}
			h.mu.Unlock()
			_ = cw.writeJSON(gin.H{"action": "unsubscribed", "task_ids": msg.TaskIDs})

		case "ping":
			_ = cw.writeJSON(gin.H{"action": "pong"})
		}
	}
}

func (h *Hub) removeConn(cw *connWrapper) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.conns, cw)
	for tid, conns := range h.subs {
		delete(conns, cw)
		if len(conns) == 0 {
			delete(h.subs, tid)
		}
	}
}

// BroadcastToUser sends a message to a specific user subscribed to a task.
func (h *Hub) BroadcastToUser(taskID int64, userID string, payload interface{}) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}

	h.mu.RLock()
	var targets []*connWrapper
	for cw := range h.subs[taskID] {
		if cw.userID == userID {
			targets = append(targets, cw)
		}
	}
	h.mu.RUnlock()

	var dead []*connWrapper
	for _, cw := range targets {
		if err := cw.writeMessage(websocket.TextMessage, data); err != nil {
			dead = append(dead, cw)
		}
	}
	if len(dead) > 0 {
		for _, cw := range dead {
			h.removeConn(cw)
		}
	}
}

// Broadcast sends a message to all subscribers of a task.
func (h *Hub) Broadcast(taskID int64, payload interface{}) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}

	h.mu.RLock()
	subscribers := make([]*connWrapper, 0, len(h.subs[taskID]))
	for cw := range h.subs[taskID] {
		subscribers = append(subscribers, cw)
	}
	h.mu.RUnlock()

	var dead []*connWrapper
	for _, cw := range subscribers {
		if err := cw.writeMessage(websocket.TextMessage, data); err != nil {
			dead = append(dead, cw)
		}
	}

	if len(dead) > 0 {
		for _, cw := range dead {
			h.removeConn(cw)
		}
	}
}
