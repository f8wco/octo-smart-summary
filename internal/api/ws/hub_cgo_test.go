//go:build cgo

package ws

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/model"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func setupWSTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := t.TempDir() + "/ws_hub.db?_busy_timeout=5000&_journal_mode=WAL"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&model.SummaryTask{}, &model.SummaryParticipant{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	return db
}

func TestHubCanSubscribeTask_TenantAndParticipantIsolation(t *testing.T) {
	db := setupWSTestDB(t)
	now := time.Now().UTC()
	deletedAt := now.Add(-time.Minute)

	taskCreatorAndParticipant := model.SummaryTask{
		TaskNo: "WS-T1", SpaceID: "space-a", CreatorID: "alice",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
	}
	taskOtherSpace := model.SummaryTask{
		TaskNo: "WS-T2", SpaceID: "space-b", CreatorID: "alice",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
	}
	taskSoftDeleted := model.SummaryTask{
		TaskNo: "WS-T3", SpaceID: "space-a", CreatorID: "alice",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
		DeletedAt: &deletedAt,
	}
	taskSameSpaceOtherOwner := model.SummaryTask{
		TaskNo: "WS-T4", SpaceID: "space-a", CreatorID: "dave",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
	}

	for _, task := range []*model.SummaryTask{
		&taskCreatorAndParticipant,
		&taskOtherSpace,
		&taskSoftDeleted,
		&taskSameSpaceOtherOwner,
	} {
		if err := db.Create(task).Error; err != nil {
			t.Fatalf("seed task %s: %v", task.TaskNo, err)
		}
	}

	if err := db.Create(&model.SummaryParticipant{
		TaskID: taskCreatorAndParticipant.ID,
		UserID: "bob",
	}).Error; err != nil {
		t.Fatalf("seed participant: %v", err)
	}

	hub := NewHub(db)

	if !hub.canSubscribeTask(taskCreatorAndParticipant.ID, "space-a", "alice") {
		t.Error("creator in same space should be allowed to subscribe")
	}
	if !hub.canSubscribeTask(taskCreatorAndParticipant.ID, "space-a", "bob") {
		t.Error("participant in same space should be allowed to subscribe")
	}
	if hub.canSubscribeTask(taskCreatorAndParticipant.ID, "space-a", "charlie") {
		t.Error("non-participant in same space must be denied")
	}
	if hub.canSubscribeTask(taskCreatorAndParticipant.ID, "space-b", "alice") {
		t.Error("cross-space request must be denied even for creator")
	}
	if hub.canSubscribeTask(taskOtherSpace.ID, "space-a", "alice") {
		t.Error("task from another space must be denied")
	}
	if hub.canSubscribeTask(taskSoftDeleted.ID, "space-a", "alice") {
		t.Error("soft-deleted task must be denied")
	}
	if hub.canSubscribeTask(taskSameSpaceOtherOwner.ID, "space-a", "bob") {
		t.Error("unrelated task in same space must be denied")
	}
	if hub.canSubscribeTask(999999, "space-a", "alice") {
		t.Error("nonexistent task must be denied")
	}
}

func TestHubHandleWS_SubscribeFiltersAndOmitsDeniedOracle(t *testing.T) {
	db := setupWSTestDB(t)
	now := time.Now().UTC()

	allowedTask := model.SummaryTask{
		TaskNo: "WS-SUB-1", SpaceID: "space-a", CreatorID: "alice",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
	}
	otherUserTask := model.SummaryTask{
		TaskNo: "WS-SUB-2", SpaceID: "space-a", CreatorID: "dave",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
	}
	otherSpaceTask := model.SummaryTask{
		TaskNo: "WS-SUB-3", SpaceID: "space-b", CreatorID: "bob",
		SummaryMode: model.ModeByPerson, TimeRangeStart: now.Add(-time.Hour), TimeRangeEnd: now,
	}
	for _, task := range []*model.SummaryTask{&allowedTask, &otherUserTask, &otherSpaceTask} {
		if err := db.Create(task).Error; err != nil {
			t.Fatalf("seed task: %v", err)
		}
	}
	if err := db.Create(&model.SummaryParticipant{TaskID: allowedTask.ID, UserID: "bob"}).Error; err != nil {
		t.Fatalf("seed participant: %v", err)
	}

	hub := NewHub(db)
	hub.SetOriginPolicy(nil, "prod")

	r := gin.New()
	r.GET("/ws/summaries", func(c *gin.Context) {
		c.Set("space_id", "space-a")
		c.Set("user_id", "bob")
		hub.HandleWS(c)
	})
	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/summaries"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]any{
		"action":   "subscribe",
		"task_ids": []int64{allowedTask.ID, otherUserTask.ID, otherSpaceTask.ID, 888888},
	}); err != nil {
		t.Fatalf("write subscribe: %v", err)
	}

	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read subscribe ack: %v", err)
	}

	var resp map[string]any
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if resp["action"] != "subscribed" {
		t.Fatalf("action = %v, want subscribed", resp["action"])
	}
	if _, leaked := resp["denied_task_ids"]; leaked {
		t.Fatalf("response must not expose denied_task_ids existence oracle: %s", string(raw))
	}
	rawIDs, ok := resp["task_ids"].([]any)
	if !ok || len(rawIDs) != 1 || int64(rawIDs[0].(float64)) != allowedTask.ID {
		t.Fatalf("task_ids = %#v, want [%d]", resp["task_ids"], allowedTask.ID)
	}

	// Broadcasting to the denied task must NOT reach bob; broadcasting to the
	// allowed task MUST reach bob.
	hub.Broadcast(otherUserTask.ID, map[string]any{"type": "DENIED_LEAK", "task_id": otherUserTask.ID})
	hub.Broadcast(allowedTask.ID, map[string]any{"type": "ALLOWED_EVENT", "task_id": allowedTask.ID})

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var pushed map[string]any
	if err := conn.ReadJSON(&pushed); err != nil {
		t.Fatalf("read broadcast: %v", err)
	}
	if pushed["type"] != "ALLOWED_EVENT" {
		t.Fatalf("received unexpected broadcast event: %#v", pushed)
	}
}
