package router

import (
	"context"
	"net/http"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/api/handler"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/api/ws"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/config"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/llmobs"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/metrics"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/middleware"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/service"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/streaming"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type imDBSpaceChecker struct {
	imDB *gorm.DB
}

func (c *imDBSpaceChecker) IsSpaceMember(ctx context.Context, userID, spaceID string) (bool, error) {
	if c == nil || c.imDB == nil || userID == "" || spaceID == "" {
		return false, nil
	}
	var cnt int64
	if err := c.imDB.WithContext(ctx).Table("space_member").
		Where("space_id = ? AND uid = ? AND status = 1", spaceID, userID).
		Count(&cnt).Error; err != nil {
		return false, err
	}
	return cnt > 0, nil
}

// SetupPublic configures the public API router on :8080.
// 合并上游后统一签名：customTemplateLimit(上游模板) + streamHub(上游 SSE) + agent 原始 LLM 配置
// (agent chat/summary handler 用) + 变参 llm(上游 refine/personal 用的 *service.LLMClient，
// 可选，须置于末尾)。
func SetupPublic(db *gorm.DB, imDB *gorm.DB, hub *ws.Hub, authResolver middleware.TokenResolver, botAuthResolver middleware.BotTokenResolver, workerTriggerURL string, candidateQueryLimit int, featureTeamSchedule, summaryWorkbenchEnabled bool, customTemplateLimit int, streamHub *streaming.Hub, llmApiURL, llmApiKey, llmModel string, llmTimeout, llmMaxTokens int, llmFallbackModels []string, llmTemperature float64, llmEnableThinking bool, llm ...*service.LLMClient) *gin.Engine {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	// CORS (allowlist-driven via CORS_ALLOWED_ORIGINS; never emits wildcard "*" by default)
	r.Use(middleware.CORSMiddleware(nil))

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	var spaceCheckers []middleware.SpaceMembershipChecker
	if imDB != nil {
		spaceCheckers = append(spaceCheckers, &imDBSpaceChecker{imDB: imDB})
	}
	strictSpaceMW := middleware.StrictSpaceMiddleware(spaceCheckers...)

	// WebSocket (requires verified auth and verified space membership)
	r.GET("/ws/summaries", middleware.StrictAuthMiddleware(authResolver), strictSpaceMW, hub.HandleWS)
	r.GET("/ws", middleware.StrictAuthMiddleware(authResolver), strictSpaceMW, hub.HandleWS)

	// API routes
	internalToken := config.ResolveInternalTokenFromEnv()
	taskH := handler.NewTaskHandler(db, imDB, workerTriggerURL)
	taskH.SetStreamHub(streamHub)
	taskH.SetCustomTemplateLimit(customTemplateLimit)
	taskH.SetInternalToken(internalToken)
	schedH := handler.NewScheduleHandlerWithFlag(db, featureTeamSchedule)
	personalH := handler.NewPersonalHandler(db, workerTriggerURL, hub)
	personalH.SetInternalToken(internalToken)
	var refineLLM *service.LLMClient
	if len(llm) > 0 {
		refineLLM = llm[0]
	}
	editH := handler.NewEditHandler(db, refineLLM)
	personalH.SetLLM(refineLLM)
	streamH := handler.NewStreamHandler(db, streamHub)
	shareH := handler.NewShareHandler(db, imDB)

	// Bot-facing mount (read plus owner-scoped create). Identity and space both come from
	// verify-bot; this group deliberately does not use the human-token or space middleware.
	// The POST route additionally requires BOT_SUMMARY_CREATE_ENABLED=1 at request time.
	botV1 := r.Group("/api/v1/bot")
	botV1.Use(middleware.StrictBotAuthMiddleware(botAuthResolver))
	{
		botV1.GET("/summaries", taskH.ListSummaries)
		botV1.GET("/summaries/:id", taskH.GetSummary)
		botV1.GET("/summaries/:id/result", taskH.GetResult)
		botV1.POST("/summaries", taskH.CreateBotSummary)
	}

	v1 := r.Group("/api/v1")
	v1.Use(middleware.StrictAuthMiddleware(authResolver), strictSpaceMW)
	{
		v1.POST("/summaries", taskH.CreateSummary)
		// POST /summaries/agent — persist an agent-generated deliverable.
		// Isomorphic response shape with /summaries; born status=Completed +
		// trigger_type=Agent, content pulled from agent_message on the given
		// session_id. See handler/agent_summary.go.
		v1.POST("/summaries/batch-status", taskH.BatchStatus)
		v1.GET("/summaries", taskH.ListSummaries)
		// Poll-friendly badge endpoint: same numbers GET /summaries returns
		// alongside its page, without the page rendering cost. gin's radix tree
		// gives the static segment priority over the wildcard at the same
		// position regardless of registration order, so "attention" can never
		// be swallowed as an :id. Add ?fresh=1 to bypass the short-lived
		// response cache after a user action.
		v1.GET("/summaries/attention", taskH.GetAttention)
		v1.GET("/summaries/:id", taskH.GetSummary)
		v1.POST("/summaries/:id/shares", shareH.Create)
		v1.GET("/summary-shares/:share_id", shareH.Get)
		v1.DELETE("/summary-shares/:share_id", shareH.Revoke)
		v1.GET("/summaries/:id/stream", streamH.StreamSummary)
		v1.POST("/summaries/:id/read", taskH.MarkSummaryRead)
		v1.GET("/summaries/:id/result", taskH.GetResult)
		v1.POST("/summaries/:id/regenerate", taskH.Regenerate)
		v1.PUT("/summaries/:id/generation-config", taskH.SaveGenerationConfig)
		v1.POST("/summaries/:id/refine", editH.RefineSummary)
		v1.POST("/summaries/:id/refine/stream", editH.RefineSummaryStream)
		v1.GET("/summaries/:id/versions", editH.ListSummaryVersions)
		v1.GET("/summaries/:id/versions/:result_id", editH.GetSummaryVersion)
		v1.POST("/summaries/:id/versions/:result_id/restore", editH.RestoreSummaryVersion)
		v1.POST("/summaries/:id/personal-refine", personalH.RefinePersonalSummary)
		v1.POST("/summaries/:id/personal-refine/stream", personalH.RefinePersonalSummaryStream)
		v1.POST("/summaries/:id/personal-regenerate", personalH.RegeneratePersonalSummary)
		v1.GET("/summaries/:id/personal-versions", personalH.ListPersonalVersions)
		v1.GET("/summaries/:id/personal-versions/:version_id", personalH.GetPersonalVersion)
		v1.POST("/summaries/:id/personal-versions/:version_id/restore", personalH.RestorePersonalVersion)
		v1.PUT("/summaries/:id/edit", editH.EditSummary)
		// need3/need6: a participant edits their OWN personal report -> triggers team recompute.
		v1.PUT("/summaries/:id/personal-edit", personalH.PersonalEdit)
		// OCT-21: a participant edits their OWN personal report BEFORE submit
		// (draft). Does NOT trigger team recompute, does NOT write edited_at,
		// does NOT revive. Allowed only when worker_status==Completed AND
		// submitted_at IS NULL; once submitted the caller must switch to
		// /personal-edit (which DOES trigger recompute).
		v1.PUT("/summaries/:id/personal-draft", personalH.PersonalDraft)
		// need7: creator adds new members as PENDING/unconfirmed; no PersonalResult,
		// no dispatch -- the new member must Accept to generate their summary.
		v1.POST("/summaries/:id/members", personalH.AddMembers)
		v1.DELETE("/summaries/:id", taskH.DeleteSummary)
		v1.POST("/summaries/:id/cancel", taskH.CancelSummary)
		v1.GET("/summary-infer", taskH.InferScope)
		v1.GET("/summary-member-candidates", handler.NewCandidateHandler(imDB, candidateQueryLimit).SearchCandidates)
		v1.GET("/summary-chat-candidates", handler.NewCandidateHandler(imDB, candidateQueryLimit).SearchChatCandidates)
		v1.GET("/summary-templates", taskH.GetTemplates)
		v1.POST("/summary-templates/my", taskH.CreateCustomTemplate)
		v1.PUT("/summary-templates/my/:id", taskH.UpdateCustomTemplate)
		v1.DELETE("/summary-templates/my/:id", taskH.DeleteCustomTemplate)
		v1.PUT("/summary-templates/:id/my", taskH.UpdateMyTemplate)
		v1.DELETE("/summary-templates/:id/my", taskH.DeleteMyTemplate)

		v1.POST("/summary-schedules", schedH.CreateSchedule)
		v1.GET("/summary-schedules", schedH.ListSchedules)
		v1.GET("/summary-schedules/:id", schedH.GetSchedule)
		v1.PUT("/summary-schedules/:id", schedH.UpdateSchedule)
		v1.DELETE("/summary-schedules/:id", schedH.DeleteSchedule)
		v1.PUT("/summary-schedules/:id/toggle", schedH.ToggleSchedule)
		v1.POST("/summary-schedules/:id/confirm", schedH.ConfirmSchedule)
	}

	// P2 routes: strict auth required
	p2 := r.Group("/api/v1")
	p2.Use(middleware.StrictAuthMiddleware(authResolver), strictSpaceMW)
	{
		p2.POST("/summaries/:id/accept", personalH.Accept)
		p2.POST("/summaries/:id/decline", personalH.Decline)
		p2.POST("/summaries/:id/respond", personalH.Respond)
		p2.GET("/summaries/:id/personal", personalH.GetPersonal)
		p2.POST("/summaries/:id/submit", personalH.Submit)
		p2.GET("/summaries/:id/members", personalH.GetMembers)
		// Leave a multi-person collaboration (participant, NOT creator).
		p2.POST("/summaries/:id/leave", personalH.Leave)
		// Creator removes a member from a multi-person collaboration. The target
		// uid is passed as a QUERY param (?uid=...), not a path segment: member ids
		// are opaque strings and a path segment would break gin routing / decoding
		// for any id containing reserved chars (e.g. an encoded '/'). Same prefix as
		// POST .../members (AddMembers); the HTTP method disambiguates.
		p2.DELETE("/summaries/:id/members", personalH.RemoveMember)
	}

	// Agent chat: requires auth. creator_uid is derived from the auth middleware
	// (not from LLM params); the summary profile injects it into tool handlers for
	// channel/message-level permission isolation. db backs multi-turn history.
	agentChatH := handler.NewAgentChatHandler(db, llmApiURL, llmApiKey, llmModel, llmTimeout, llmMaxTokens, llmFallbackModels, llmTemperature, llmEnableThinking)
	agentChatH.ConfigureSummaryWorkspace(imDB, workerTriggerURL, summaryWorkbenchEnabled)
	agentChatH.SetInternalToken(internalToken)
	v1.GET("/summary-workbench/capabilities", agentChatH.SummaryWorkspaceCapabilities)
	agentGroup := r.Group("/api/v1/agent")
	agentGroup.Use(middleware.StrictAuthMiddleware(authResolver), strictSpaceMW)
	{
		agentGroup.POST("/chat", agentChatH.Chat)
		agentGroup.POST("/chat/stream", agentChatH.ChatStream)
		agentGroup.GET("/chat/history", agentChatH.History)
		agentGroup.POST("/summary-sessions/:session/proposals/:version/confirm", agentChatH.ConfirmSummaryWorkspaceProposal)
	}

	// Agent summary: persists agent-generated summaries.
	// (The old /summaries/:id/refine route was removed in favor of the
	// reference-based chat flow — see CHAT-REFERENCE-BASED-DESIGN-v1.)
	agentSummaryH := handler.NewAgentSummaryHandler(db, imDB, llmApiURL, llmApiKey, llmModel, llmTimeout, llmMaxTokens)
	agentSummaryH.ConfigureSummaryWorkspace(summaryWorkbenchEnabled)
	v1.POST("/summaries/agent", agentSummaryH.CreateAgentSummary)
	// Document "AI 速览": ephemeral streaming quick-glance, never persisted. See
	// handler/document_preview.go.
	v1.POST("/summaries/document/preview", agentSummaryH.StreamDocumentPreview)

	return r
}

// SetupInternal configures the internal API router on :8081 / :8082 using the
// internal token from SUMMARY_INTERNAL_TOKEN (falling back to
// SUMMARY_STREAM_INTERNAL_TOKEN).
// Returns the engine and the InternalHandler so the caller can wire the worker trigger channel.
func SetupInternal(hub *ws.Hub, streamHub ...*streaming.Hub) (*gin.Engine, *handler.InternalHandler) {
	return SetupInternalWithToken(hub, config.ResolveInternalTokenFromEnv(), streamHub...)
}

// SetupInternalWithToken configures the internal API router on :8081 / :8082
// with an explicit shared internal token protecting all /internal/* routes
// except /internal/healthz and /healthz.
func SetupInternalWithToken(hub *ws.Hub, internalToken string, streamHub ...*streaming.Hub) (*gin.Engine, *handler.InternalHandler) {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	intH := handler.NewInternalHandler(hub)
	healthHandler := func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	}
	r.GET("/healthz", healthHandler)
	r.GET("/internal/healthz", healthHandler)

	protected := r.Group("/internal", middleware.InternalTokenMiddleware(internalToken))
	{
		// Prometheus scrape target. Deliberately on the INTERNAL router only: it
		// exposes model identifiers and failure volumes, which are operational
		// details that should not be reachable from the public listener.
		protected.GET("/metrics", func(c *gin.Context) {
			c.Header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			if m := llmobs.Default(); m != nil {
				m.WritePrometheus(c.Writer)
			}
			// App-level metrics (worker timing stages, agent trace) register into
			// the shared default registry; render them alongside the LLM metrics.
			metrics.Default.WritePrometheus(c.Writer)
		})
		protected.POST("/task-event", intH.TaskEvent)
		protected.POST("/worker-trigger", intH.WorkerTrigger)
		if len(streamHub) > 0 && streamHub[0] != nil {
			streamH := handler.NewStreamHandler(nil, streamHub[0])
			protected.POST("/summary-stream", streamH.Ingest)
		}
	}

	return r, intH
}
